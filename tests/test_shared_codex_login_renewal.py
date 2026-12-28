import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time

import pytest

spec = importlib.util.spec_from_file_location(
    'renew_shared_codex_login', Path(__file__).parents[1] / 'tools/renew_shared_codex_login.py')
renewal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renewal)

ACCOUNT = 'a' * 64


def row(valid=True, refresh='2026-12-10T20:34:03.123456789Z', sha='s1', account=ACCOUNT, mode='chatgpt'):
    return {'valid': valid, 'last_refresh': refresh, 'sha256': sha, 'account': account, 'mode': mode}


def test_codex_refresh_timestamps_parse_with_nanoseconds():
    assert renewal.iso_epoch('2026-12-10T20:34:03.123456789Z') == 1796934843.0
    assert renewal.iso_epoch('2026-12-10T20:34:03Z') == 1796934843.0
    assert renewal.iso_epoch(None) == 0.0
    assert renewal.iso_epoch('not a date') == 0.0


def test_source_is_newest_valid_copy_of_the_selected_account():
    observed = {
        'first': row(valid=False, refresh='2026-12-05T08:49:51Z', sha='old'),
        'second': row(refresh='2026-12-10T20:34:03Z', sha='new'),
        'third': row(refresh='2026-12-12T00:00:00Z', sha='other', account='b' * 64),
        'fourth': row(refresh='2026-12-13T00:00:00Z', sha='key', mode='apikey'),
    }
    assert renewal.select_source(observed, ACCOUNT) == 'second'


def test_no_valid_copy_selects_nothing():
    assert renewal.select_source({'first': row(valid=False)}, ACCOUNT) is None
    assert renewal.select_source({'first': row(valid='provider_unavailable')}, ACCOUNT) is None


def test_plan_replaces_only_same_account_copies_that_differ():
    observed = {'first': row(sha='old'), 'second': row(sha='new'),
                'other': row(sha='old', account='b' * 64), 'missing': {'missing': True}}
    assert renewal.plan(observed, 'new', ACCOUNT) == ['first']


# A fake app-server: it answers with usage.json, and says which login it was given.
FAKE = """#!{python}
import json, os, pathlib, sys
root = pathlib.Path({root!r})
login = json.loads(pathlib.Path(os.environ['CODEX_HOME'], 'auth.json').read_text())
for line in sys.stdin:
    message = json.loads(line)
    with open(root / 'calls', 'a') as out:
        out.write(message['method'] + ' ' + login['tokens']['refresh_token'] + '\\n')
    if message.get('id') == 2:
        print(json.dumps({{'method': 'account/updated'}}) + '\\n' + json.dumps(
            {{'id': 2, 'result': json.loads((root / 'usage.json').read_text())}}), flush=True)
"""
RAW = json.dumps({'tokens': {'account_id': 'one', 'refresh_token': 'shared'}}).encode()


def reset(hours, name='a', status='available'):
    return {'id': name, 'status': status, 'expiresAt': hours and int(time.time() + hours * 3600)}


class Resets:
    def __init__(self, root):
        self.root = root
        self.config = {'codex': str(root / 'codex'), 'runtime_dir': str(root), 'state_dir': str(root),
                       'account_sha256': hashlib.sha256(b'one').hexdigest()}
        (root / 'codex').write_text(FAKE.format(python=sys.executable, root=str(root)))
        (root / 'codex').chmod(0o755)

    def say(self, *rows, count=None, **fields):
        summary = {'availableCount': len(rows) if count is None else count, 'credits': list(rows)}
        (self.root / 'usage.json').write_text(json.dumps({
            'accountId': 'one', 'rateLimits': {'primary': None, 'secondary': {'usedPercent': 80}},
            'rateLimitResetCredits': summary} | fields))

    def read(self, raw=RAW):
        return renewal.codex_resets(raw, self.config)


@pytest.fixture
def resets(tmp_path):
    return Resets(tmp_path)


def test_a_reset_that_ends_within_two_days_is_warned_of_and_not_used(resets):
    given = [reset(47), reset(49, 'b'), reset(None, 'c')]
    resets.say(*given)
    line, soon = resets.read()
    until = [time.strftime('until %Y-%m-%d %H:%M UTC', time.gmtime(r['expiresAt'])) for r in given[:2]]
    assert (line, soon) == (f'Codex resets: 3 kept; {until[0]}; {until[1]}; 1 with no known date; '
                            '1 to use by hand within 48 hours; usage secondary 80%', True)
    calls = (resets.root / 'calls').read_text().splitlines()
    assert calls == ['initialize ', 'initialized ', 'account/rateLimits/read '], 'or it could rotate the shared login'
    resets.say(*given[1:])
    assert not resets.read()[1]
    for hours, warned in ((-1, False), (3, True)):
        resets.say(reset(hours), rateLimits=None)
        line, soon = resets.read()
        assert 'usage could not be read' in line and soon is warned


def test_a_whole_list_decides_alone(resets):
    resets.say(reset(3))
    assert resets.read()[1]
    resets.say()
    assert resets.read() == ('Codex resets: 0 kept; usage secondary 80%', False)
    assert resets.read(None)[1] is False


def test_with_no_list_or_no_reading_those_seen_decide(resets):
    resets.say(reset(3))
    resets.read()
    for summary in (None, {}, {'availableCount': 0}, {'availableCount': 0, 'credits': None}):
        resets.say(rateLimitResetCredits=summary)
        line, soon = resets.read()
        assert soon and 'until' in line, summary
    resets.say(accountId='two')
    assert resets.read()[1]
    (resets.root / 'usage.json').write_text('null')
    line, soon = resets.read()
    assert soon and 'not read (usage_unreadable)' in line and 'usage could not be read' in line
    assert resets.read(None)[1]


def test_part_of_a_list_is_joined_to_those_seen(resets):
    resets.say(reset(3))
    resets.read()
    resets.say(reset(60, 'b'), count=2)
    line, soon = resets.read()
    assert soon and line.count('until') == 2
    resets.say(reset(3, status='redeemed'), count=1)  # that one is used; the other is not listed
    line, soon = resets.read()
    assert not soon and line.count('until') == 1


def test_a_redeemed_one_does_not_warn_and_two_rows_of_one_take_the_earlier_date(resets):
    resets.say(reset(3, status='redeemed'), count=0)
    assert not resets.read()[1]
    for rows in ((reset(3), reset(60)), (reset(60), reset(3))):
        resets.say(*rows)
        assert resets.read()[1]


def test_a_file_that_cannot_be_read_or_written_stops_nothing(resets, monkeypatch):
    (resets.root / 'resets-seen.json').write_text('{')
    monkeypatch.setattr(renewal.os, 'replace', None)
    resets.say(reset(3))
    line, soon = resets.read()
    assert soon and 'seen before could not be read' in line and 'not read (TypeError)' in line


def test_an_app_server_that_never_stops_talking_is_not_waited_for(resets, monkeypatch):
    monkeypatch.setattr(renewal, 'USAGE_WITHIN', 1)
    for text in ('print("{}", flush=True)', 'sys.stdout.write("x" * 65536)'):
        (resets.root / 'codex').write_text(f'#!{sys.executable}\nimport sys\nwhile True:\n    {text}\n')
        began = time.monotonic()
        assert 'not read (usage_unreadable)' in resets.read()[0]
        assert time.monotonic() - began < 6


def test_the_renewal_and_the_warning_have_each_their_exit(resets, monkeypatch, capsys):
    path = resets.root / 'config.json'
    path.write_text(json.dumps(resets.config))
    outcome = {}

    def run(*_, **__):
        if 'raises' in outcome:
            raise renewal.RenewalError(outcome['raises'])
        return dict(outcome), RAW
    monkeypatch.setattr(renewal, 'run', run)
    fine, holder, no_login = {'ok': True}, {'ok': False, 'failed': ['first']}, {'raises': 'no_valid_shared_login'}
    for hours, warned in ((60, 0), (3, 2)):
        resets.say(reset(hours))
        for outcome, code in ((fine, 0), (holder, 2), (no_login, 2)):
            assert renewal.main(['--config', str(path)]) == code
            report = json.loads(capsys.readouterr().out)
            assert report['resets']['warn'] is bool(warned) and report.get('failed') == outcome.get('failed')
            assert report.get('reason') == outcome.get('raises') and report['ok'] is (code == 0)
            assert renewal.main(['--config', str(path), '--reset-warning']) == warned
            assert capsys.readouterr().out.strip() == report['resets']['line']


def test_a_status_that_cannot_be_read_does_not_warn(resets):
    path = resets.root / 'config.json'
    assert renewal.main(['--config', str(path), '--reset-warning']) == 0
    path.write_text(json.dumps(resets.config))
    assert renewal.main(['--config', str(path), '--reset-warning']) == 0
    for text in ('{', '[]', '{"ok": true}', '{"resets": null}', '{"resets": {"line": "x"}}'):
        (resets.root / 'status.json').write_text(text)
        assert renewal.main(['--config', str(path), '--reset-warning']) == 0, text
    assert not (resets.root / 'calls').exists(), 'it only reads the status'
