import importlib.util
from pathlib import Path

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
