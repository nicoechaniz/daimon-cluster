"""The operator's echo relay forwards only this run's labelled echo journal commands."""
import json
import socket
import threading
import uuid

import pytest

from tools import qualify_echo_relay as relay

LABEL = relay.DEFAULT_LABEL


def _commit(text=LABEL + ' hola', identifier=None, **changes):
    request = dict(schema='dm.visibility.publication/v1', publication_id=identifier or str(uuid.uuid4()),
                   part_index=0, part_count=1, text=text)
    request.update(changes)
    return 'matrix publication commit ' + json.dumps(request)


def test_reads_and_two_labelled_commits_pass_and_a_third_is_refused():
    policy = relay.Policy(max_commits=2)
    assert policy.admit('matrix publication status') == ('status', None)
    assert policy.admit('matrix publication completion-status') == ('completion-status', None)
    assert policy.admit('matrix publication list 0') == ('list', None)
    ids = [str(uuid.uuid4()) for _ in range(3)]
    for identifier in ids[:2]:
        operation, admitted = policy.admit(_commit(identifier=identifier))
        assert (operation, admitted) == ('commit', identifier)
        policy.accepted(operation, admitted, dict(ok=True, result={}))
    # The exact same publication again (a retry) still passes; a new one does not.
    assert policy.admit(_commit(identifier=ids[0]))[0] == 'commit'
    with pytest.raises(relay.Refused, match='commit_limit'):
        policy.admit(_commit(identifier=ids[2]))
    assert policy.admit('matrix publication confirm ' + ids[0] + ' ' + 'a' * 64) == ('confirm', ids[0])
    assert policy.admit('matrix publication inspect ' + ids[1]) == ('inspect', ids[1])


@pytest.mark.parametrize('command', [
    _commit(text='sin etiqueta'), _commit(part_count=2), _commit(schema='other/v1'),
    'matrix publication commit {', 'matrix publication retire', 'matrix publication complete {}',
    'matrix publication list -1', 'matrix publication list x', 'session list', '',
    'matrix publication confirm ' + str(uuid.uuid4()) + ' ' + 'a' * 64,
    'matrix publication inspect ' + str(uuid.uuid4()),
    'matrix publication inspect not-a-uuid',
])
def test_anything_else_is_refused_before_the_owner_socket(command):
    with pytest.raises(relay.Refused):
        relay.Policy().admit(command)


def test_a_refused_commit_does_not_count_and_cannot_be_confirmed():
    policy = relay.Policy(max_commits=1)
    identifier = str(uuid.uuid4())
    operation, admitted = policy.admit(_commit(identifier=identifier))
    policy.accepted(operation, admitted, dict(ok=False, result=None))
    with pytest.raises(relay.Refused):
        policy.admit('matrix publication confirm ' + identifier + ' ' + 'a' * 64)
    assert policy.admit(_commit())[0] == 'commit'


def test_list_items_keep_only_positions_and_previews_of_this_tests_echoes():
    policy = relay.Policy()
    labelled, other = str(uuid.uuid4()), str(uuid.uuid4())
    value = dict(ok=True, result=dict(schema='dm.visibility.publication-page/v1', next_after=9, more=False, items=[
        dict(publication_id=other, sequence=8, part_index=0, part_count=1, preview='private words',
             entry_binding='x', label='y', artifacts=[]),
        dict(publication_id=labelled, sequence=9, part_index=0, part_count=1, preview='Header\n\n' + LABEL + ' hi'),
    ]))
    reduced = policy.accepted('list', None, value)
    assert 'private words' not in json.dumps(reduced) and 'entry_binding' not in json.dumps(reduced)
    assert reduced['result']['next_after'] == 9 and reduced['result']['more'] is False
    assert reduced['result']['items'][0] == dict(publication_id=other, sequence=8, part_index=0, part_count=1)
    assert reduced['result']['items'][1]['preview'].endswith(LABEL + ' hi')
    assert policy.admit('matrix publication inspect ' + labelled)[0] == 'inspect'
    with pytest.raises(relay.Refused):
        policy.admit('matrix publication inspect ' + other)


def test_handle_forwards_an_admitted_command_and_journals_no_content(tmp_path):
    upstream = str(tmp_path / 'owner.sock')
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(upstream)
    server.listen(1)
    seen = []

    def owner():
        connection, _ = server.accept()
        with connection:
            seen.append(json.loads(relay._read_line(connection)))
            connection.sendall(json.dumps(dict(ok=True, result=dict(kind='conversation-journal/v1'))).encode() + b'\n')
    thread = threading.Thread(target=owner, daemon=True)
    thread.start()
    guest, host = socket.socketpair()
    journal = (tmp_path / 'journal.jsonl').open('a')
    with guest, host, journal:
        guest.sendall(json.dumps(dict(command='matrix publication status', nonce='n1')).encode() + b'\n')
        relay.handle(host, 7, relay.Policy(), upstream, journal)
        reply = json.loads(relay._read_line(guest))
        guest.sendall(json.dumps(dict(command='matrix publication retire', nonce='n2')).encode() + b'\n')
        relay.handle(host, 7, relay.Policy(), upstream, journal)
        refused = json.loads(relay._read_line(guest))
    thread.join(5)
    server.close()
    assert seen == [dict(command='matrix publication status', nonce='n1')]
    assert reply == dict(ok=True, result=dict(kind='conversation-journal/v1'))
    assert refused == dict(ok=False, result=None)
    rows = [json.loads(line) for line in (tmp_path / 'journal.jsonl').read_text().splitlines()]
    assert rows[0]['operation'] == 'status' and rows[0]['ok'] is True and rows[0]['cid'] == 7
    assert rows[1]['refused'] == 'command'


def test_the_relay_needs_a_disposable_project():
    with pytest.raises(SystemExit):
        relay.main(['--upstream', '/x.sock', '--port', '47250', '--incus-project', 'default',
                    '--journal', '/nonexistent/j'])
