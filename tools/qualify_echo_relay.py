"""Operator relay from a disposable e2e run's guests to one Gateway general conversation.

`tools.qualify_onboarding_e2e --test-exchange --echo-target gateway-general-conversation`
with a binding that names `relay: {"kind": "vsock", "port": PORT}` serves the
bound journal socket inside each routed guest and forwards every connection
over vsock to this host port. This relay, run by the operator who owns the
conversation's owner socket, admits only connections from the VMs of the
selected disposable `qualify-*` Incus project and forwards only the journal
commands the exchange needs, filtered:

* `matrix publication status` and `completion-status`: the public descriptor
  and the read-only completion capability;
* `matrix publication list N`: each item reduced to its sequence, identity
  and part position; a preview passes only for an item labelled as this test,
  so no other conversation content reaches the disposable guest;
* `matrix publication commit REQUEST`: a single-part publication whose text
  carries the test label, at most `--max-commits` distinct publications;
* `matrix publication confirm ID DIGEST` and `matrix publication inspect ID`:
  only for publications committed through this relay or listed with the label.

Everything else (retire, complete, any other control command) is refused
without reaching the owner socket. One journal line per request records the
operation, the peer CID, the publication identity and the outcome, never
content. The relay creates, restarts or retires nothing of the Gateway.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

DEFAULT_LABEL = '[PRUEBA e2e onboarding]'
PROJECT = re.compile(r'qualify-[a-z0-9-]{1,48}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
MAX_LINE = 262144
LIST_FIELDS = ('publication_id', 'sequence', 'part_index', 'part_count')


class Refused(ValueError):
    """A command this relay does not forward."""


def _uuid(value: str) -> str:
    try:
        if str(uuid.UUID(value)) == value:
            return value
    except ValueError:
        pass
    raise Refused('publication_id')


class Policy:
    """What may pass between the run's guests and the conversation's owner socket."""

    def __init__(self, label: str = DEFAULT_LABEL, max_commits: int = 2):
        if not label.strip() or max_commits < 1:
            raise ValueError('relay_policy_invalid')
        self.label, self.max_commits = label, max_commits
        self.committed: set[str] = set()
        self.listed: set[str] = set()

    def admit(self, command: str) -> tuple[str, str | None]:
        """(operation, publication id) for a command that may pass; Refused otherwise."""
        if not isinstance(command, str) or len(command.encode()) > MAX_LINE:
            raise Refused('command')
        if command == 'matrix publication status':
            return 'status', None
        if command == 'matrix publication completion-status':
            return 'completion-status', None
        if command.startswith('matrix publication list '):
            after = command[len('matrix publication list '):]
            if not after.isdigit() or len(after) > 18:
                raise Refused('cursor')
            return 'list', None
        if command.startswith('matrix publication commit '):
            try:
                request = json.loads(command[len('matrix publication commit '):])
            except ValueError:
                raise Refused('commit') from None
            if (not isinstance(request, dict) or request.get('schema') != 'dm.visibility.publication/v1'
                    or request.get('part_count') != 1 or not isinstance(request.get('text'), str)
                    or self.label not in request['text']):
                raise Refused('commit')
            identifier = _uuid(str(request.get('publication_id')))
            if identifier not in self.committed and len(self.committed) >= self.max_commits:
                raise Refused('commit_limit')
            return 'commit', identifier
        for operation in ('confirm', 'inspect'):
            prefix = 'matrix publication ' + operation + ' '
            if command.startswith(prefix):
                fields = command[len(prefix):].split(' ')
                if len(fields) != (2 if operation == 'confirm' else 1):
                    raise Refused(operation)
                identifier = _uuid(fields[0])
                if operation == 'confirm' and (identifier not in self.committed or not DIGEST.fullmatch(fields[1])):
                    raise Refused(operation)
                if operation == 'inspect' and identifier not in self.committed | self.listed:
                    raise Refused(operation)
                return operation, identifier
        raise Refused('command')

    def accepted(self, operation: str, identifier: str | None, value: dict) -> dict:
        """Record what the owner accepted and reduce what goes back to the guest."""
        if operation == 'commit' and value.get('ok') is True and identifier is not None:
            self.committed.add(identifier)
        if operation != 'list' or not isinstance(value.get('result'), dict):
            return value
        result = value['result']
        items = []
        for item in result.get('items') or []:
            if not isinstance(item, dict):
                continue
            row = {key: item[key] for key in LIST_FIELDS if key in item}
            preview = item.get('preview')
            if isinstance(preview, str) and self.label in preview:
                row['preview'] = preview
                if isinstance(item.get('publication_id'), str):
                    self.listed.add(item['publication_id'])
            items.append(row)
        reduced = {key: result[key] for key in ('schema', 'next_after', 'more') if key in result}
        return dict(value, result=dict(reduced, items=items))


def _read_line(stream: socket.socket) -> bytes:
    raw = b''
    while not raw.endswith(b'\n'):
        chunk = stream.recv(65536)
        if not chunk:
            break
        raw += chunk
        if len(raw) > MAX_LINE:
            raise Refused('line')
    return raw


def upstream_call(path: str, line: bytes, timeout: float = 15) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(timeout)
        stream.connect(path)
        stream.sendall(line)
        value = json.loads(_read_line(stream))
    if not isinstance(value, dict):
        raise ValueError('upstream_invalid')
    return value


def project_cids(project: str, incus: list[str]) -> set[int]:
    """vsock CIDs of the selected project's VMs, read from Incus at each connection."""
    output = subprocess.run([*incus, 'query', '/1.0/instances?project=' + project + '&recursion=1'],
                            capture_output=True, text=True, timeout=30, check=True).stdout
    cids = set()
    for instance in json.loads(output):
        if instance.get('type') == 'virtual-machine' and instance.get('project', project) == project:
            value = (instance.get('config') or {}).get('volatile.vsock_id')
            if value and value.isdigit():
                cids.add(int(value))
    return cids


def handle(connection: socket.socket, cid: int, policy: Policy, upstream: str, journal) -> None:
    entry = dict(at_ms=time.time_ns() // 1_000_000, cid=cid)
    reply = dict(ok=False, result=None)
    try:
        request = json.loads(_read_line(connection))
        command, nonce = request['command'], request.get('nonce')
        operation, identifier = policy.admit(command)
        entry.update(operation=operation, publication_id=identifier)
        value = upstream_call(upstream, json.dumps(dict(command=command, nonce=nonce)).encode() + b'\n')
        reply = policy.accepted(operation, identifier, value)
        entry['ok'] = reply.get('ok') is True
    except Refused as error:
        entry.update(refused=str(error))
    except (OSError, ValueError, KeyError, TypeError) as error:
        entry.update(failed=type(error).__name__)
    try:
        connection.sendall(json.dumps(reply).encode() + b'\n')
    except OSError:
        entry['reply_lost'] = True
    journal.write(json.dumps(entry, sort_keys=True) + '\n')
    journal.flush()
    os.fsync(journal.fileno())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--upstream', required=True, help="the conversation's owner-only control socket")
    parser.add_argument('--port', type=int, required=True, help='host vsock port named in the binding')
    parser.add_argument('--incus-project', required=True, help='the disposable qualify-* project')
    parser.add_argument('--journal', type=Path, required=True, help='new owner-only JSONL journal (no content)')
    parser.add_argument('--label', default=DEFAULT_LABEL)
    parser.add_argument('--max-commits', type=int, default=2)
    parser.add_argument('--incus-sudo', action='store_true', help='query incus through sudo -n')
    args = parser.parse_args(argv)
    if not PROJECT.fullmatch(args.incus_project) or not 1024 <= args.port <= 65535:
        parser.error('a disposable qualify-* project and an unprivileged port are required')
    policy = Policy(args.label, args.max_commits)
    incus = ['sudo', '-n', 'incus'] if args.incus_sudo else ['incus']
    server = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    server.bind((socket.VMADDR_CID_ANY, args.port))
    server.listen(8)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    descriptor = os.open(args.journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, 'a') as journal, server:
        while True:
            connection, (cid, _port) = server.accept()
            with connection:
                connection.settimeout(30)
                try:
                    allowed = cid in project_cids(args.incus_project, incus)
                except (OSError, ValueError, subprocess.SubprocessError):
                    allowed = False
                if not allowed:
                    journal.write(json.dumps(dict(at_ms=time.time_ns() // 1_000_000, cid=cid,
                                                  refused='peer')) + '\n')
                    journal.flush()
                    continue
                handle(connection, cid, policy, args.upstream, journal)


if __name__ == '__main__':
    raise SystemExit(main())
