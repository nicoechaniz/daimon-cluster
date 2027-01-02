#!/usr/bin/env python3
"""Counts the installed Matrix SDKs against the list of the ones somebody uses. It changes nothing of them.

  sdk_versions.py LIST LAST

LIST is written by hand: {"ROOT": {"DIGEST": "who uses it, or why it is kept"}}.
It prints every version, and ends with 1 when what is wrong is not what it told the
last time, which it keeps in LAST: one notice for each change, not for each run.
It never fails twice in a row, so that each notice closes before the next one.
Wrong is a version that is not in the list, and one of the list that is missing
or not whole. Not being in the list does not mean that nobody uses it."""
import json
import os
from pathlib import Path
import re
import sys

DIGEST = re.compile(r'[0-9a-f]{64}')


def whole(path):
    python = path / 'venv/bin/python'
    try:
        receipt = json.loads((path / 'installation.json').read_text())
    except (OSError, ValueError):
        return False
    return (not path.is_symlink() and python.is_file() and os.access(python, os.X_OK)
            and isinstance(receipt, dict) and receipt.get('sdk_digest') == path.name)


def look(known):
    """All the lines of the report, and those that say that something is wrong."""
    lines, wrong = [], []
    for root, reasons in sorted(known.items()):
        here = {p.name for p in Path(root).iterdir()
                if DIGEST.fullmatch(p.name) and p.is_dir() and not p.is_symlink()}
        if not all(DIGEST.fullmatch(d) and isinstance(why, str) and why.strip() for d, why in reasons.items()):
            raise SystemExit(f'{root}: each version of the list is a digest with a reason')
        lines.append(f'{root}: {len(here)} installed, {len(reasons)} in the list')
        for digest in sorted(here | set(reasons)):
            bad = ('NOT IN THE LIST' if digest not in reasons else 'MISSING' if digest not in here
                   else '' if whole(Path(root) / digest) else 'NOT WHOLE')
            lines.append('  '.join(filter(None, ('', digest, bad, reasons.get(digest)))))
            if bad:
                wrong.append(f'{root}/{digest} {bad}')
    return lines, wrong


def main(arguments):
    if len(arguments) != 2:
        raise SystemExit(__doc__)
    last = Path(arguments[1])
    lines, wrong = look(json.loads(Path(arguments[0]).read_text()))
    print('\n'.join(lines))
    try:
        record = json.loads(last.read_text())
        told, failed = record['told'], record['failed']
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        told, failed = [], False
    # Never twice in a row: a job that fails again is the same incident for the
    # alerts, so a change that comes right after another waits for the next run.
    tell = bool(wrong) and wrong != told and not failed
    if tell or not wrong:
        told = wrong
    new = last.with_name(last.name + '.new')
    new.write_text(json.dumps({'told': told, 'failed': tell}, indent=1) + '\n')
    new.replace(last)
    return int(tell)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
