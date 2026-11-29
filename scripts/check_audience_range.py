#!/usr/bin/env python3
"""Run the shared audience policy on added text, filenames, and messages."""

import argparse
import re
import subprocess
import sys

import audience_check


def git(*args):
    result = subprocess.run(
        ["git", *args], capture_output=True, check=True, timeout=60,
    )
    return result.stdout.decode(errors="replace")


def candidates(base, head):
    # Keep candidate attributes from selecting external tools or conversions.
    options = ("--no-ext-diff", "--no-textconv", "--text", "--no-renames", "--diff-filter=ACMT")
    diff = git("diff", *options, "--unified=0", "--output-indicator-new=>", base, head, "--")
    yield from (line[1:] for line in diff.splitlines() if line.startswith(">"))
    yield git("diff", *options, "--name-only", "-z", base, head, "--").replace("\0", "\n")
    yield git("log", "--format=%B", f"{base}..{head}", "--")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trusted", action="store_true", help="report private-term coverage")
    parser.add_argument("base")
    parser.add_argument("head")
    args = parser.parse_args()

    patterns = dict(audience_check.SHAPES)
    terms = audience_check.load_terms()
    if terms is not None:
        patterns["tribe-name"] = terms
    elif args.trusted:
        print("Audience check coverage: private terms unavailable; scanning public patterns.")

    try:
        if not all(re.fullmatch("[0-9a-f]{40}", ref) for ref in (args.base, args.head)):
            raise ValueError
        count = sum(
            1 for text in candidates(args.base, args.head)
            for _ in audience_check.findings(text, patterns)
        )
    except (ValueError, subprocess.SubprocessError, OSError):
        print("Audience check could not read the exact change range.", file=sys.stderr)
        return 2
    if count:
        # Candidate-controlled text and paths never enter public runner logs.
        print(f"Audience check blocked the change ({count} findings).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
