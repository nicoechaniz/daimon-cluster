"""Resolve and pin the offline Debian packages for a network-isolated qualification guest.

The pinned VM image has no python3-venv, rsync, git or nodejs, and the
qualification guest has no network. Read the image's own dpkg status (pulled
from one disposable probe guest), let apt resolve the missing dependency
closure against it from the host's signed Debian sources, download exactly
those versions and write a manifest that pins every file by SHA-256.

    python3 -m tools.qualify_guest_packages --guest-status STATUS --output DIR \
        python3-venv rsync git nodejs

`tools.qualify_onboarding_e2e --guest-packages DIR/manifest.json
--guest-packages-sha256 SHA` installs them, verified again in the guest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote

from tools.qualify_onboarding_incus import PACKAGE_NAME, PACKAGES_SCHEMA

URI = re.compile(r"'[^']+' (?P<file>[A-Za-z0-9.+~%_-]+\.deb) \d+ ")


def resolve(status: Path, requested: list[str]) -> list[dict]:
    with tempfile.TemporaryDirectory() as cache:
        (Path(cache) / 'partial').mkdir()
        result = subprocess.run(['apt-get', '-o', 'Dir::State::status=' + str(status), '-o', 'Dir::Cache::archives=' + cache,
                                 '-o', 'Debug::NoLocking=1', '-o', 'APT::Install-Recommends=false',
                                 'install', '--print-uris', '-qq', '-y', *requested],
                                capture_output=True, text=True, timeout=120, check=True)
    rows = []
    for match in URI.finditer(result.stdout):
        package, version, _ = unquote(match['file']).removesuffix('.deb').split('_')
        rows.append(dict(package=package, version=version))
    return rows


def download(rows: list[dict], output: Path, requested: list[str]) -> dict:
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    subprocess.run(['apt-get', 'download', *[row['package'] + '=' + row['version'] for row in rows]],
                   cwd=output, capture_output=True, timeout=600, check=True)
    packages = []
    for row in rows:
        matches = [path for path in output.glob(row['package'] + '_*.deb')
                   if unquote(path.name).split('_')[1] == row['version']]
        if len(matches) != 1:
            raise SystemExit('qualification_guest_package_download_incomplete')
        packages.append(dict(row, file=matches[0].name,
                             sha256=hashlib.sha256(matches[0].read_bytes()).hexdigest()))
    manifest = dict(schema=PACKAGES_SCHEMA, requested=requested, packages=packages)
    raw = json.dumps(manifest, sort_keys=True, indent=1).encode()
    (output / 'manifest.json').write_bytes(raw)
    return dict(manifest=str(output / 'manifest.json'), sha256=hashlib.sha256(raw).hexdigest(), count=len(packages))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--guest-status', type=Path, required=True, help="the pinned image's /var/lib/dpkg/status")
    parser.add_argument('--output', type=Path, required=True, help='new directory for the .debs and manifest')
    parser.add_argument('packages', nargs='+')
    args = parser.parse_args(argv)
    if any(not PACKAGE_NAME.fullmatch(name) for name in args.packages):
        parser.error('Debian package names are required')
    rows = resolve(args.guest_status, args.packages)
    if not rows:
        parser.error('the guest already has every requested package')
    print(json.dumps(download(rows, args.output, args.packages)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
