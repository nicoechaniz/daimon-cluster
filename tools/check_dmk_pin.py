"""The commit of DMK that the projection contract v2 names is one, and is a release."""

import re
import subprocess
import sys
from pathlib import Path

REPO = "https://github.com/AlterMundi/daimon-memory-kit"
HOST = "clusterctl/matrix_host.py"
VECTORS = "tests/fixtures/dm034-vector-v2.json"

contract = re.search(
    r'"DMK": _projection_contract\(\s*"v2", "DMK", "([0-9a-f]{40})"', Path(HOST).read_text()
)
if contract is None:
    sys.exit(f"{HOST} names no commit of DMK for the projection contract v2")
pin = contract[1]
named = set(re.findall(r'"dmk_commit":\s*"([^"]*)"', Path(VECTORS).read_text()))
if named != {pin}:
    sys.exit(f"{VECTORS} names {sorted(named)}, and {HOST} names {pin}")
listed = subprocess.run(
    ["git", "ls-remote", "--tags", REPO],
    check=True,
    capture_output=True,
    text=True,
    timeout=120,
).stdout
if pin not in {line.split()[0] for line in listed.splitlines()}:
    sys.exit(
        f"{pin} is no release of DMK. Move it to the commit of the tag in {HOST}, "
        f"and copy the vectors of daimon-matrix at that commit again to {VECTORS}"
    )
print(f"{pin} is a release of DMK, and the only one that is named")
