#!/usr/bin/env python3
"""Assemble the public contents of a holder drive: programs, guide and sheet.

It takes a relocatable Python (python-build-standalone), a directory where the
accepted Matrix commit was installed with its dependencies (its recorded origin is
what the rollout commands check) and this source tree. No key is involved.
"""
from __future__ import annotations

import argparse
import shutil
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = """import sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent / "site"))
from clusterctl.holder_drive_kit import main
raise SystemExit(main())
"""
UNUSED = ("test", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3", "__pycache__", "site-packages")


def owned(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mtime = 0
    return info


def build(output: Path, python: Path, packages: Path, cluster: Path) -> None:
    output.mkdir()
    stage = output / "stage"
    skip = shutil.ignore_patterns(*UNUSED, "*.a", "tcl[0-9]*", "tk[0-9]*", "itcl[0-9]*", "thread[0-9]*", "pkgconfig")
    shutil.copytree(python / "lib", stage / "python/lib", symlinks=True, ignore=skip)
    (stage / "python/bin").mkdir()
    real = (python / "bin/python3").resolve()
    shutil.copy2(real, stage / "python/bin/python3")
    cache = shutil.ignore_patterns("__pycache__", "tests")
    shutil.copytree(packages, stage / "site", ignore=cache)
    shutil.copytree(cluster / "clusterctl", stage / "site/clusterctl", ignore=cache)
    (stage / "run.py").write_text(RUN)
    with tarfile.open(output / "programas.tar.gz", "w:gz", compresslevel=6) as archive:
        for item in sorted(stage.iterdir()):
            archive.add(item, item.name, filter=owned)
    shutil.rmtree(stage)
    for name in ("LEEME.txt", "llave.sh"):
        shutil.copyfile(HERE / "holder_drive_kit" / name, output / name)
    (output / "guias").mkdir()
    for name in ("distributed-rebirth.md", "holder-drive.md"):
        shutil.copyfile(cluster / "docs/runbooks" / name, output / "guias" / name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "python", "packages", "cluster"):
        parser.add_argument("--" + name, type=Path, required=True)
    build(**vars(parser.parse_args()))
