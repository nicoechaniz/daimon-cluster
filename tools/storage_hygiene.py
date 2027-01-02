#!/usr/bin/env python3
"""Prune compiler caches, retired worktrees and installed versions nobody names; dry run by default."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time


PROCESS_SCAN = """
import json, os, re, time
from pathlib import Path
paths = set()
# An installed SDK can be selected without being open or mapped.
def selected(data):
    found = re.findall(rb'/[^\\0\\s:;"\\x27]*/daimon-matrix/sdk/[0-9a-f]{64}', data)
    paths.update(os.fsdecode(path) for path in found)
for base, _, names in os.walk('/etc/systemd/system'):
    for name in names:
        try: selected((Path(base) / name).read_bytes())
        except FileNotFoundError: pass
def ended(proc):
    # Between its last instruction and its reaping a process has no files, but
    # its entries fail with ESRCH, or with EACCES for the root of a guest.
    for _ in range(20):
        try:
            state = (proc / 'stat').read_text().rpartition(')')[2].split()[0]
            # Other threads of a finished leader can still hold files.
            if state in 'ZX' and len(os.listdir(proc / 'task')) == 1: return True
        except (FileNotFoundError, ProcessLookupError): return True
        time.sleep(.01)
    return False
for proc in Path('/proc').iterdir():
    if not proc.name.isdigit() or int(proc.name) == os.getpid():
        continue
    try:
        for name in ('cwd', 'exe'):
            try: paths.add(os.readlink(proc / name).removesuffix(' (deleted)'))
            except FileNotFoundError: pass
        for arg in (proc / 'cmdline').read_bytes().split(b'\\0'):
            if arg.startswith(b'/'): paths.add(os.fsdecode(arg))
        try: selected((proc / 'environ').read_bytes())
        except (FileNotFoundError, ProcessLookupError): pass  # a kernel thread has none
        for line in (proc / 'maps').read_text().splitlines():
            fields = line.split(None, 5)
            if len(fields) == 6 and fields[5].startswith('/'):
                paths.add(fields[5].removesuffix(' (deleted)'))
        for fd in (proc / 'fd').iterdir():
            try:
                value = os.readlink(fd).removesuffix(' (deleted)')
                if value.startswith('/'): paths.add(value)
            except FileNotFoundError: pass
    except FileNotFoundError: pass
    except (PermissionError, ProcessLookupError):
        if not ended(proc): raise
print(json.dumps(sorted(paths)))
"""


def process_paths(allow_privileged=False, proc_root=Path("/proc")):
    """Check process paths without logging their contents.

    The optional read-only privileged scan covers the entire host. Otherwise,
    inaccessible processes belonging to this user stop cleanup. Exited processes
    are ignored. Other users' directories are ineligible for cleanup.
    """
    if allow_privileged:
        # Fixed, isolated, read-only code. Deletion remains unprivileged.
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "--", "/usr/bin/python3", "-I", "-c", PROCESS_SCAN],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode:
            raise RuntimeError("Process activity could not be checked")
        return {Path(p) for p in json.loads(result.stdout)}
    paths = set()
    for proc in proc_root.iterdir():
        if not proc.name.isdigit() or int(proc.name) == os.getpid():
            continue
        try:
            if proc.stat().st_uid != os.getuid():
                continue
            for name in ("cwd", "exe"):
                try:
                    paths.add(Path(os.readlink(proc / name)))
                except FileNotFoundError:
                    pass
            for arg in (proc / "cmdline").read_bytes().split(b"\0"):
                if arg.startswith(b"/"):
                    paths.add(Path(os.fsdecode(arg)))
            for line in (proc / "maps").read_text().splitlines():
                fields = line.split(None, 5)
                if len(fields) == 6 and fields[5].startswith("/"):
                    paths.add(Path(fields[5].removesuffix(" (deleted)")))
            for fd in (proc / "fd").iterdir():
                try:
                    paths.add(Path(os.readlink(fd)))
                except FileNotFoundError:
                    pass
        except (FileNotFoundError, ProcessLookupError):
            pass
        except PermissionError:
            raise RuntimeError("Process activity could not be checked") from None
    return paths


def in_use(path, paths):
    return any(p == path or p.is_relative_to(path) for p in paths)


def old_enough(path, cutoff):
    """Keep symlinks, foreign-owned files and anything recently changed."""
    def eligible(entry):
        stat = entry.lstat()
        return (not entry.is_symlink() and stat.st_uid == os.getuid()
                and max(stat.st_mtime, stat.st_ctime) < cutoff)

    def raise_error(error):
        raise error

    if not eligible(path):
        return False
    for directory, dirs, files in os.walk(path, followlinks=False, onerror=raise_error):
        if any(not eligible(Path(directory) / name) for name in dirs + files):
            return False
    return True


class CleanupBudget(RuntimeError):
    """A safe finite-pass stop, never permission to remove a large candidate."""


def inspect_entry(budget):
    budget['entries'] += 1
    if budget['entries'] > budget['max_entries']:
        raise CleanupBudget('entry_limit')
    if time.monotonic() >= budget['deadline']:
        raise CleanupBudget('time_limit')


def eligible_bytes(path, cutoff, budget):
    total = 0
    def eligible(entry):
        nonlocal total
        inspect_entry(budget)
        info=entry.lstat()
        if (stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid()
                or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
                or max(info.st_mtime,info.st_ctime)>=cutoff):
            return False
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
            if total > budget['remaining_bytes']:
                raise CleanupBudget('byte_limit')
        return True
    if not eligible(path):
        return None
    def error(value):raise value
    for directory,dirs,files in os.walk(path,followlinks=False,onerror=error):
        if any(not eligible(Path(directory)/name) for name in dirs+files):
            return None
    return total


VERSION = re.compile(r'[0-9a-f]{64}')
REMOVING = '.removing-'


class PlacesChanged(RuntimeError):
    """What names the versions moved while it was being read: nothing was learnt."""


def named_versions(names, places, budget):
    """Which of NAMES, versions named by their digest, some file under PLACES mentions.

    Any mention counts, in whatever kind of file, links included. What cannot be
    read stops the pass: it could be the one that names a version in use. What
    vanishes between its listing and its reading was perhaps replaced, and then
    everything is read again.
    """
    def mentions():
        found = set()
        def fail(error):
            raise error
        def look(path):
            inspect_entry(budget)
            if path.is_symlink():
                found.update(VERSION.findall(os.readlink(path)))
                found.update(VERSION.findall(str(path.resolve())))
                if not path.is_file():
                    return
            elif not stat.S_ISREG(path.lstat().st_mode):
                return
            with path.open('rb') as source:
                tail = b''
                while block := source.read(1024 * 1024):
                    if time.monotonic() >= budget['deadline']:
                        raise CleanupBudget('time_limit')
                    text = tail + block
                    # A digest inside a longer run of hex still counts as a mention.
                    found.update(n for n in names if n.encode() in text)
                    tail = text[-63:]
        for place in places:
            # A configured place has to lead to something, or its evidence is gone.
            place.resolve(strict=True)
            look(place)
            if place.is_dir():
                for directory, dirs, files in os.walk(place, onerror=fail):
                    for name in files + [d for d in dirs if (Path(directory) / d).is_symlink()]:
                        look(Path(directory) / name)
        return found & names
    for _ in range(3):
        try:
            return mentions()
        except FileNotFoundError:
            pass
    raise PlacesChanged


def version_bytes(path, budget):
    """Size of an installed version; its links are its own and are never followed."""
    def fail(error):
        raise error
    total = 0
    for directory, dirs, files in os.walk(path, onerror=fail):
        for entry in [Path(directory), *(Path(directory) / name for name in files)]:
            inspect_entry(budget)
            info = entry.lstat()
            if info.st_uid != os.getuid():
                return None
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
                if total > budget['remaining_bytes']:
                    raise CleanupBudget('byte_limit')
    return total


def delete_version(path):
    # Its receipt goes first: what keeps one is whole and can go back to its name.
    (path / 'installation.json').unlink(missing_ok=True)
    # Qualified import trees are installed read-only, and a directory has to be
    # writable to be emptied.
    for directory, _, _ in os.walk(path):
        os.chmod(directory, 0o700)
    shutil.rmtree(path)


def retire_version(path, old_enough, used):
    """Take one version out of its name, look again, and only then delete it.

    Whoever selects it meanwhile is seen by that last look, and it goes back.
    An installer holds the same lock, and finds the name free once it is out.
    """
    before = path.lstat()
    with (path / 'lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        now = path.lstat()
        if (now.st_ino, now.st_dev) != (before.st_ino, before.st_dev) or not old_enough(path):
            return False
        aside = path.with_name(REMOVING + path.name)
        path.rename(aside)
        unused = False
        try:
            unused = not used({path.name})
        finally:
            if not unused and not path.exists():
                aside.rename(path)
        if unused:
            delete_version(aside)
        return unused


def retire_versions(rule, now, apply, scan, budget, report):
    """Remove, one in each pass, a version that no process uses and no file names."""
    root, places, keep, days = rule
    def recent(path):
        return path.lstat().st_mtime >= now - days * 86400
    def used(names):
        running = {n for p in scan() for n in VERSION.findall(str(p))}
        return names & (running | named_versions(names, places, budget))
    inside = [d for d in root.iterdir() if d.is_dir() and not d.is_symlink()]
    cut = [d for d in inside if d.name.startswith(REMOVING)
           and VERSION.fullmatch(d.name.removeprefix(REMOVING))]
    if apply:
        for path in list(cut):
            own = root / path.name.removeprefix(REMOVING)
            if (path / 'installation.json').exists() and not own.exists():
                path.rename(own)
                cut.remove(path)
                inside.append(own)
    versions = sorted((d for d in inside if VERSION.fullmatch(d.name)),
                      key=lambda d: d.stat().st_mtime, reverse=True)
    old = [d for d in versions[keep:] if not recent(d)]
    if not cut and not old:
        return
    # Also before finishing a removal that was cut: without this evidence nothing goes.
    busy = used({d.name for d in old})
    report['skipped'] += len(busy)
    for path in cut + [d for d in reversed(old) if d.name not in busy]:
        size = version_bytes(path, budget)
        if size is None or path in cut and in_use(path, scan()):
            report['skipped'] += 1
            continue
        report['candidates'] += 1
        if not apply:
            continue
        if path in cut:
            delete_version(path)
        elif not retire_version(path, lambda p: not recent(p), used):
            report['skipped'] += 1
            continue
        report['versions_removed'] += 1
        report['bytes_removed'] += size
        budget['remaining_bytes'] -= size
        return


def version_rules(config):
    rules = []
    for item in config.get('version_roots', []):
        root, places = configured_path(item['root']), [configured_path(p) for p in item['named_in']]
        keep, days = int(item.get('keep_newest', 2)), float(item.get('min_age_days', 2))
        # Without every place that can name a version, one in use would look unused;
        # two rules for one root would each ignore what the other protects.
        if (root.parts[-2:] != ('daimon-matrix', 'sdk') or not root.is_dir()
                or root.resolve() != root or any(root == other[0] for other in rules)
                or not places or not all(p.exists() for p in places)
                or any(root.is_relative_to(p.resolve()) for p in places)
                or keep < 1 or days < 1):
            raise ValueError('Invalid version retirement')
        rules.append((root, places, keep, days))
    if rules and not config.get('allow_privileged_process_scan'):
        raise RuntimeError('Version cleanup requires complete host process inspection')
    return rules


def configured_path(value):
    return Path(value).expanduser().absolute()


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True,
        timeout=10, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
    )


def worktrees(repo):
    result = git(repo, "worktree", "list", "--porcelain", "-z")
    if result.returncode:
        raise RuntimeError("Worktree inventory unavailable")
    entries, entry = [], {}
    for field in result.stdout.split("\0"):
        if not field:
            if entry:
                entries.append(entry)
                entry = {}
        else:
            key, _, value = field.partition(" ")
            entry[key] = value
    if entry:
        entries.append(entry)
    return entries


def validate_worktree(config, item, projects):
    repo, path = (configured_path(item[k]) for k in ("repo", "path"))
    roots = [configured_path(p) for p in config.get("worktree_roots", [])]
    if (repo.parent != projects or repo.resolve() != repo or path == repo
            or path.resolve() != path or path in (projects, Path("/"))
            or not any(path != r and path.is_relative_to(r) for r in roots)
            or not item["branch"].startswith("refs/heads/")
            or not item["commit"] or not item["integration_ref"]
            or float(item["retired_at"]) <= 0):
        raise ValueError("Invalid explicit worktree retirement")
    return repo, path


def unchanged_and_integrated(item):
    repo, path = configured_path(item["repo"]), configured_path(item["path"])
    entry = next((w for w in worktrees(repo) if w["worktree"] == str(path)), {})
    if ("locked" in entry or entry.get("branch") != item["branch"]
            or entry.get("HEAD") != item["commit"] or not (path / ".git").is_file()):
        return False
    branch = git(repo, "rev-parse", "--verify", item["branch"])
    status = git(path, "status", "--porcelain", "--untracked-files=all", "--ignored")
    integrated = git(repo, "merge-base", "--is-ancestor", item["commit"], item["integration_ref"])
    return (branch.returncode == 0 and branch.stdout.strip() == item["commit"]
            and status.returncode == 0 and not status.stdout.strip()
            and integrated.returncode == 0)


def retire_worktree(config, repo, path, integration_ref):
    projects, _ = validate_roots(config)
    repo, path = configured_path(repo), configured_path(path)
    entry = next((w for w in worktrees(repo) if w["worktree"] == str(path)), {})
    item = {"repo": str(repo), "path": str(path), "branch": entry.get("branch", ""),
            "commit": entry.get("HEAD", ""), "integration_ref": integration_ref,
            "retired_at": time.time()}
    validate_worktree(config, item, projects)
    if not unchanged_and_integrated(item):
        raise ValueError("Retirement requires a clean, unlocked, integrated worktree")
    items = config.setdefault("retired_worktrees", [])
    if not any(i["path"] == str(path) for i in items):
        items.append(item)


def validate_roots(config):
    projects = configured_path(config["projects_root"])
    if (projects == Path("/") or not projects.is_dir()
            or projects.resolve() != projects):
        raise ValueError("Projects must be a real directory")
    roots = [configured_path(p) for p in config.get("cache_roots", [])]
    # Validate the entire configuration before any deletion. No arbitrary paths,
    # environments, databases, snapshots or release builds are allowed.
    for root in roots:
        relative = root.relative_to(projects)
        workspace = root.parent.parent.parent
        owner = git(workspace, "rev-parse", "--show-toplevel")
        if (len(relative.parts) < 4
                or relative.parts[-3] != "target"
                or relative.parts[-2] not in ("debug", "dev-small")
                or relative.parts[-1] != "incremental"
                or root.resolve() != root
                or not (workspace / "Cargo.toml").is_file()
                or owner.returncode or not configured_path(owner.stdout.strip()).is_relative_to(projects)):
            raise ValueError("Only explicit Cargo debug incremental caches inside Projects are allowed")
    if not shutil.rmtree.avoids_symlink_attacks:
        raise RuntimeError("Safe directory removal is unavailable")
    for item in config.get("retired_worktrees", []):
        validate_worktree(config, item, projects)
    return projects, roots


def clean(config, apply=False, now=None, active_paths=None, activity_scan=None):
    days = int(config.get("min_age_days", 14))
    cache_days = int(config.get("cache_min_age_days", days))
    if days < 7 or cache_days < 2:
        raise ValueError("Minimum worktree retention is seven days; cache retention is two days")
    max_cache_dirs = int(config.get("max_cache_dirs_per_run", 100))
    if not 1 <= max_cache_dirs <= 1000:
        raise ValueError("Cache removal budget must be between one and 1000 directories")
    max_bytes=int(config.get('max_bytes_per_run',1024**3))
    max_entries=int(config.get('max_entries_per_run',100000))
    seconds=float(config.get('max_seconds_per_run',120))
    if not 1 <= max_bytes <= 4*1024**3 or not 1<=max_entries<=1000000 or not 0<seconds<=300:
        raise ValueError('Explicit finite cleanup budgets required')
    if activity_scan is not None and active_paths is not None:
        raise ValueError('Select one activity evidence route')
    budget={'remaining_bytes':max_bytes,'max_entries':max_entries,'entries':0,
            'deadline':time.monotonic()+seconds}
    projects, roots = validate_roots(config)
    rules = version_rules(config)
    cutoff = (time.time() if now is None else now) - days * 86400
    def scan():
        return (activity_scan() if activity_scan is not None else
                process_paths(allow_privileged=config.get("allow_privileged_process_scan", False))
                if active_paths is None else active_paths)

    if config.get("retired_worktrees") and active_paths is None and activity_scan is None and not config.get("allow_privileged_process_scan"):
        raise RuntimeError("Worktree cleanup requires complete host process inspection")
    active = scan()
    cache_cutoff = (time.time() if now is None else now) - cache_days * 86400
    report = {"apply": apply, "cache_dirs_removed": 0, "candidates": 0,
              "worktrees_removed": 0, "versions_removed": 0, "skipped": 0, "errors": 0,
              "bytes_removed":0,"budget_exhausted":None,
              "free_bytes_before": shutil.disk_usage(projects).free}
    for item in list(config.get("retired_worktrees", [])):
        repo, path = validate_worktree(config, item, projects)
        try:
            if (not path.exists() or float(item["retired_at"]) >= cutoff
                    or in_use(path, active) or eligible_bytes(path, cutoff,budget) is None
                    or not unchanged_and_integrated(item)):
                report["skipped"] += 1
                continue
            report["candidates"] += 1
            if apply:
                size=eligible_bytes(path, cutoff,budget)
                if (in_use(path, scan()) or size is None
                        or not unchanged_and_integrated(item)):
                    report["skipped"] += 1
                    continue
                # Git's non-forced removal performs its own final dirty check.
                result = git(repo, "worktree", "remove", str(path))
                if result.returncode:
                    report["errors"] += 1
                else:
                    report["worktrees_removed"] += 1
                    report['bytes_removed']+=size;budget['remaining_bytes']-=size
                    config["retired_worktrees"].remove(item)
        except CleanupBudget as error:
            report['budget_exhausted']=str(error);break
        except (OSError, subprocess.TimeoutExpired):
            report["errors"] += 1
    for root in roots:
        if report['budget_exhausted']:break
        if not root.exists():
            continue
        workspace = root.parent.parent.parent
        owner = configured_path(git(workspace, "rev-parse", "--show-toplevel").stdout.strip())
        if in_use(owner, active):
            report["skipped"] += 1
            continue
        for candidate in root.iterdir():
            if report["cache_dirs_removed"] >= max_cache_dirs:
                break
            try:
                # Count non-directory root entries too: a cache full of flat
                # files must not bypass the entry/time bound while being kept.
                inspect_entry(budget)
                if not candidate.is_dir() or eligible_bytes(candidate, cache_cutoff,budget) is None:
                    report["skipped"] += 1
                    continue
                report["candidates"] += 1
                if apply:
                    current = scan()
                    size=eligible_bytes(candidate,cache_cutoff,budget)
                    if (in_use(owner, current) or root.resolve() != root
                            or size is None):
                        report["skipped"] += 1
                        continue
                    shutil.rmtree(candidate)
                    report["cache_dirs_removed"] += 1
                    report['bytes_removed']+=size;budget['remaining_bytes']-=size
            except CleanupBudget as error:
                report['budget_exhausted']=str(error);break
            except OSError:
                report["errors"] += 1
    for rule in rules:
        if report['budget_exhausted']: break
        try:
            retire_versions(rule, time.time() if now is None else now, apply, scan, budget, report)
        except CleanupBudget as error:
            report['budget_exhausted'] = str(error)
        except PlacesChanged:
            report['skipped'] += 1
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            # What was already removed is still told.
            report['errors'] += 1
    report["free_bytes_after"] = shutil.disk_usage(projects).free
    report['entries_inspected']=budget['entries']
    return report


def save_config(path, config):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(config, indent=2) + "\n")
    temporary.replace(path)


def reset_incremental(config, apply=False, max_bytes=4*1024**3, activity_scan=None):
    """Explicit operator relief of idle incremental data, including recent caches.

    Cargo's profile lock stays held through deletion. This does not clean deps,
    executables, environments, worktrees or retained application state.
    """
    if not 1 <= max_bytes <= 256*1024**3:
        raise ValueError('Incremental reset requires a finite byte limit <=256GiB')
    if config.get('retired_worktrees'):
        raise ValueError('Incremental reset cannot retire worktrees')
    projects, roots = validate_roots(config)
    scan = activity_scan or (lambda: process_paths(
        allow_privileged=config.get('allow_privileged_process_scan', False)))
    budget={'remaining_bytes':max_bytes,'max_entries':2000000,'entries':0,
            'deadline':time.monotonic()+240}
    report={'apply':apply,'mode':'explicit_idle_incremental_reset','cache_dirs_removed':0,
            'bytes_removed':0,'skipped':0,'errors':0,'budget_exhausted':None,
            'free_bytes_before':shutil.disk_usage(projects).free}
    for root in roots:
        if not root.exists():
            continue
        owner=configured_path(git(root.parent.parent.parent,'rev-parse','--show-toplevel').stdout.strip())
        lock_path=root.parent/'.cargo-lock'
        try:
            # Never create or follow a substituted profile lock.
            fd=os.open(lock_path,os.O_RDWR|os.O_NOFOLLOW)
            with os.fdopen(fd,'r+b') as lock:
                info=os.fstat(lock.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                    raise ValueError('Own regular Cargo profile lock required')
                try:
                    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:
                    report['skipped']+=1
                    continue
                # The privileged observer also sees this cleaner's lock FD.
                # Exclusivity already rules out another Cargo owner of that FD;
                # all other process evidence remains a reason to preserve data.
                if in_use(owner,scan()-{lock_path}):
                    report['skipped']+=1
                    continue
                cutoff=time.time()
                for candidate in root.iterdir():
                    inspect_entry(budget)
                    if not candidate.is_dir() or candidate.is_symlink():
                        report['skipped']+=1
                        continue
                    original=candidate.lstat()
                    size=eligible_bytes(candidate,cutoff,budget)
                    if size is None:
                        report['skipped']+=1
                        continue
                    if apply:
                        current=candidate.lstat()
                        if ((current.st_dev,current.st_ino,current.st_ctime_ns) !=
                                (original.st_dev,original.st_ino,original.st_ctime_ns)):
                            raise RuntimeError('Incremental candidate changed under profile lock')
                        shutil.rmtree(candidate)
                        budget['remaining_bytes']-=size
                        report['cache_dirs_removed']+=1
                        report['bytes_removed']+=size
        except CleanupBudget as error:
            report['budget_exhausted']=str(error)
            break
        except RuntimeError:
            report['errors']+=1
            break
        except OSError:
            report['errors']+=1
    report['free_bytes_after']=shutil.disk_usage(projects).free
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--retire-worktree", type=Path)
    parser.add_argument("--repo", type=Path)
    parser.add_argument("--integration-ref", default="refs/remotes/origin/HEAD")
    parser.add_argument('--reset-incremental',action='store_true',
                        help='Explicit idle-cache relief under Cargo profile locks; not routine retention')
    parser.add_argument('--max-reset-bytes',type=int,default=4*1024**3)
    args = parser.parse_args()
    if args.retire_worktree and (args.apply or not args.repo):
        parser.error("Retirement requires --repo and cannot be combined with --apply")
    if args.reset_incremental and args.retire_worktree:
        parser.error('Incremental reset cannot retire worktrees')
    os.umask(0o077)
    try:
        with args.config.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            config = json.loads(args.config.read_text())
            if args.retire_worktree:
                retire_worktree(config, args.repo, args.retire_worktree, args.integration_ref)
                save_config(args.config, config)
                report = {"status": "registered_finished_worktree"}
            elif args.reset_incremental:
                report=reset_incremental(config,apply=args.apply,max_bytes=args.max_reset_bytes)
            else:
                report = clean(config, apply=args.apply)
                if report["worktrees_removed"]:
                    save_config(args.config, config)
        print(json.dumps(report, sort_keys=True))
        return 1 if report.get("errors") or report.get('budget_exhausted') else 0
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        # No process contents or private filesystem paths in the journal.
        print(json.dumps({"status": "kept", "reason": type(error).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
