"""Retention excludes live, recently changed and non-cache data."""
import importlib.util
import os
import fcntl
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("storage_hygiene", Path(__file__).parents[1] / "tools/storage_hygiene.py")
hygiene = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hygiene)


class StorageHygieneTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.projects = Path(self.temp.name)
        self.repo = self.projects / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        workspace = self.repo / "nested"
        workspace.mkdir()
        (workspace / "Cargo.toml").write_text("[workspace]\n")
        self.root = workspace / "target/dev-small/incremental"
        self.candidate = self.root / "crate-cache"
        self.candidate.mkdir(parents=True)
        (self.candidate / "cache.bin").write_bytes(b"cache")
        self.config = {"projects_root": str(self.projects), "cache_roots": [str(self.root)], "cache_min_age_days": 2}
        self.future = time.time() + 3 * 86400

    def test_nested_cache_removed_but_sources_and_executable_preserved(self):
        executable = self.root.parent / "app"
        executable.write_bytes(b"selected executable")
        report = hygiene.clean(self.config, apply=True, now=self.future, active_paths=set())
        self.assertEqual(report["cache_dirs_removed"], 1)
        self.assertFalse(self.candidate.exists())
        self.assertTrue(executable.exists())
        self.assertTrue((self.repo / "nested/Cargo.toml").exists())

    def reset(self, **kwargs):
        (self.root.parent/'.cargo-lock').touch(exist_ok=True)
        return hygiene.reset_incremental(self.config, activity_scan=lambda:set(), **kwargs)

    def test_explicit_idle_reset_reclaims_recent_cache_preserves_other_build_data(self):
        executable=self.root.parent/'app';executable.write_bytes(b'kept executable')
        deps=self.root.parent/'deps';deps.mkdir();(deps/'compiled.rlib').write_bytes(b'kept dependency')
        report=self.reset(apply=True,max_bytes=1024)
        self.assertEqual(report['cache_dirs_removed'],1)
        self.assertEqual(report['bytes_removed'],5)
        self.assertTrue(executable.exists());self.assertTrue((deps/'compiled.rlib').exists())

    def test_explicit_reset_keeps_busy_cargo_profile(self):
        lock=self.root.parent/'.cargo-lock';lock.touch()
        with lock.open('r+b') as handle:
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            report=self.reset(apply=True)
        self.assertEqual(report['skipped'],1);self.assertTrue(self.candidate.exists())

    def test_explicit_reset_does_not_treat_its_own_exclusive_lock_as_a_builder(self):
        lock=self.root.parent/'.cargo-lock';lock.touch()
        report=hygiene.reset_incremental(self.config,apply=True,
            activity_scan=lambda:{lock})
        self.assertEqual(report['cache_dirs_removed'],1)
        self.assertFalse(self.candidate.exists())

    def test_explicit_reset_dry_run_and_byte_ceiling_keep_candidate(self):
        report=self.reset(apply=False)
        self.assertTrue(self.candidate.exists());self.assertEqual(report['bytes_removed'],0)
        report=self.reset(apply=True,max_bytes=1)
        self.assertEqual(report['budget_exhausted'],'byte_limit')
        self.assertTrue(self.candidate.exists())

    def test_explicit_reset_keeps_mapped_source_and_refuses_linked_lock(self):
        (self.root.parent/'.cargo-lock').touch()
        report=hygiene.reset_incremental(self.config,apply=True,
            activity_scan=lambda:{self.repo/'active'})
        self.assertTrue(self.candidate.exists());self.assertEqual(report['skipped'],1)
        lock=self.root.parent/'.cargo-lock';lock.unlink();lock.symlink_to(self.repo/'other')
        report=hygiene.reset_incremental(self.config,apply=True,activity_scan=lambda:set())
        self.assertTrue(self.candidate.exists());self.assertEqual(report['errors'],1)

    def test_count_budget_limits_each_pass(self):
        second = self.root / "second-cache"
        second.mkdir()
        (second / "cache.bin").write_bytes(b"cache")
        report = hygiene.clean({**self.config, "max_cache_dirs_per_run": 1}, apply=True,
                               now=self.future, active_paths=set())
        self.assertEqual(report["cache_dirs_removed"], 1)
        self.assertEqual(sum(p.exists() for p in [self.candidate, second]), 1)

    def test_byte_budget_preserves_oversized_cache_without_partial_deletion(self):
        report=hygiene.clean({**self.config,'max_bytes_per_run':4},apply=True,
                             now=self.future,active_paths=set())
        self.assertEqual(report['budget_exhausted'],'byte_limit')
        self.assertEqual(report['bytes_removed'],0)
        self.assertTrue((self.candidate/'cache.bin').exists())

    def test_byte_budget_counts_actual_completed_removal(self):
        second=self.root/'second-cache';second.mkdir();(second/'cache.bin').write_bytes(b'cache')
        report=hygiene.clean({**self.config,'max_bytes_per_run':5},apply=True,
                             now=self.future,active_paths=set())
        self.assertEqual(report['bytes_removed'],5)
        self.assertEqual(report['cache_dirs_removed'],1)
        self.assertEqual(report['budget_exhausted'],'byte_limit')
        self.assertEqual(sum(p.exists() for p in [self.candidate,second]),1)

    def test_entry_and_time_limits_stop_before_removal(self):
        report=hygiene.clean({**self.config,'max_entries_per_run':1},apply=True,
                             now=self.future,active_paths=set())
        self.assertEqual(report['budget_exhausted'],'entry_limit')
        self.assertTrue(self.candidate.exists())
        with patch.object(hygiene.time,'monotonic',side_effect=[0,0,2]):
            report=hygiene.clean({**self.config,'max_seconds_per_run':1},apply=True,
                                 now=self.future,active_paths=set())
        self.assertEqual(report['budget_exhausted'],'time_limit')
        self.assertTrue(self.candidate.exists())

    def test_flat_non_cache_files_consume_entry_budget(self):
        shutil.rmtree(self.candidate)
        for n in range(10):(self.root/('flat-'+str(n))).write_bytes(b'kept')
        report=hygiene.clean({**self.config,'max_entries_per_run':1},apply=True,
                             now=self.future,active_paths=set())
        self.assertEqual(report['budget_exhausted'],'entry_limit')
        self.assertTrue(all((self.root/('flat-'+str(n))).exists() for n in range(10)))

    def test_privileged_projection_callback_is_repeated_before_deletion(self):
        provider=unittest.mock.Mock(side_effect=[set(),{self.repo/'active-task'}])
        report=hygiene.clean(self.config,apply=True,now=self.future,activity_scan=provider)
        self.assertEqual(report['cache_dirs_removed'],0)
        self.assertEqual(provider.call_count,2)
        self.assertTrue(self.candidate.exists())

    def worktree(self):
        def git(*args):
            subprocess.run(['git','-C',str(self.repo),'-c','user.name=fixture',
                            '-c','user.email=fixture@example.invalid','-c','commit.gpgsign=false',
                            *args],check=True,capture_output=True)
        git('add','nested/Cargo.toml');git('commit','-qm','fictional source')
        root=self.projects/'worktrees';root.mkdir();path=root/'finished'
        git('worktree','add','-qb','retired-fixture',str(path))
        config={'projects_root':str(self.projects),'cache_roots':[],
                'worktree_roots':[str(root)],'retired_worktrees':[]}
        hygiene.retire_worktree(config,self.repo,path,'HEAD')
        return path,config

    def test_explicit_integrated_worktree_uses_same_byte_budget(self):
        path,config=self.worktree()
        report=hygiene.clean({**config,'max_bytes_per_run':1},apply=True,
                             now=time.time()+20*86400,activity_scan=lambda:set())
        self.assertEqual(report['budget_exhausted'],'byte_limit')
        self.assertTrue(path.exists());self.assertEqual(len(config['retired_worktrees']),1)

    def test_explicit_clean_integrated_worktree_removal_preserves_base_repo(self):
        path,config=self.worktree()
        report=hygiene.clean(config,apply=True,now=time.time()+20*86400,activity_scan=lambda:set())
        self.assertEqual(report['worktrees_removed'],1)
        self.assertGreater(report['bytes_removed'],0)
        self.assertFalse(path.exists());self.assertTrue((self.repo/'nested/Cargo.toml').exists())

    def test_active_or_mapped_project_is_preserved(self):
        report = hygiene.clean(self.config, apply=True, now=self.future, active_paths={self.root.parent / "app"})
        self.assertEqual(report["cache_dirs_removed"], 0)
        self.assertTrue(self.candidate.exists())

    def test_recent_cache_and_dry_run_are_preserved(self):
        for apply, now in [(True, time.time()), (False, self.future)]:
            report = hygiene.clean(self.config, apply=apply, now=now, active_paths=set())
            self.assertEqual(report["cache_dirs_removed"], 0)
            self.assertTrue(self.candidate.exists())

    def test_symlink_and_release_paths_rejected(self):
        linked = self.root.parent / "linked"
        linked.symlink_to(self.candidate, target_is_directory=True)
        hygiene.clean(self.config, apply=True, now=self.future, active_paths=set())
        self.assertTrue(linked.is_symlink())
        for path in [self.repo / "nested/target/release/incremental", self.root.parent / "deps"]:
            with self.assertRaises(ValueError):
                hygiene.clean({**self.config, "cache_roots": [str(path)]}, active_paths=set())

    def test_failed_host_inspection_prevents_deletion(self):
        with patch.object(hygiene, "process_paths", side_effect=RuntimeError("unavailable")):
            with self.assertRaises(RuntimeError):
                hygiene.clean(self.config, apply=True, now=self.future)
        self.assertTrue(self.candidate.exists())

    @unittest.skipIf(os.getuid() == 0, "root reads every entry")
    def test_scan_ignores_an_ending_process_but_not_an_unreadable_live_one(self):
        def scan(state, threads=1):
            with tempfile.TemporaryDirectory() as temp:
                proc = Path(temp) / "4194999"
                for number in range(threads):
                    (proc / "task" / str(number)).mkdir(parents=True)
                (proc / "stat").write_text(f"4194999 (a) b) {state} 1 1")
                (proc / "cmdline").write_bytes(b"/kept\0")
                (proc / "maps").write_text("")
                (proc / "fd").mkdir(mode=0)
                return subprocess.run([sys.executable, "-B", "-I", "-c",
                                       hygiene.PROCESS_SCAN.replace("'/proc'", repr(temp))],
                                      capture_output=True, text=True)

        self.assertEqual(scan("Z").returncode, 0)
        self.assertIn("PermissionError", scan("S").stderr)
        self.assertIn("PermissionError", scan("Z", threads=2).stderr)

    def test_active_project_appearing_on_final_scan_is_preserved(self):
        with patch.object(hygiene, "process_paths", side_effect=[set(), {self.repo / "new-writer"}]):
            report = hygiene.clean(self.config, apply=True, now=self.future)
        self.assertEqual(report["cache_dirs_removed"], 0)
        self.assertTrue(self.candidate.exists())


class VersionRetirementTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.root = self.home / 'share/daimon-matrix/sdk'
        self.settings = self.home / 'settings'
        self.settings.mkdir()
        self.now = time.time()
        self.versions = [self.version(c * 64, age) for c, age in zip('abcde', (1, 2, 30, 40, 50))]
        self.config = {'projects_root': str(self.home), 'allow_privileged_process_scan': True,
                       'version_roots': [{'root': str(self.root), 'named_in': [str(self.settings)]}]}

    def version(self, name, days):
        path = self.root / name
        (path / 'venv/bin').mkdir(parents=True)
        (path / 'venv/bin/python').symlink_to('/usr/bin/python3')
        imports = path / 'runtime-imports'
        imports.mkdir()
        (imports / 'module.py').write_text('x = 1\n')
        imports.chmod(0o500)
        self.addCleanup(lambda: imports.exists() and imports.chmod(0o700))
        os.utime(path, (self.now - days * 86400,) * 2)
        return path

    def clean(self, active=(), **changes):
        return hygiene.clean({**self.config, **changes}, apply=True, now=self.now,
                             activity_scan=lambda: {Path(p) for p in active})

    def left(self):
        return ''.join(sorted(p.name[0] for p in self.root.iterdir()))

    def test_only_old_versions_nobody_names_or_runs_are_removed(self):
        (self.settings / 'mcp.json').write_text('{"sdk": "%s"}' % ('c' * 64))
        report = self.clean([self.versions[3] / 'venv/bin/python'])
        self.assertEqual(self.left(), 'abcd')
        self.assertEqual((report['versions_removed'], report['skipped'], report['errors']), (1, 2, 0))
        self.assertGreater(report['bytes_removed'], 0)

    def test_links_binary_files_and_block_edges_also_name_a_version(self):
        (self.settings / 'current').symlink_to(self.versions[2])
        (self.settings / 'state.sqlite').write_bytes(
            b'\0' * (1024 * 1024 - 20) + b'd' * 64 + b'\xff')
        self.clean()
        self.assertEqual(self.left(), 'abcd')

    def test_a_process_that_starts_during_the_pass_keeps_its_version(self):
        scans = iter([set(), {self.versions[4] / 'lib'}, set(), set()])
        hygiene.clean(self.config, apply=True, now=self.now, activity_scan=lambda: next(scans))
        self.assertEqual(self.left(), 'abe')

    def test_dry_run_and_recent_versions_are_kept(self):
        report = hygiene.clean(self.config, now=self.now, activity_scan=set)
        self.assertEqual((report['candidates'], self.left()), (3, 'abcde'))
        rule = {**self.config['version_roots'][0], 'min_age_days': 45}
        self.clean(version_roots=[rule])
        self.assertEqual(self.left(), 'abcd')

    def test_a_file_that_cannot_be_read_keeps_every_version(self):
        (self.settings / 'closed.json').write_text('{}')
        with patch.object(Path, 'open', side_effect=PermissionError):
            report = self.clean()
        self.assertEqual((report['errors'], self.left()), (1, 'abcde'))

    def test_a_missing_place_or_another_kind_of_root_stops_before_removal(self):
        rule = self.config['version_roots'][0]
        for bad in ({'named_in': [str(self.home / 'gone')]}, {'named_in': []},
                    {'root': str(self.settings)}, {'named_in': [str(self.home)]}):
            with self.assertRaises(ValueError):
                self.clean(version_roots=[{**rule, **bad}])
        with self.assertRaises(RuntimeError):
            self.clean(allow_privileged_process_scan=False)
        self.assertEqual(self.left(), 'abcde')

    def test_a_removal_that_was_cut_is_finished_by_the_next_pass(self):
        cut = self.root / ('.retired-' + 'f' * 64)
        cut.mkdir()
        self.clean()
        self.assertEqual(self.left(), 'ab')


if __name__ == "__main__":
    unittest.main()
