import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('sdk_versions', Path(__file__).parents[1] / 'tools/sdk_versions.py')
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)
A, B, C = ('a' * 64, 'b' * 64, 'c' * 64)


class SdkVersions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.root = self.home / 'sdk'
        self.root.mkdir()
        self.put(A), self.put(B)
        self.know({A: 'the way back', B: 'current'})

    def put(self, digest):
        (self.root / digest / 'venv/bin').mkdir(parents=True)
        python = self.root / digest / 'venv/bin/python'
        python.write_text('#!/bin/sh\n')
        python.chmod(0o755)
        (self.root / digest / 'installation.json').write_text(json.dumps({'sdk_digest': digest}))

    def know(self, reasons):
        (self.home / 'list').write_text(json.dumps({str(self.root): reasons}))

    def check(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            return sdk.main([str(self.home / 'list'), str(self.home / 'last')]), out.getvalue()

    def test_each_change_of_what_is_wrong_is_told_once(self):
        self.assertEqual(self.check()[0], 0)
        self.put(C)
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn(C + '  NOT IN THE LIST', out)
        self.assertEqual(self.check(), (0, out))
        (self.root / A).rename(self.home / 'away')
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn(A + '  MISSING  the way back', out)
        self.assertEqual(self.check()[0], 0)
        (self.home / 'away').rename(self.root / A)
        self.assertEqual([self.check()[0], self.check()[0]], [1, 0])
        self.know({A: 'the way back', B: 'current', C: 'the monitor'})
        code, out = self.check()
        self.assertEqual(code, 0)
        self.assertIn(C + '  the monitor', out)
        self.know({A: 'the way back', B: 'current'})
        self.assertEqual(self.check()[0], 1)

    def test_a_change_right_after_another_has_its_own_notice(self):
        self.put(C)
        self.assertEqual(self.check()[0], 1)
        (self.root / A).rename(self.home / 'away')
        code, out = self.check()
        self.assertEqual(code, 0)
        self.assertIn(A + '  MISSING', out)
        self.assertEqual([self.check()[0] for _ in range(3)], [1, 0, 0])

    def test_one_that_is_not_whole(self):
        receipt, python = self.root / A / 'installation.json', self.root / A / 'venv/bin/python'
        for bad in ('', '[]', '{}', json.dumps({'sdk_digest': C})):
            receipt.write_text(bad)
            self.assertIn(A + '  NOT WHOLE', self.check()[1])
        receipt.write_text(json.dumps({'sdk_digest': A}))
        self.assertNotIn('NOT WHOLE', self.check()[1])
        python.chmod(0o644)
        self.assertIn(A + '  NOT WHOLE', self.check()[1])
        python.unlink()
        python.mkdir()
        self.assertIn(A + '  NOT WHOLE', self.check()[1])

    def test_a_link_is_not_a_version(self):
        (self.root / 'current').symlink_to(B)
        (self.root / C).symlink_to(B)
        self.assertEqual(self.check()[0], 0)
        self.know({A: 'the way back', B: 'current', C: 'a link'})
        self.assertIn(C + '  MISSING', self.check()[1])

    def test_a_list_or_a_root_it_cannot_read_fails_every_time(self):
        for bad in ({A: ' '}, {'x': 'why'}, {A: None}):
            self.know(bad)
            for _ in range(2):
                with self.assertRaises(SystemExit):
                    self.check()
        (self.home / 'list').write_text(json.dumps({str(self.home / 'none'): {}}))
        for _ in range(2):
            with self.assertRaises(OSError):
                self.check()


if __name__ == '__main__':
    unittest.main()
