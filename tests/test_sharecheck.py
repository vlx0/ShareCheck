import os
from pathlib import Path
from runpy import run_path
import stat
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest

core = run_path(str(Path(__file__).resolve().parents[1] / "ShareCheck.pyw"))
scan_folder = core["scan_folder"]


class ShareCheckTests(unittest.TestCase):
    def test_finds_nested_config_keys_and_repo_history(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / ".git").mkdir()
            (root / ".git" / "secrets.json").touch()
            (root / "nested").mkdir()
            (root / "nested" / ".env.local").touch()
            (root / "nested" / "id_ed25519").touch()
            (root / "regular.txt").touch()
            result = scan_folder(root, Event())
            found = {Path(name).as_posix() for name, _ in result.findings}
            self.assertEqual(found, {".git", "nested/.env.local", "nested/id_ed25519"})
            self.assertEqual(result.checked, 5)

    def test_skips_symbolic_links(self):
        with TemporaryDirectory() as folder:
            root = Path(folder, "in")
            root.mkdir()
            outside = Path(folder, "outside")
            outside.mkdir()
            (outside / ".env").touch()
            try:
                os.symlink(outside, root / "link", target_is_directory=True)
            except OSError as error:
                self.skipTest(str(error))
            result = scan_folder(root, Event())
            self.assertEqual([name for name, _ in result.skipped], ["link"])
            self.assertFalse(result.findings)

    def test_flags_hidden_and_reparse_attributes(self):
        attrs = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_HIDDEN)
        self.assertTrue(core["reason_for"]("notes.txt", attrs))
        attrs.st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT
        self.assertTrue(core["is_link"](attrs))

    def test_cancellation_and_limit_are_indicated(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a").touch()
            (root / "b").touch()
            cancel = Event()
            limited = scan_folder(root, cancel, limit=1)
            self.assertEqual(limited.checked, 1)
            self.assertTrue(limited.limit_reached)
            cancel.set()
            self.assertTrue(scan_folder(root, cancel).cancelled)
