import os
import tempfile
import unittest
from pathlib import Path

from lanctl import files


class PathSafetyTests(unittest.TestCase):
    def test_safe_paths(self):
        self.assertEqual(files.sanitize_relative_path("Folder/a.txt"), Path("Folder/a.txt"))
        self.assertEqual(
            files.sanitize_relative_path("Folder\\sub\\b.bin"), Path("Folder/sub/b.bin")
        )
        self.assertEqual(files.sanitize_relative_path("  name.txt "), Path("name.txt"))

    def test_unsafe_paths(self):
        for name in (
            "",
            "/etc/passwd",
            "\\Windows\\x",
            "C:\\Windows\\x",
            "../escape.txt",
            "Folder/../../escape.txt",
            "Folder/..\\escape.txt",
            "\x00bad",
        ):
            with self.subTest(name=name):
                self.assertIsNone(files.sanitize_relative_path(name))

    def test_reserved_and_invalid(self):
        self.assertEqual(files.sanitize_relative_path("CON.txt"), Path("_CON.txt"))
        self.assertEqual(files.sanitize_relative_path("a:b?c.txt"), Path("a_b_c.txt"))
        self.assertEqual(files.sanitize_relative_path("trail. "), Path("trail"))

    def test_unique_path(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            target = folder / "a.txt"
            self.assertEqual(files.unique_path(target), target)
            target.write_text("x")
            self.assertEqual(files.unique_path(target), folder / "a (2).txt")
            (folder / "a (2).txt").write_text("x")
            self.assertEqual(files.unique_path(target), folder / "a (3).txt")


class ScanTests(unittest.TestCase):
    def test_scan_files_and_folder(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "send"
            (src / "sub").mkdir(parents=True)
            (src / "a.txt").write_bytes(b"hello")
            (src / "sub" / "b.bin").write_bytes(b"x" * 60000)
            (src / "empty").mkdir()
            result = files.scan_sources([src])
            self.assertEqual(result.total_bytes, 60005)
            rels = {item.relative for item in result.files}
            self.assertEqual(rels, {"send/a.txt", "send/sub/b.bin"})
            self.assertEqual(result.errors, [])
            self.assertEqual(
                next(item.size for item in result.files if item.relative.endswith("b.bin")),
                60000,
            )

    def test_scan_single_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "single.txt"
            path.write_text("abc")
            result = files.scan_sources([path])
            self.assertEqual(len(result.files), 1)
            self.assertEqual(result.files[0].relative, "single.txt")
            self.assertEqual(result.total_bytes, 3)

    def test_human_size(self):
        self.assertEqual(files.human_size(0), "0 B")
        self.assertEqual(files.human_size(1024), "1.0 KB")
        self.assertIn("MB", files.human_size(5 * 1024 * 1024))


if __name__ == "__main__":
    unittest.main(verbosity=2)
