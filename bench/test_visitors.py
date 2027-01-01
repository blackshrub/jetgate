"""Offline check for the compression inputs. Run with python3 bench/test_visitors.py."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class Visitors(unittest.TestCase):
    def test_a_smaller_set_never_contains_pages_from_the_previous_one(self):
        with tempfile.TemporaryDirectory() as folder:
            texts = Path(folder)
            out = texts / "pages"
            for name in ("html-4k-2", "html-16k-4", "html-64k-0"):
                (texts / f"{name}.html").write_text("<html><head></head><body><main></main></body></html>")

            def make(count):
                return subprocess.run([sys.executable, Path(__file__).with_name("visitors.py"), texts, out, str(count)],
                                      capture_output=True, text=True)

            for count in (1, 2, 2):
                made = make(count)
                self.assertEqual(made.returncode, 0, made.stderr)
                for name in ("8", "25", "72", "json"):
                    self.assertEqual(len(list((out / name).iterdir())), count)
            # Only the last folder still has a second page. The others must remain untouched too.
            for name in ("8", "25", "72"):
                (out / name / "1.html").unlink()
            first = out / "8/0.html"
            first.write_text("previous")
            smaller = make(1)
            self.assertNotEqual(smaller.returncode, 0)
            self.assertIn("1.json", smaller.stderr)
            self.assertEqual(first.read_text(), "previous")


if __name__ == "__main__":
    unittest.main()
