"""Offline checks for profile training. Run with python3 bench/test_learn.py."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import gather
import learn


class Training(unittest.TestCase):
    def test_every_visit_needs_its_own_counts(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            for way in learn.WAYS:
                (folder / f"{way}-123-1.profraw").write_bytes(b"counts")
            (folder / "site-123-1.profraw").touch()
            (folder / "site-notes.txt").write_bytes(b"notes")
            (folder / "default.profraw").write_bytes(b"counts")
            with self.assertRaisesRegex(SystemExit, "from site"):
                learn.profiles(folder)
            for worker in (1, 2):
                (folder / f"site-123-{worker}.profraw").write_bytes(b"counts")
            groups = learn.profiles(folder)
            self.assertEqual(len(groups["site"]), 2)
            self.assertEqual(sum(map(len, groups.values())), len(learn.WAYS) + 2)
            (folder / "plain-123-1.profraw").unlink()
            with self.assertRaisesRegex(SystemExit, "from plain"):
                learn.profiles(folder)

    def test_one_wrong_answer_stops_the_build(self):
        with patch.object(learn.http.client, "HTTPConnection") as connect:
            connect.return_value.getresponse.return_value.read.return_value = b"short"
            with self.assertRaisesRegex(SystemExit, "forwarded"):
                gather.visit_all(learn.forward, [(0,), (float("inf"),), (0,)])

    def test_waits_for_the_other_visitors_after_a_failure(self):
        finished = []

        def visit(number):
            if number == 1:
                raise ConnectionResetError
            finished.append(number)

        with self.assertRaises(ConnectionResetError):
            gather.visit_all(visit, [(1,), (2,), (3,)])
        self.assertCountEqual(finished, [2, 3])

    def compare(self, visits, differences="", status=0, protocols="123", duplicate=False):
        def client(command, **kwargs):
            folder = Path(command[command.index("--raw") + 1])
            pages = [("one.test", "first", "/"), ("one.test", "next", "/"), ("one.test", "next", "/next?q=1"),
                     ("two.test", "first", "/"), ("two.test", "next", "/")]
            rows = [f"{host}\t{protocol}\t{kind}\t{page}\t1\t1\t30\t30\n"
                    for protocol in protocols for host, kind, page in pages] * 2
            if duplicate:
                rows[2] = rows[1]
            (folder / "times.tsv").write_text("".join(reversed(rows[:visits])))
            (folder / "differences.tsv").write_text(differences)
            return subprocess.CompletedProcess(command, status, stdout="", stderr="diagnostic")

        with tempfile.TemporaryDirectory() as name, patch.object(gather.subprocess, "run", client):
            pages = Path(name) / "pages.txt"
            pages.write_text("# pages\n\nhttps://one.test/\nhttps://one.test/next?q=1#here\nhttps://two.test\nhttps://two.test/\n")
            return gather.checked_visit(["compare", "here", "here", pages], 2, protocols)

    def test_each_host_has_a_first_visit_in_every_round_and_protocol(self):
        self.assertEqual(self.compare(30).returncode, 0)
        self.assertEqual(self.compare(10, protocols="3").returncode, 0)
        with self.assertRaisesRegex(RuntimeError, "29 of 30"):
            self.compare(29)

    def test_a_duplicate_cannot_take_the_place_of_another_page(self):
        with self.assertRaisesRegex(RuntimeError, "9 of 10 visits and 1 extra"):
            self.compare(10, protocols="3", duplicate=True)

    def test_a_successful_exit_can_still_report_a_fault(self):
        with self.assertRaisesRegex(RuntimeError, "FAULT"):
            self.compare(30, "one.test\t2\t-\tFAULT timeout\n")

    def test_a_client_failure_reports_its_output(self):
        with self.assertRaisesRegex(RuntimeError, "diagnostic"):
            self.compare(0, status=2)


if __name__ == "__main__":
    unittest.main()
