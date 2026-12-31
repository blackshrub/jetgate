"""Check publication from small field records without running a benchmark."""
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from evidence import every_sample, evidence, verdict
from report import field_results, field_samples
from servers import SERVERS


class Field(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "2").mkdir()
        (self.root / "calm.txt").write_text("clock: 5 2500000 kHz\ncores for everything else: 4\ntoo hot, times: 0\ntoo hot, times: 0\n")
        (self.root / "governor.txt").write_text("5 performance\n")
        (self.root / "topology.csv").write_text("".join(f"{n},0,0,{n}\n" for n in range(5)))
        cpus = {"server": ["0", "1"], "application": ["2"], "wrk": ["3"]}
        header = dict(cores=2, cpus=cpus, sockets={name: ["0"] for name in cpus})
        self.case = "file, 1 KB"
        self.rows = [header]
        for case in (self.case, "file, 1 KB, 8 connections", "file, 64 KB"):
            for name in ("Angie", "jetgate"):
                self.rows.append(dict(case=case, server=name, round=1, cores=2, cpus=cpus["server"], sockets=["0"], threads=1,
                                      connections=8 if case.endswith("connections") else 64, requests=1000, requests_s=1000,
                                      cpu_before_s=0, cpu_after_s=1, cpu_us=1000, busy=0.5, application_busy=0, wrk_busy=0.2,
                                      mhz=2500, others=0, pss_mb=8, p50_ms=1, p90_ms=2, p99_ms=3, p999_ms=4))
        self.failed = dict(case=self.case, failed="Angie", no_responses=True, seconds=[1, 4])

    def write(self, number):
        (self.root / f"2/files-{number}.jsonl").write_text("".join(json.dumps(row) + "\n" for row in self.rows))

    def passes(self):
        out = io.StringIO()
        every_sample(field_samples(self.root)[2], out)
        return [r["pass"] for r in csv.DictReader(io.StringIO(out.getvalue())) if r["server"] == "Angie" and r["load"] == self.case]

    def test_csv_keeps_the_original_pass_after_no_response(self):
        self.write(3)
        self.write(2)
        self.rows[1] = self.failed
        self.write(1)
        self.assertEqual(self.passes(), ["2", "3"])
        cell = evidence(field_samples(self.root)[2])["groups"][0]["loads"][0]["cells"][2]
        self.assertIn("Angie", cell["servers"])
        self.assertNotIn("Angie", cell["silent"])

    def test_a_disturbed_pass_is_neither_a_response_nor_a_failure(self):
        self.write(3)
        self.rows[1]["disturbed"] = True
        self.write(2)
        self.rows[1] = self.failed
        self.write(1)
        self.assertEqual(self.passes(), ["3"])
        table = field_results(self.root)
        self.assertIn("Angie (in 1 of 3 passes)", table)
        self.assertIn("Only disturbed attempts in some passes: Angie", table)

    def test_only_disturbed_attempts_may_stand_among_the_failures(self):
        self.write(1)
        failures = self.root / "failed.txt"
        failures.write_text("results/2/files-1.jsonl: Angie, file, 1 KB, round 1: all attempts disturbed\n")
        self.assertEqual(self.passes(), ["1"])
        failures.write_text(failures.read_text() + "FAILED: files, 2 cores, round 1: exit status 1\n")
        with self.assertRaisesRegex(SystemExit, "resolve the failed runs"):
            self.passes()

    def test_a_pass_cannot_both_succeed_and_fail(self):
        self.rows.append(self.failed)
        self.write(1)
        with self.assertRaisesRegex(SystemExit, "duplicate"):
            field_samples(self.root)

    def test_publication_requires_every_server_that_can_run_the_load(self):
        # A local comparison can select a few servers. Only the publisher needs all of them.
        self.write(1)
        field_samples(self.root)
        with self.assertRaisesRegex(SystemExit, "missing results for .*Caddy"):
            field_samples(self.root, publishing=True)
        for row in self.rows[1::2]:
            for name, (_, _, _, files) in SERVERS.items():
                if files and name != row["server"]:
                    self.rows.append(dict(row, server=name))
        self.rows[1] = self.failed
        self.rows[3]["disturbed"] = True
        self.write(1)
        field_samples(self.root, publishing=True)
        self.rows.append(dict(self.rows[2], server="HAProxy"))
        self.write(1)
        with self.assertRaisesRegex(SystemExit, "unexpected results for HAProxy"):
            field_samples(self.root, publishing=True)
        self.rows.pop()
        self.rows.pop(1)
        self.write(1)
        with self.assertRaisesRegex(SystemExit, "missing results for Angie at file, 1 KB"):
            field_samples(self.root, publishing=True)

    def test_an_unrecognized_load_cannot_disappear_from_the_comparison(self):
        for row in self.rows[-2:]:
            row["case"] = "file, 62 KB"
        self.write(1)
        with self.assertRaisesRegex(SystemExit, "file, 62 KB"):
            field_samples(self.root)

    def test_a_missing_percentile_cannot_remove_a_column_for_every_server(self):
        for key in ("p50_ms", "p90_ms", "p99_ms", "p999_ms"):
            with self.subTest(key=key):
                value = self.rows[1].pop(key)
                self.write(1)
                with self.assertRaisesRegex(SystemExit, key):
                    field_samples(self.root)
                self.rows[1][key] = value

    def test_overlap_needs_three_readings_from_both_servers(self):
        servers = {"jetgate": [[100, 101, 102]], "Angie": [[99, 99]]}
        self.assertEqual(verdict({"servers": servers}, "rate")[2], "level")
        servers["Angie"][0].append(99)
        self.assertEqual(verdict({"servers": servers}, "rate")[2], "ahead")


if __name__ == "__main__":
    unittest.main()
