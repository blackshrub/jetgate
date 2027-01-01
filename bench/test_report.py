"""Check publication from small field records without running a benchmark."""
import contextlib
import csv
import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from common import TRIES
from evidence import cases_for, every_sample, evidence, shown, verdict
from field_summary import summarize
from pictures import OURS, PHONE, WIDE, every, hero, upgrades
from publish import pair
from report import field_results, field_samples, field_tables
from servers import SERVERS


class Upgrades(unittest.TestCase):
    def test_duration_and_losses_come_from_the_run(self):
        servers = [{"name": name, "with": {"rate": rate}, "without": {"rate": rate}} for name, rate in [(OURS, 20), ("other", 10)]]
        for width in (WIDE, PHONE):
            for lost, words in [(0, "No request"), (1, "1 request"), (3, "3 requests")]:
                run = dict(seconds=8, answered=0, lost=lost, tenths=[0] * 80, changes=[1], upgrades=[2])
                self.assertIn(f"{words} lost during upgrades", hero(width, servers, 2, run))
                without = hero(width, servers, 2, dict(run, upgrades=[]))
                self.assertIn(f"{words} lost under load", without)
                self.assertNotIn("during upgrades", without)
                picture = upgrades(width, run)
                self.assertIn("8 seconds under load", picture)
                self.assertIn(f"{words} {'were' if lost > 1 else 'was'} lost.", picture)
                self.assertIn("during 1 reload and 1 takeover.", picture)
                self.assertIn(">reload</text>", picture)
            sparse = run | dict(seconds=60, answered=1, tenths=[1] + [0] * 599)
            self.assertIn("One minute under load", upgrades(width, sparse))
            self.assertIn("during 3 reloads and 1 takeover.", upgrades(width, run | dict(changes=[1, 1.5, 1.8])))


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

    def test_a_chart_with_one_group_or_no_comparable_loads(self):
        self.write(1)
        data = evidence(field_samples(self.root)[2])
        group, = data["groups"]
        for width in (WIDE, PHONE):
            self.assertIn(group["title"], every(width, data, "rate"))
            empty = every(width, data | {"groups": []}, "rate")
            self.assertIn("0 ahead, 0 level, 0 behind", empty)

    def test_memory_is_in_binary_units(self):
        self.write(1)
        self.assertIn("Peak memory (MiB)", field_results(self.root))
        self.assertEqual(shown(1.75, "memory"), "1.75 MiB")

    def test_the_main_table_also_requires_an_answer_for_each_connection_to_compare_memory(self):
        one = self.rows[1]
        runs = {(2, "without"): ({(self.case, "Angie"): [one]}, {})}
        self.assertEqual(pair(runs, 2, "without")[1], {"Angie": one["pss_mb"]})
        one["requests"] = one["connections"] - 1
        with self.assertRaisesRegex(SystemExit, "Angie.*Repeat without on 2 cores"):
            pair(runs, 2, "without")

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
        self.rows[1:2] = [self.rows[1] | {"disturbed": True}] * TRIES
        self.write(2)
        self.rows[1:1 + TRIES] = [self.failed]
        self.write(1)
        self.assertEqual(self.passes(), ["3"])
        table = field_results(self.root)
        self.assertIn("Angie (in 1 of 3 passes)", table)
        self.assertIn("Only disturbed attempts in some passes: Angie", table)

    def test_a_silent_pass_does_not_hide_a_disturbed_one(self):
        self.rows[1:2] = [self.rows[1] | {"disturbed": True}] * TRIES
        self.write(2)
        self.rows[1:1 + TRIES] = [self.failed]
        self.write(1)
        table = field_results(self.root)
        self.assertEqual(table.count("Angie (in 1 of 2 passes)"), 2)
        self.assertIn("Only disturbed attempts in some passes: Angie", table)

    def test_a_silent_pass_stays_with_its_server_at_a_split_load(self):
        self.write(1)
        self.rows[1] = self.failed
        self.write(2)
        samples, silent = field_samples(self.root)[2][2, "files"]
        samples[self.case, "Angie"][0]["connections"] = 60
        report = field_tables(2, "files", samples, silent)
        self.assertEqual(report.count("No answer,"), 1)
        self.assertNotIn("Only disturbed attempts", report)
        self.assertIn("Angie (in 1 of 2 passes)", report.split("Connections used 60")[1].split("###")[0])

    def test_the_number_of_passes_can_differ_between_workloads(self):
        self.write(1)
        rows = self.rows[:1]
        for case in cases_for("cache", 2):
            for row in self.rows[1:3]:
                rows.append(row | {"case": case, "connections": 8 if case.endswith("connections") else 64})
        (self.root / "2/cache-1.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
        self.assertIn("Passes per workload 1 ·", field_results(self.root))
        self.write(2)
        table = field_results(self.root, 2)
        self.assertIn("Passes per workload 1–2 ·", table)
        self.assertIn("Static files · firewall off · 2 passes", table)
        self.assertIn("firewall off · 1 pass\n", table)

    def test_only_disturbed_attempts_may_stand_among_the_failures(self):
        self.write(1)
        failures = self.root / "failed.txt"
        failures.write_text("results/2/files-1.jsonl: Angie, file, 1 KB, round 1: all attempts disturbed\n")
        self.assertEqual(self.passes(), ["1"])
        failures.write_text(failures.read_text() + "FAILED: files, 2 cores, round 1: exit status 1\n")
        with self.assertRaisesRegex(SystemExit, "resolve the failed runs"):
            self.passes()

    def test_only_a_complete_set_of_disturbed_peer_attempts_is_a_missing_result(self):
        self.write(2)
        self.rows[1:2] = [self.rows[1] | {"disturbed": True, "others": 2}] * TRIES
        self.write(1)
        with contextlib.redirect_stdout(io.StringIO()):
            summarize(self.root)
        self.assertEqual(self.passes(), ["2"])
        self.assertIn("Angie", (self.root / "disturbed.txt").read_text())
        self.assertFalse((self.root / "failed.txt").exists())

    def test_a_final_overload_ends_retries_of_that_load(self):
        self.rows[1:2] = [self.rows[1] | {"disturbed": True}, self.failed | {"reason": "no responses"}]
        self.write(1)
        self.assertEqual(self.passes(), [])
        with contextlib.redirect_stdout(io.StringIO()):
            summarize(self.root)
        self.assertIn("Angie", (self.root / "overloaded.txt").read_text())
        self.assertEqual(self.passes(), [])

    def test_a_sixth_attempt_cannot_replace_five_disturbed_ones(self):
        self.rows[1:2] = [self.rows[1] | {"disturbed": True}] * TRIES + [self.failed | {"reason": "no responses"}]
        self.write(1)
        with contextlib.redirect_stdout(io.StringIO()):
            summarize(self.root)
        self.assertIn("Angie", (self.root / "failed.txt").read_text())
        self.assertFalse((self.root / "overloaded.txt").exists())

    def test_missing_clean_jetgate_sample_and_partial_retries_still_fail(self):
        peer, ours = self.rows[1:3]
        self.rows[1:3] = [peer | {"disturbed": True}] * (TRIES - 1) + [ours | {"disturbed": True}] * TRIES
        self.write(1)
        (self.root / "failed.txt").write_text("earlier job failed\n")
        with contextlib.redirect_stdout(io.StringIO()):
            summarize(self.root)
        errors = (self.root / "failed.txt").read_text()
        for reason in ("earlier job failed", "Angie", "jetgate"):
            self.assertIn(reason, errors)
        with self.assertRaisesRegex(SystemExit, "resolve the failed runs"):
            field_samples(self.root)

    def test_a_clean_retry_clears_only_its_own_load(self):
        self.rows.insert(1, self.rows[1] | {"disturbed": True})
        self.write(1)
        with contextlib.redirect_stdout(io.StringIO()):
            summarize(self.root)
        self.assertEqual(self.passes(), ["1"])
        self.assertFalse((self.root / "disturbed.txt").exists())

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
        self.rows[3:4] = [self.rows[3] | {"disturbed": True}] * (TRIES - 1)
        self.write(1)
        with self.assertRaisesRegex(SystemExit, f"only {TRIES - 1} of {TRIES} attempts"):
            field_samples(self.root, publishing=True)
        self.rows.insert(3, self.rows[3])
        self.write(1)
        field_samples(self.root, publishing=True)
        self.rows.insert(3, self.rows[3])
        self.write(1)
        with self.assertRaisesRegex(SystemExit, f"more than {TRIES} attempts"):
            field_samples(self.root, publishing=True)
        self.rows.pop(3)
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

    def test_the_core_counts_have_a_line_of_their_own_on_phones(self):
        sizes = [2, 4, 8, 16, 32]
        title = "Reverse proxy, by connections"
        cell = {"servers": {"jetgate": [[100]], "Angie": [[100]]}}
        load = {"title": "1 connection", "cells": dict.fromkeys(sizes, cell)}
        chart = every(PHONE, {"sizes": sizes, "groups": [{"title": title, "loads": [load]}]}, "rate")
        labels = {line.text: float(line.get("y")) for line in ET.fromstring(chart).findall(".//{*}text")}
        for n in sizes:
            self.assertEqual(labels[str(n)], labels["Cores"])
            self.assertGreaterEqual(labels[str(n)] - labels[title], 19)
            self.assertLess(labels[str(n)], labels["1 connection"])


if __name__ == "__main__":
    unittest.main()
