"""Exercise both firewall measurements without starting a server or load generator."""
import contextlib
import csv
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import common
import lanes
from evidence import cases_for, every_sample, evidence, tally
from report import FIREWALLS, field_results, field_samples
from servers import JETGATE_ONLY


class Rules(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_passes_reuse_the_cores_and_reverse_the_order(self):
        jobs = lanes.workloads([32, 2, 16, 4, 8])
        calls = []

        class Child:
            returncode = 0

            def poll(self):
                return 0

        def start(command, env, **options):
            path = Path(env["BENCH_SAMPLES"])
            field, number = path.stem.rsplit("-", 1)
            calls.append((field, int(number), int(path.parent.name), env.get("BENCH_JETGATE_RULES"), env["BENCH_LANE"], command[-1] == JETGATE_ONLY))
            return Child()

        groups = [[str(n)] for n in range(2, 96)]
        threads = {str(n): (str(n // 48), n) for n in range(96)}
        with (patch.object(lanes, "topology", return_value=threads),
              patch.object(lanes, "shared", return_value=(groups, [])), patch.object(lanes, "APART", ["0", "1"]),
              patch.object(lanes.subprocess, "Popen", side_effect=start), patch.object(lanes.time, "sleep"),
              patch.dict(os.environ, {"LANES": "1", "BENCH_JETGATE_RULES": "invalid"}), contextlib.redirect_stdout(io.StringIO())):
            lanes.run("program", 1, 2, jobs, self.root, rules="both")
        self.assertEqual(len(calls), 2 * (61 + 18))
        for i, (field, number, size, mode, lane, _) in enumerate(calls):
            if mode == ("owasp" if number == 1 else "on"):
                self.assertEqual(calls[i + 1][:3], (field, number, size))
                self.assertEqual(calls[i + 1][4], lane)
        for load, cores in jobs:
            for number in (1, 2):
                done = [(mode, lane, only) for field, count, size, mode, lane, only in calls if (field, count, size) == (load, number, cores)]
                self.assertEqual(len({lane for mode, lane, only in done}), 1)
                expected = [("owasp", False), ("on", True)] if common.guarded(load) else [(None, False)]
                self.assertEqual([(mode, only) for mode, lane, only in done], expected if number == 1 else expected[::-1])

    def test_a_comparison_keeps_both_versions_in_their_own_results_folder(self):
        groups = [[str(n)] for n in range(2, 96)]
        with (patch.object(lanes, "topology", return_value={str(n): ("0", n) for n in range(96)}),
              patch.object(lanes, "shared", return_value=(groups, [])), patch.object(lanes, "APART", ["0", "1"]),
              patch.object(lanes.subprocess, "Popen") as start, patch.object(lanes.time, "sleep"),
              contextlib.redirect_stdout(io.StringIO())):
            start.return_value.poll.return_value = start.return_value.returncode = 0
            for mode in ("on", "owasp"):
                start.reset_mock()
                lanes.run("program", 1, 1, [("with", 2), ("without", 2)], self.root, jetgate_only=True, rules=mode)
                self.assertEqual(start.call_count, 2)
                for call, workload, setting in zip(start.call_args_list, ("with", "without"), (mode, None), strict=True):
                    env = call.kwargs["env"]
                    self.assertEqual(Path(env["BENCH_SAMPLES"]), self.root / "2" / f"{workload}-1.jsonl")
                    self.assertEqual(env.get("BENCH_JETGATE_RULES"), setting)
                    self.assertEqual(call.args[0][-1], JETGATE_ONLY)

    def test_the_selected_rules_are_the_ones_written_to_the_configuration_and_samples(self):
        for mode in ("owasp", "on"):
            work = self.root / mode
            work.mkdir()
            samples = work / "samples"
            with patch.object(common, "FOLDER", work), patch.dict(os.environ, {"BENCH_JETGATE_RULES": mode, "BENCH_SAMPLES": str(samples)}):
                common.ours("program", 1, 2, rules="example.conf")
                text = (work / "jetgate/jetgate.conf").read_text()
                self.assertEqual([line for line in text.splitlines() if line.startswith("rules ")], [f"rules {mode}", "rules update off"])
                common.save_samples([{"cores": 2}, {"case": "one", "server": "jetgate"}, {"case": "one", "server": "Angie"}])
                self.assertEqual([row.get("jetgate_rules") for row in map(json.loads, samples.read_text().splitlines())], [mode, mode, None])
        with patch.dict(os.environ, {"BENCH_JETGATE_RULES": "on owasp"}), self.assertRaises(SystemExit):
            common.ours("program", 1, 2, rules="example.conf")

    def pair(self):
        (self.root / "calm.txt").write_text("clock: 5 2500000 kHz\ncores for everything else: 4\ntoo hot, times: 0\ntoo hot, times: 0\n")
        (self.root / "governor.txt").write_text("5 performance\n")
        (self.root / "topology.csv").write_text("".join(f"{n},0,0,{n}\n" for n in range(5)))
        cpus = {"server": ["0", "1"], "application": ["2"], "wrk": ["3"]}
        for mode in ("owasp", "on"):
            own = mode == "on"
            path = self.root / ("engine" if own else "") / "2/with-1.jsonl"
            path.parent.mkdir(parents=True)
            count = 1 if own else len(FIREWALLS) + 1
            path.with_suffix(".txt").write_text(f"all {count} servers answered 403 to the {len(common.ATTACKS)} attacks\n")
            rows = [dict(cores=2, cpus=cpus, sockets={name: ["0"] for name in cpus}, jetgate_rules=mode)]
            for case in sorted(cases_for("with", 2)):
                for name in (["jetgate"] if own else ["Angie", "jetgate"]):
                    rate = 900 if own else (1000 if name == "jetgate" else 500)
                    row = dict(case=case, server=name, round=1, cores=2, cpus=cpus["server"], sockets=["0"], threads=1,
                               connections=64, requests=rate, requests_s=rate, cpu_before_s=0, cpu_after_s=1, cpu_us=1e6/rate, busy=0.5,
                               application_busy=0, wrk_busy=0.2, mhz=2500, others=0, pss_mb=8, p50_ms=1, p90_ms=2, p99_ms=3, p999_ms=4)
                    if name == "jetgate":
                        row["jetgate_rules"] = mode
                    rows.append(row)
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return self.root / "engine/2/with-1.jsonl"

    def test_only_owasp_counts_against_the_other_servers(self):
        self.pair()
        measured = field_samples(self.root)[2]
        counts = evidence(measured)
        self.assertTrue(tally(counts))
        cell = counts["groups"][0]["loads"][0]["cells"][2]
        self.assertEqual(cell["said"]["rate"], ["Angie", 2, "ahead"])
        self.assertEqual(cell["engine"][0], [900])
        out = io.StringIO()
        every_sample(measured, out)
        table = field_results(self.root)
        for name in ("jetgate (OWASP)", "jetgate (own engine)"):
            self.assertIn(name, table)
            self.assertEqual(sum(row["server"] == name for row in csv.DictReader(io.StringIO(out.getvalue()))), len(cases_for("with", 2)))

    def test_a_mixed_or_incomplete_pair_cannot_look_like_a_result(self):
        path = self.pair()
        rows = list(map(json.loads, path.read_text().splitlines()))
        for index, change in ((0, {"jetgate_rules": "owasp"}), (1, {"jetgate_rules": "owasp"}),
                              (0, {"cpus": rows[0]["cpus"] | {"wrk": ["2"], "application": ["3"]}}),
                              (1, {"connections": 8}), (1, {"server": "Angie"})):
            with self.subTest(index=index, change=change), self.assertRaises(SystemExit):
                copy = rows.copy()
                copy[index] = copy[index] | change
                path.write_text("".join(json.dumps(row) + "\n" for row in copy))
                field_samples(self.root)
        path.unlink()
        with self.assertRaises(SystemExit):
            field_samples(self.root)
