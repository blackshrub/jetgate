"""Offline checks for the release comparison. Run with python3 bench/test_against.py."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import against
import common
import lanes
from servers import FIREWALLS, JETGATE_ONLY, SERVERS, competitors


class Comparison(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.header = {"cores": 2, "cpus": {"server": ["0", "1"], "wrk": ["2", "3"]}}
        self.row = dict(server="jetgate", cores=2, cpus=["0", "1"], round=1, requests=1000, threads=2,
                        connections=64, requests_s=100, p99_ms=50, p999_ms=100, cpu_us=100, pss_mb=10)
        for name in ("old", "new"):
            self.write(name)

    def write(self, name, *extra, **updates):
        path = self.root / name / "results/2/with-1.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = [self.header, *extra, self.row | {"case": "every request different"}, self.row | {"case": "same request"} | updates]
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return path

    def compare(self):
        with redirect_stdout(io.StringIO()):
            return against.judge(self.root)

    def test_only_strict_losses_count(self):
        self.write("new", requests_s=97, cpu_us=103)
        self.assertFalse(self.compare())
        self.write("new", p999_ms=104)
        self.assertEqual(self.compare(), {(2, "with")})
        self.write("new", requests_s=96)
        self.assertEqual(self.compare(), {(2, "with")})

    def test_cpu_assignments_match_within_a_pass(self):
        self.header["cpus"]["wrk"] = ["4", "5"]
        self.write("new")
        with self.assertRaisesRegex(SystemExit, "CPU assignments"):
            self.compare()

    def test_both_settings_must_match_the_comparison_plan(self):
        plan = self.root / "rules.txt"
        plan.write_text("on owasp\n")
        with self.assertRaisesRegex(SystemExit, "rule set"):
            self.compare()
        for name, mode in (("old", "on"), ("new", "owasp")):
            self.header["jetgate_rules"] = self.row["jetgate_rules"] = mode
            self.write(name)
        self.assertFalse(self.compare())
        self.write("new", jetgate_rules="on")
        with self.assertRaisesRegex(SystemExit, "rule set"):
            self.compare()
        plan.unlink()
        with self.assertRaisesRegex(SystemExit, "rule set"):
            self.compare()
        for modes in ([], ["off", "on"], ["on"], ["on", "owasp", "on"]):
            with self.assertRaisesRegex(SystemExit, "Choose"):
                against.selection(modes)

    def test_only_a_clean_retry_counts(self):
        retry = self.row | {"case": "same request", "disturbed": True, "requests_s": 2}
        self.write("new", retry)
        self.assertFalse(self.compare())
        self.write("new", retry, disturbed=True)
        with self.assertRaisesRegex(SystemExit, "no clean reading"):
            self.compare()

    def test_failures_duplicates_and_different_loads(self):
        for extra in ({"failed": "jetgate", "case": "same request", "reason": "no answer"},
                      self.row | {"case": "same request"}):
            self.write("new", extra)
            with self.assertRaises(SystemExit):
                self.compare()
        for changes in (dict(threads=1), dict(cpu_us=float("nan")), dict(requests=1)):
            self.write("new", **changes)
            with self.assertRaises(SystemExit):
                self.compare()

    def test_both_versions_must_finish_the_plan(self):
        (self.root / "runs.txt").write_text("2/with-1.jsonl\n2/with-2.jsonl\n")
        with self.assertRaisesRegex(SystemExit, "Incomplete"):
            self.compare()
        (self.root / "runs.txt").unlink()
        for name in ("old", "new"):
            path = self.write(name)
            path.write_text("\n".join(path.read_text().splitlines()[:-1]))
        with self.assertRaisesRegex(SystemExit, "no clean reading"):
            self.compare()


class Launch(unittest.TestCase):
    def test_haproxy_cache_has_room_for_a_64_kib_response_and_headers(self):
        configure = SERVERS["HAProxy"][2]
        for cache, size in ((True, 131072), (False, 65536)):
            with self.subTest(cache=cache), tempfile.TemporaryDirectory() as folder, patch.object(common, "FOLDER", Path(folder)):
                setup = common.setup("haproxy", 38180, 38080, None, 2, cache=cache)
                configure(["haproxy"], setup)
                lines = (setup.folder / "haproxy.cfg").read_text().splitlines()
                self.assertEqual([int(line.split()[1]) for line in lines if line.strip().startswith("tune.bufsize ")], [size])

    def test_selection_survives_unshare_without_changing_the_field(self):
        for field in (SERVERS, FIREWALLS):
            self.assertIs(competitors([], field), field)
            self.assertEqual(competitors(["Angie"], field), ["Angie"])
            self.assertFalse(competitors([JETGATE_ONLY], field))
            self.assertIn("Angie", field)
        with patch.dict(os.environ, {"ISOLATED": "1"}, clear=True), patch("sys.argv", ["proxy.py", "bin", JETGATE_ONLY]):
            with patch("os.execvpe", side_effect=SystemExit) as start, self.assertRaises(SystemExit):
                common.enter_namespaces()
            self.assertEqual(start.call_args.args[1][-3:], ["proxy.py", "bin", JETGATE_ONLY])
            self.assertNotIn("BENCH_PARENT_NS", os.environ)

    def test_idle_cores_keep_the_application_together_on_two_sockets(self):
        threads = {str(i): (str(i % 2), str(i)) for i in range(52)}
        groups = [[str(i)] for i in range(2, 52)]
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(lanes, "APART", {"0", "1"}),
            patch.object(lanes, "topology", return_value=threads),
            patch.object(lanes, "shared", return_value=(groups, [])),
            patch("subprocess.Popen") as start,
            patch("time.sleep"),
            redirect_stdout(io.StringIO()),
        ):
            start.return_value.poll.return_value = 0
            start.return_value.returncode = 0
            lanes.run("bin", 1, 2, [("curve", 4)], Path(folder), jetgate_only=True)
        self.assertEqual(start.call_count, 2)
        for call, home in zip(start.call_args_list, ("0", "1"), strict=True):
            lane = call.kwargs["env"]["BENCH_LANE"].split(",")
            server, application, client = common.place({core: threads[core] for core in lane}, 4)
            self.assertEqual([len(server), len(application), len(client)], [4, 8, 8])
            self.assertEqual(len(set(server + application + client)), 20)
            self.assertEqual({threads[core][0] for core in server}, {home})
            self.assertNotIn(home, {threads[core][0] for core in application + client})

    def test_both_namespaces_must_change(self):
        parent = f"{os.getpid()} net0 mnt0"
        for here in (["net0", "mnt0"], ["net1", "mnt0"], ["net0", "mnt1"], ["net1", "mnt1"]):
            with patch.dict(os.environ, {"BENCH_PARENT_NS": parent}), patch("os.readlink", side_effect=here):
                if here == ["net1", "mnt1"]:
                    common.enter_namespaces()
                else:
                    with self.assertRaisesRegex(SystemExit, "namespace did not change"):
                        common.enter_namespaces()


if __name__ == "__main__":
    unittest.main()
