"""Offline checks for bench/changes.py. Run with python3 bench/test_changes.py."""

import queue
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

import changes


class Upgrades(unittest.TestCase):
    def test_only_answers_within_the_run_appear_in_the_chart(self):
        page = next(iter(changes.PAGES))
        connection = Mock()
        connection.recv.return_value = b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n" + page
        for end in (0.99, 1.0, 1.2):
            counts, tenths = [0, 0, 0, 0], [0] * 10
            with patch.object(changes.socket, "create_connection", return_value=connection), patch.object(changes, "time") as clock:
                clock.monotonic.side_effect = [0.97, 0.98, end, 2]
                changes.visitor(2, 0, 1, counts, tenths)
            self.assertEqual(counts[:3], [1, 0, 1])
            self.assertEqual(tenths, [0] * 9 + [int(end < 1)])

    def test_every_client_must_have_a_turn(self):
        results = queue.Queue()
        with patch.object(changes, "EACH", 1), patch.object(changes, "time") as clock:
            clock.monotonic.return_value = 2
            with self.assertRaisesRegex(SystemExit, "send a request"):
                changes.visitors(0, 0, 1, results)
        self.assertTrue(results.empty())

    def test_a_client_error_leaves_no_partial_total(self):
        results = queue.Queue()
        with patch.object(changes, "EACH", 2), patch.object(changes, "visitor", side_effect=[None, RuntimeError("stopped")]):
            with self.assertRaisesRegex(RuntimeError, "stopped"):
                changes.visitors(0, 0, 1, results)
        self.assertTrue(results.empty())
        with patch.object(results, "get", side_effect=queue.Empty):
            with self.assertRaisesRegex(SystemExit, "without reporting"):
                changes.collect([Mock(exitcode=7)], results)

    def test_every_fourth_change_is_a_restart(self):
        with (
            patch.object(sys, "argv", ["changes.py", "server", "3"]),
            patch.object(changes, "is_ready", return_value=True),
            patch.object(changes, "time") as clock,
            patch.object(changes, "PROCESSES", 1),
            patch.object(changes.multiprocessing, "Process"),
            patch.object(changes.multiprocessing, "Queue"),
            patch.object(changes, "collect", return_value=[[30, 0, 1, 0.01, [1] * 30]]),
            patch.object(subprocess, "Popen"),
            patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run,
            patch("builtins.print") as output,
        ):
            clock.monotonic.side_effect = [0, 0, 0.5, 0.5, 1, 1, 1.5, 1.5, 2, 2]
            changes.main()
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["reload", "reload", "reload", "restart"])
        self.assertEqual(output.call_args_list[0].args[0], "30 requests answered over 1 connection in 3 s, 3 reloads, 1 restart")

    def test_a_late_reload_invalidates_the_run(self):
        with (
            patch.object(sys, "argv", ["changes.py", "server", "2"]),
            patch.object(changes, "is_ready", return_value=True),
            patch.object(changes, "time") as clock,
            patch.object(changes, "PROCESSES", 1),
            patch.object(changes.multiprocessing, "Process"),
            patch.object(subprocess, "Popen"),
            patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)),
        ):
            clock.monotonic.side_effect = [0, 0, 2.2]
            with self.assertRaisesRegex(SystemExit, "reload finished after"):
                changes.main()

    def test_a_failed_reload_stops_the_clients_and_server(self):
        with (
            patch.object(sys, "argv", ["changes.py", "server", "5"]),
            patch.object(changes, "is_ready", return_value=True),
            patch.object(changes, "time") as clock,
            patch.object(changes, "PROCESSES", 1),
            patch.object(changes.multiprocessing, "Process") as process,
            patch.object(subprocess, "Popen") as server,
            patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "refused")),
        ):
            clock.monotonic.return_value = 0
            with self.assertRaisesRegex(SystemExit, "reload: refused"):
                changes.main()
        for child in (server.return_value, process.return_value):
            child.terminate.assert_called_once()
        process.return_value.join.assert_called_once()
        server.return_value.wait.assert_called_once()

    def test_a_run_needs_at_least_one_second(self):
        for invalid in ("0", "-1", "half"):
            with patch.object(sys, "argv", ["changes.py", "server", invalid]), patch.object(subprocess, "Popen") as server:
                with self.assertRaisesRegex(SystemExit, "seconds"):
                    changes.main()
                server.assert_not_called()


if __name__ == "__main__":
    unittest.main()
