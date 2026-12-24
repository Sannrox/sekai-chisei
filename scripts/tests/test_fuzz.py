"""The fuzz runner and its scheduled workflow."""

import contextlib
import importlib.util
import io
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ci_fuzz", ROOT / "scripts/ci/fuzz.py")
fuzz = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fuzz)


class RunnerTest(unittest.TestCase):
    def run_main(self, argv, failing=()):
        """Runs main in a scratch fuzz/ against a fake cargo. A failing target
        prints its input, as libFuzzer does. Returns the exit code, the targets
        run, what main printed, and the logs by target."""
        ran = []

        def cargo(command, cwd, stdout=None, stderr=None, check=False):
            if command[3] == "build":
                return subprocess.CompletedProcess(command, 0)
            name = command[5]
            ran.append(name)
            if name in failing:
                stdout.write(b"Base64: Ym9vbQ==")
            return subprocess.CompletedProcess(command, 1 if name in failing else 0)

        printed = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as scratch,
            mock.patch.object(fuzz, "FUZZ", Path(scratch) / "fuzz"),
            mock.patch.object(fuzz.subprocess, "run", cargo),
            contextlib.redirect_stderr(printed),
            contextlib.redirect_stdout(printed),
        ):
            fuzz.FUZZ.mkdir()
            shutil.copy(ROOT / "fuzz/Cargo.toml", fuzz.FUZZ)
            shutil.copy(ROOT / "Cargo.lock", scratch)
            code = fuzz.main(argv)
            logs = {p.stem: p.read_text() for p in (fuzz.FUZZ / "artifacts").glob("*.log")}
        return code, ran, printed.getvalue(), logs

    def test_every_target_runs_and_one_failure_fails_the_run(self):
        code, ran, printed, _ = self.run_main([], failing=["csv"])
        self.assertEqual(code, 1)
        self.assertEqual(ran, fuzz.targets(ROOT / "fuzz/Cargo.toml"))
        self.assertIn("csv failed", printed)

    def test_a_failing_input_goes_to_the_log_file_and_is_never_printed(self):
        _, _, printed, logs = self.run_main([], failing=["csv"])
        self.assertIn("Ym9vbQ==", logs["csv"])
        self.assertNotIn("Ym9vbQ==", printed)

    def test_a_clean_run_of_one_target_passes(self):
        code, ran, _, _ = self.run_main(["--target", "csv"])
        self.assertEqual((code, ran), (0, ["csv"]))

    def test_found_inputs_never_land_in_the_tracked_directories(self):
        command = fuzz.run_command("csv", 5, "nightly")
        self.assertEqual(command[6], "generated/csv")
        self.assertIn("-max_total_time=5", command)


class LayoutTest(unittest.TestCase):
    def test_each_binary_has_seeds_and_a_regressions_directory(self):
        names = sorted(fuzz.targets(ROOT / "fuzz/Cargo.toml"))
        for kind in ("corpus", "regressions"):
            self.assertEqual(sorted(p.name for p in (ROOT / "fuzz" / kind).iterdir()), names)


class WorkflowTest(unittest.TestCase):
    def test_runs_the_script_on_a_schedule_or_by_hand_only(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/fuzz.yml").read_text())
        # YAML 1.1 reads a bare `on` as True.
        self.assertEqual(set(workflow[True]), {"schedule", "workflow_dispatch"})
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        (job,) = workflow["jobs"].values()
        self.assertTrue(any("scripts/ci/fuzz.py" in s.get("run", "") for s in job["steps"]))


if __name__ == "__main__":
    unittest.main()
