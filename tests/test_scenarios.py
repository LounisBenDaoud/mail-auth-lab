"""Consistency checks on the scenario table (tools/scenarios.py).

The table is the single source of truth for the lab, so a typo in it would
mislead every tool at once. These checks fail fast instead.

    python -m unittest discover -s tests -v
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import scenarios  # noqa: E402


class TableTest(unittest.TestCase):

    def test_twelve_scenarios(self):
        self.assertEqual(len(scenarios.SCENARIOS), 12)

    def test_folders_are_unique(self):
        self.assertEqual(len(scenarios.FOLDERS), len(scenarios.SCENARIOS))

    def test_expected_values_are_known(self):
        for scenario in scenarios.SCENARIOS:
            with self.subTest(folder=scenario.folder):
                self.assertIn(scenario.spf, scenarios.SPF_VALUES)
                self.assertIn(scenario.dkim, scenarios.DKIM_VALUES)
                self.assertIn(scenario.dmarc, scenarios.DMARC_VALUES)
                self.assertIn(scenario.destination, scenarios.DESTINATIONS)
                self.assertIn(scenario.exit_status, (0, 1))

    def test_dmarc_scenarios_declare_a_valid_policy(self):
        for scenario in scenarios.SCENARIOS:
            with self.subTest(folder=scenario.folder):
                if scenario.mode == "dmarc":
                    self.assertIn(scenario.policy, scenarios.POLICIES)
                else:
                    self.assertIsNone(scenario.policy)

    def test_serial_comes_with_a_policy(self):
        for scenario in scenarios.SCENARIOS:
            with self.subTest(folder=scenario.folder):
                if scenario.serial is not None:
                    self.assertIsNotNone(scenario.policy)
                    self.assertRegex(scenario.serial, r"^\d{10}$")

    def test_dkim_scenarios_name_a_key_and_a_domain(self):
        for scenario in scenarios.SCENARIOS:
            with self.subTest(folder=scenario.folder):
                if scenario.dkim != "none":
                    self.assertIsNotNone(scenario.key)
                    self.assertIsNotNone(scenario.dkim_domain)

    def test_rejected_destination_means_a_failed_send(self):
        for scenario in scenarios.SCENARIOS:
            with self.subTest(folder=scenario.folder):
                if scenario.destination == "rejected":
                    self.assertEqual(scenario.exit_status, 1)

    def test_expected_and_result_shapes(self):
        scenario = scenarios.BY_FOLDER["07c_dmarc_reject"]
        self.assertEqual(scenario.expected,
                         ("pass", "pass", "fail", "rejected", "1"))
        self.assertEqual(scenario.result, ("pass", "pass", "fail", "rejected"))


class RunnerParsingTest(unittest.TestCase):

    def test_capture_calls(self):
        text = "run ./capture.sh 01_no_protection \\\n  docker compose exec"
        self.assertEqual(scenarios.folders_in_runner(text),
                         {"01_no_protection"})

    def test_policy_calls(self):
        text = "set_dmarc none 2026121402\nset_dmarc reject 2026121404"
        self.assertEqual(scenarios.policies_in_runner(text),
                         {"none": "2026121402", "reject": "2026121404"})

    def test_function_definition_is_not_a_call(self):
        text = 'set_dmarc() {\n    local policy="$1"\n}'
        self.assertEqual(scenarios.policies_in_runner(text), {})

    def test_variable_arguments_are_not_calls(self):
        text = 'run "$PY" tools/set_dmarc.py "$policy" "$serial"'
        self.assertEqual(scenarios.policies_in_runner(text), {})


if __name__ == "__main__":
    unittest.main()
