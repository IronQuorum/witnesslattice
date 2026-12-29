import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from witnesslattice.cli import main
from witnesslattice.task_contract import MAX_CONTRACT_BYTES, parse_contract


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "task-contract.json"


class TaskContractTests(unittest.TestCase):
    def setUp(self):
        self.example = EXAMPLE.read_bytes()
        self.record = json.loads(self.example)
        grant = self.record["allowed_actions"][0]
        self.action = grant["tool"], grant["operation"], grant["resource"]

    def parse_record(self):
        return parse_contract(json.dumps(self.record).encode("utf-8"))

    def test_parses_and_matches_a_declared_action(self):
        contract = parse_contract(self.example)
        self.assertEqual(contract.run_id, "demo-review-1")
        self.assertIs(contract.required_outcomes[0].equals, True)
        self.assertFalse(contract.match_action(*self.action).requires_approval)

    def test_default_requires_approval(self):
        del self.record["allowed_actions"][0]["requires_approval"]
        self.assertTrue(self.parse_record().match_action(*self.action).requires_approval)

    def test_empty_tools_are_valid_for_model_only_tasks(self):
        self.record["allowed_actions"] = []
        with self.assertRaisesRegex(ValueError, "outside the task contract scope"):
            self.parse_record().match_action(*self.action)

    def test_matches_all_scope_components_exactly(self):
        contract = parse_contract(self.example)
        wrong_actions = (
            ("other-tool", *self.action[1:]),
            (self.action[0], "write-checks", self.action[2]),
            (*self.action[:2], self.action[2] + "0"),
        )
        for action in wrong_actions:
            with self.subTest(action=action):
                with self.assertRaisesRegex(ValueError, "outside the task contract scope"):
                    contract.match_action(*action)

    def test_rejects_unknown_version_extra_field_and_malformed_digest(self):
        for field, value in (
            ("version", "witnesslattice.task/v2"),
            ("unknown", "value"),
            ("policy_sha256", "bad-digest"),
        ):
            with self.subTest(field=field):
                self.record = json.loads(self.example)
                self.record[field] = value
                with self.assertRaises(ValueError):
                    self.parse_record()

    def test_rejects_wildcard_scope_and_non_boolean_approval(self):
        for field, value in (("resource", "IronQuorum/wardlattice/*"), ("requires_approval", "false")):
            with self.subTest(field=field):
                self.record = json.loads(self.example)
                self.record["allowed_actions"][0][field] = value
                with self.assertRaises(ValueError):
                    self.parse_record()

    def test_requires_unique_action_scopes_and_outcome_ids(self):
        for section in ("allowed_actions", "required_outcomes"):
            with self.subTest(section=section):
                self.record = json.loads(self.example)
                self.record[section].append(self.record[section][0])
                with self.assertRaisesRegex(ValueError, "Duplicate"):
                    self.parse_record()

    def test_requires_a_defined_outcome(self):
        self.record["required_outcomes"] = []
        with self.assertRaises(ValueError):
            self.parse_record()

    def test_rejects_duplicate_json_fields(self):
        duplicate = self.example.replace(
            b'"tool": "github"', b'"tool": "other", "tool": "github"'
        )
        with self.assertRaisesRegex(ValueError, "duplicate JSON fields"):
            parse_contract(duplicate)

    def test_rejects_nonfinite_numeric_outcome(self):
        self.record["required_outcomes"][0]["equals"] = float("inf")
        with self.assertRaises(ValueError):
            self.parse_record()

    def test_rejects_oversized_and_malformed_contracts(self):
        for raw in (b" " * (MAX_CONTRACT_BYTES + 1), b"{", b"\xff", b"null"):
            with self.subTest(length=len(raw)):
                with self.assertRaises(ValueError):
                    parse_contract(raw)

    def test_cli_checks_scope_and_accepts_contract_only_validation(self):
        arguments = ["validate-contract", "--contract", str(EXAMPLE)]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(arguments), 0)
            self.assertEqual(main([*arguments, "--action", *self.action]), 0)
            self.assertEqual(main([*arguments, "--action", *self.action[:2], "other/repo"]), 1)
        self.assertIn("Task contract is valid.", stdout.getvalue())
        self.assertIn("matches the contract scope", stdout.getvalue())
        self.assertIn("outside the task contract scope", stderr.getvalue())

    def test_cli_reports_missing_approval_without_executing_an_action(self):
        del self.record["allowed_actions"][0]["requires_approval"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contract.json"
            path.write_text(json.dumps(self.record), encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(
                    main(["validate-contract", "--contract", str(path), "--action", *self.action]),
                    0,
                )
        self.assertIn("Approval is required.", stdout.getvalue())
