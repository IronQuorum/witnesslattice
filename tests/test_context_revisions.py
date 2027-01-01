import hashlib
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from witnesslattice.context_revisions import ContextConflict, ContextIntent, ContextProvenance, ContextRevisionStore
from witnesslattice.task_contract import load_contract_document


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SOURCE = "a" * 64


class ContextRevisionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "context.sqlite"
        self.document = load_contract_document(EXAMPLES / "task-contract.json")
        self.store = ContextRevisionStore(self.path, self.document, "support")

    def publish(self, raw, decision="1" * 64, *, parent=None, workspace="support", source=SOURCE):
        intent = ContextIntent(
            workspace=workspace, name="ticket-context", expected_version=parent.version if parent else 0,
            expected_payload_sha256=parent.payload_sha256 if parent else None,
            payload_sha256=hashlib.sha256(raw).hexdigest(), source_sha256=source,
        )
        return self.store.publish(intent, ContextProvenance(
            writer_workload="spiffe://demo.ironquorum.test/agents/ci-reviewer",
            source_sha256=source, decision_sha256=decision,
        ), raw)

    def test_new_versions_preserve_original_bytes_and_retry_same_decision(self):
        initial = self.publish(b"First observation")
        updated = self.publish(b"New observation", "2" * 64, parent=initial)
        self.assertEqual(updated.version, 2)
        self.assertEqual(self.publish(b"First observation"), initial)
        revision = self.store.read(initial)
        self.assertEqual(revision.payload, b"First observation")
        self.assertEqual(revision.provenance.source_sha256, SOURCE)
        self.assertNotIn("First observation", repr(revision))
        self.assertEqual(self.store.read(updated).payload, b"New observation")
        reopened = ContextRevisionStore(self.path, self.document, "support")
        self.assertEqual(reopened.read(updated).payload, b"New observation")
        with self.assertRaisesRegex(ContextConflict, "used for a different"):
            self.publish(b"Changed retry")

    def test_two_updates_with_one_parent_cannot_overwrite_each_other(self):
        initial = self.publish(b"First observation")
        payloads = ((b"first writer", "2" * 64), (b"second writer", "3" * 64))

        def change(entry):
            raw, key = entry
            try:
                return self.publish(raw, key, parent=initial)
            except ContextConflict:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            versions = tuple(pool.map(change, payloads))
        accepted = [item for item in versions if item is not None]
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0].version, 2)
        self.assertIn(self.store.read(accepted[0]).payload, (b"first writer", b"second writer"))

    def test_context_cannot_be_read_or_relabelled_in_another_workspace_or_contract(self):
        first = self.publish(b"First observation")
        other = ContextRevisionStore(self.path, self.document, "other")
        with self.assertRaisesRegex(ContextConflict, "different workspace or task"):
            other.read(first)
        with self.assertRaisesRegex(ContextConflict, "Exact context reference"):
            other.read(first.model_copy(update={"scope": other.scope}))
        with self.assertRaisesRegex(ContextConflict, "different workspace"):
            self.publish(b"Outside", workspace="other")
        root = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        root["request_sha256"] = "b" * 64
        file = self.path.with_suffix(".json")
        file.write_text(json.dumps(root), encoding="utf-8")
        with self.assertRaisesRegex(ContextConflict, "different task contract"):
            ContextRevisionStore(self.path, load_contract_document(file), "support")

    def test_receipt_references_and_actual_content_must_match(self):
        first = self.publish(b"First observation")
        with self.assertRaisesRegex(ContextConflict, "Exact context reference"):
            self.store.read(first.model_copy(update={"payload_sha256": "f" * 64}))
        with sqlite3.connect(self.path) as connection:
            connection.execute("UPDATE context_revisions SET payload = ?", (b"data changed underneath the gateway",))
        with self.assertRaisesRegex(ContextConflict, "payload digest"):
            self.store.read(first)
