from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    HandlerRegistry,
)

from libs.app.desired_state_executor import (
    ApplyPolicy,
    DesiredStateApplyError,
    DesiredStateAuditError,
    DesiredStatePolicyError,
    DesiredStateRunError,
    JsonlAuditWriter,
    apply_plan,
    build_plan_report,
    inspect_document,
    load_document_file,
    loaded_document_from_mapping,
    plan_public_dict,
)


class _StateHandler:
    capability = "demo"

    def __init__(
        self,
        state: dict[str, object],
        *,
        risk: ChangeRisk = ChangeRisk.SAFE,
        fail_verify_for: str = "",
    ) -> None:
        self.state = state
        self.risk = risk
        self.fail_verify_for = fail_verify_for
        self.events: list[str] = []

    def plan(self, operation, *, context, resources):
        before = self.state.get(operation.subject)
        after = operation.params.get("value")
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                before=before,
                after=after,
                risk=self.risk,
                reason="state differs",
                changed=before != after,
            ),
        )

    def snapshot(self, operation, change, *, context, resources):
        self.events.append(f"snapshot:{operation.operation_id}")
        return self.state.get(operation.subject)

    def precondition(self, operation, change, snapshot, *, context, resources):
        self.events.append(f"precondition:{operation.operation_id}")
        return snapshot == change.before

    def apply(self, operation, change, *, context, resources):
        self.events.append(f"apply:{operation.operation_id}")
        self.state[operation.subject] = change.after

    def verify(self, operation, change, *, context, resources):
        self.events.append(f"verify:{operation.operation_id}")
        if operation.operation_id == self.fail_verify_for:
            return False
        return self.state.get(operation.subject) == change.after

    def rollback(self, operation, change, snapshot, *, context, resources):
        self.events.append(f"rollback:{operation.operation_id}")
        if snapshot is None:
            self.state.pop(operation.subject, None)
        else:
            self.state[operation.subject] = snapshot


class _MultiChangeHandler:
    capability = "demo"

    def __init__(self, state: dict[str, object]) -> None:
        self.state = state
        self.events: list[str] = []

    def plan(self, operation, *, context, resources):
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject="a",
                before=self.state.get("a"),
                after="new-a",
                changed=True,
            ),
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject="b",
                before=self.state.get("b"),
                after="new-b",
                changed=True,
            ),
        )

    def snapshot(self, operation, change, *, context, resources):
        self.events.append(f"snapshot:{change.subject}")
        return self.state.get(change.subject)

    def precondition(self, operation, change, snapshot, *, context, resources):
        self.events.append(f"precondition:{change.subject}")
        return snapshot == change.before

    def apply(self, operation, change, *, context, resources):
        self.events.append(f"apply:{change.subject}")
        self.state[change.subject] = change.after

    def verify(self, operation, change, *, context, resources):
        self.events.append(f"verify:{change.subject}")
        return change.subject != "b"

    def rollback(self, operation, change, snapshot, *, context, resources):
        self.events.append(f"rollback:{change.subject}")
        self.state[change.subject] = snapshot


class _FailFinalAudit(JsonlAuditWriter):
    def write(self, record):
        if record.get("status") == "APPLIED":
            raise DesiredStateAuditError("simulated final audit failure")
        super().write(record)


class _PlanOnlyHandler:
    capability = "demo"

    def plan(self, operation, *, context, resources):
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                changed=True,
            ),
        )


class DesiredStateExecutorTests(unittest.TestCase):
    def _raw(self, values=(("first", "a", "new-a"),)):
        return {
            "format": "jb-desired-state",
            "version": 1,
            "targets": [
                {
                    "selectors": [{"kind": "device", "value": "host-a"}],
                    "operations": [
                        {
                            "id": operation_id,
                            "capability": "demo",
                            "action": "ensure",
                            "subject": subject,
                            "params": {"value": value},
                        }
                        for operation_id, subject, value in values
                    ],
                }
            ],
        }

    def _loaded(self, tmp: str, raw=None):
        path = Path(tmp) / "desired.json"
        path.write_text(
            json.dumps(self._raw() if raw is None else raw),
            encoding="utf-8",
        )
        return load_document_file(path)

    def test_load_and_inspect_do_not_expose_operation_params(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = self._raw()
            raw["targets"][0]["operations"][0]["params"]["secret"] = "DONT-PRINT-ME"
            loaded = self._loaded(tmp, raw)
            value = inspect_document(loaded, device_id="host-a")
            rendered = json.dumps(value)

        self.assertEqual(value["operations"][0]["id"], "first")
        self.assertNotIn("DONT-PRINT-ME", rendered)

    def test_plan_public_dict_redacts_before_after_values(self):
        state = {"a": "SECRET-BEFORE"}
        handler = _StateHandler(state)
        registry = HandlerRegistry()
        registry.register(handler)
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(tmp)
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            public = json.dumps(plan_public_dict(report))

        self.assertNotIn("SECRET-BEFORE", public)
        self.assertNotIn("new-a", public)
        self.assertEqual(report.changed_count, 1)

    def test_guarded_change_requires_explicit_policy(self):
        state = {"a": "old"}
        handler = _StateHandler(state, risk=ChangeRisk.GUARDED)
        registry = HandlerRegistry()
        registry.register(handler)
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(tmp)
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            with self.assertRaises(DesiredStatePolicyError):
                apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(),
                    audit=JsonlAuditWriter(Path(tmp) / "audit.jsonl"),
                    lock_path=Path(tmp) / "lock",
                )

        self.assertEqual(state["a"], "old")
        self.assertEqual(handler.events, [])

    def test_precondition_change_aborts_before_mutation(self):
        state = {"a": "old"}
        handler = _StateHandler(state)
        registry = HandlerRegistry()
        registry.register(handler)
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(tmp)
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            state["a"] = "changed-outside-executor"
            with self.assertRaises(DesiredStatePolicyError):
                apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(),
                    audit=JsonlAuditWriter(Path(tmp) / "audit.jsonl"),
                    lock_path=Path(tmp) / "lock",
                )

        self.assertEqual(state["a"], "changed-outside-executor")
        self.assertEqual(
            handler.events,
            ["snapshot:first", "precondition:first"],
        )

    def test_apply_and_verify_write_redacted_audit(self):
        state = {"a": "old"}
        handler = _StateHandler(state)
        registry = HandlerRegistry()
        registry.register(handler)
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(tmp)
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            audit_path = Path(tmp) / "audit.jsonl"
            result = apply_plan(
                report,
                registry=registry,
                policy=ApplyPolicy(),
                audit=JsonlAuditWriter(audit_path),
                lock_path=Path(tmp) / "lock",
            )
            audit_text = audit_path.read_text(encoding="utf-8")

        self.assertEqual(result.status, "APPLIED")
        self.assertEqual(state["a"], "new-a")
        self.assertEqual(
            handler.events,
            [
                "snapshot:first",
                "precondition:first",
                "apply:first",
                "verify:first",
            ],
        )
        self.assertIn('"status":"APPLYING"', audit_text)
        self.assertIn('"status":"APPLIED"', audit_text)
        self.assertNotIn('"before"', audit_text)
        self.assertNotIn('"after"', audit_text)
        self.assertNotIn("new-a", audit_text)

    def test_verify_failure_rolls_back_in_reverse_order(self):
        state = {"a": "old-a", "b": "old-b"}
        handler = _StateHandler(
            state,
            fail_verify_for="second",
        )
        registry = HandlerRegistry()
        registry.register(handler)
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(
                tmp,
                self._raw(
                    (
                        ("first", "a", "new-a"),
                        ("second", "b", "new-b"),
                    )
                ),
            )
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            audit_path = Path(tmp) / "audit.jsonl"
            with self.assertRaises(DesiredStateApplyError):
                apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(),
                    audit=JsonlAuditWriter(audit_path),
                    lock_path=Path(tmp) / "lock",
                )
            audit_text = audit_path.read_text(encoding="utf-8")

        self.assertEqual(state, {"a": "old-a", "b": "old-b"})
        self.assertEqual(
            handler.events[-2:],
            ["rollback:second", "rollback:first"],
        )
        self.assertIn('"status":"ROLLED_BACK"', audit_text)

    def test_multiple_changes_from_one_operation_rollback_independently(self):
        state = {"a": "old-a", "b": "old-b"}
        handler = _MultiChangeHandler(state)
        registry = HandlerRegistry()
        registry.register(handler)
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(tmp)
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            with self.assertRaises(DesiredStateApplyError):
                apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(),
                    audit=JsonlAuditWriter(Path(tmp) / "audit.jsonl"),
                    lock_path=Path(tmp) / "lock",
                )

        self.assertEqual(state, {"a": "old-a", "b": "old-b"})
        self.assertEqual(
            handler.events[-2:],
            ["rollback:b", "rollback:a"],
        )

    def test_final_audit_failure_rolls_back_verified_mutation(self):
        state = {"a": "old"}
        handler = _StateHandler(state)
        registry = HandlerRegistry()
        registry.register(handler)
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(tmp)
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            audit_path = Path(tmp) / "audit.jsonl"
            with self.assertRaises(DesiredStateApplyError):
                apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(),
                    audit=_FailFinalAudit(audit_path),
                    lock_path=Path(tmp) / "lock",
                )
            audit_text = audit_path.read_text(encoding="utf-8")

        self.assertEqual(state["a"], "old")
        self.assertIn("rollback:first", handler.events)
        self.assertIn('"status":"ROLLED_BACK"', audit_text)

    def test_execution_contract_is_checked_before_mutation(self):
        registry = HandlerRegistry()
        registry.register(_PlanOnlyHandler())
        with tempfile.TemporaryDirectory() as tmp:
            loaded = self._loaded(tmp)
            report = build_plan_report(
                loaded,
                registry=registry,
                device_id="host-a",
            )
            with self.assertRaises(DesiredStateRunError):
                apply_plan(
                    report,
                    registry=registry,
                    policy=ApplyPolicy(),
                    audit=JsonlAuditWriter(Path(tmp) / "audit.jsonl"),
                    lock_path=Path(tmp) / "lock",
                )

    def test_in_memory_mapping_has_deterministic_hash(self):
        raw = self._raw()
        first = loaded_document_from_mapping(
            raw,
            source="identity-template:test",
        )
        second = loaded_document_from_mapping(
            dict(reversed(list(raw.items()))),
            source="identity-template:test",
        )
        self.assertEqual(first.sha256, second.sha256)
        self.assertEqual(first.size_bytes, second.size_bytes)
        self.assertEqual(first.document.version, 1)

    def test_source_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.json"
            target.write_text(json.dumps(self._raw()), encoding="utf-8")
            link = Path(tmp) / "link.json"
            link.symlink_to(target)
            with self.assertRaises(Exception):
                load_document_file(link)


if __name__ == "__main__":
    unittest.main()
