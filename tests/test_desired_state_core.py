from __future__ import annotations

import unittest

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    HandlerRegistry,
    Planner,
    parse_document,
    parse_legacy,
)


class _ConsumerHandler:
    capability = "demo"

    def plan(self, operation, *, context, resources):
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                before=None,
                after=dict(operation.params),
                risk=ChangeRisk.SAFE,
                reason=f"planned on {context.device_id}",
            ),
        )


class SysAppsDesiredStateConsumerTests(unittest.TestCase):
    def test_submodule_exposes_typed_planner_contract(self):
        document = parse_document(
            {
                "format": "jb-desired-state",
                "version": 1,
                "targets": [
                    {
                        "selectors": [
                            {"kind": "device", "value": "host-a"},
                        ],
                        "operations": [
                            {
                                "id": "demo.ensure",
                                "capability": "demo",
                                "action": "ensure",
                                "subject": "example",
                                "params": {"enabled": True},
                            }
                        ],
                    }
                ],
            },
            source="sysapps-consumer",
        )
        registry = HandlerRegistry()
        registry.register(_ConsumerHandler())

        plan = Planner(registry).plan(
            document,
            device_id="host-a",
        )

        self.assertTrue(plan.has_changes)
        self.assertFalse(plan.guarded)
        self.assertEqual(plan.changes[0].subject, "example")
        self.assertEqual(plan.changes[0].after, {"enabled": True})

    def test_submodule_exposes_legacy_cfg_agent_structure(self):
        document = parse_legacy(
            "*a\n=u root\n+ssh public_key\n",
            source="legacy.conf",
        )
        self.assertEqual(len(document.targets), 1)
        self.assertEqual(document.targets[0].instructions[0].opcode, "=u")
        self.assertEqual(
            document.targets[0].instructions[1].arguments,
            ("public_key",),
        )


if __name__ == "__main__":
    unittest.main()
