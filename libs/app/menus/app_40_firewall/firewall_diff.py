"""Semantic +/- diff between live SysApps-owned UFW blocks and desired blocks."""
from __future__ import annotations

from collections.abc import Iterable

from libs.app.policy_control import PolicyDiff, sequence_diff

from .compiler import CandidateResult, DesiredBlock
from .policy import FirewallPolicyError, ManagedBlock, inspect_before_rules


def _flatten(blocks: Iterable[ManagedBlock | DesiredBlock]) -> tuple[str, ...]:
    result: list[str] = []
    for block in blocks:
        for rule in block.rules:
            result.append(f"{block.label} :: {' '.join(rule)}")
    return tuple(result)


def firewall_candidate_diff(result: CandidateResult, *, max_entries: int = 200) -> PolicyDiff:
    """Diff the exact managed-rule snapshots already validated by build_candidate."""
    return sequence_diff(
        _flatten(result.current_blocks),
        _flatten(result.desired_blocks),
        max_entries=max_entries,
    )


def firewall_rule_diff(
    current_content: str,
    desired: tuple[DesiredBlock, ...],
    *,
    allow_openvpn: bool,
    max_entries: int = 200,
) -> PolicyDiff:
    inspection = inspect_before_rules(current_content)
    if not allow_openvpn and inspection.openvpn:
        raise FirewallPolicyError("OpenVPN managed blocks are not valid in IPv6 rules.")

    current_blocks: list[ManagedBlock] = []
    current_blocks.extend(inspection.openvpn)
    if inspection.hard_sources is not None:
        current_blocks.append(inspection.hard_sources)
    if inspection.standard is not None:
        current_blocks.append(inspection.standard)

    return sequence_diff(
        _flatten(current_blocks),
        _flatten(desired),
        max_entries=max_entries,
    )
