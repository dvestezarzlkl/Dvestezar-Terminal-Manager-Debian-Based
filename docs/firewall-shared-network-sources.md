# Shared network sources in Firewall Manager

The shared named IP/CIDR editor is available from HOME, SSH, Firewall Manager and Hub settings (`lists`). All entry points use the same local catalog and revisioned Hub sync; editing a list does not apply either SSH or UFW.

Redmine #3693, local reference integration (Firewall Manager 0.15.0).

## Ownership and compatibility

- The existing SysApps network-list catalog is managed through SSH Manager
  and synchronized via Hub schema 013. Its local runtime cache is
  `/etc/jb_sys_apps/network_lists.json`. There is no second catalog.
- `firewall.json` v4 stores `source_lists` names alongside the direct CIDR
  source of a non-VPN standard rule or the direct `sources` of a Node-RED
  binding. v1/v2/v3 load with the existing migration/normalization path.
  An older client must reject saved v4 instead of losing reference semantics.
- A Node-RED binding may use explicit ANY, but not together with restricted
  sources. Ordinary standard rules retain the existing explicit direct
  source/ANY semantics; VPN BAN/isolation rules do not accept list references.
- The effective local projection takes one catalog snapshot and reuses the
  shared restricted resolver. Missing, empty or invalid references, /0 and
  excessive expansion fail before UFW mutation. If a rule has a fixed
  destination, every resolved source must match its address family.
- Effective rules keep the original position and first UID. Additional
  sources use deterministic, collision-checked derived IDs. The pure compiler
  rejects unresolved enabled standard references.
- Host-local Hub reporting continues to use the existing concrete-rule
  dataset. Disabled unresolved reference definitions stay in the local
  configuration. Central rule definitions and N:M inventory groups need the
  subsequent typed Hub contract; this stage does not migrate the shared DB.

## Target VM acceptance after a coordinated release

Use an isolated dev-vm and the standard SysApps Update mechanism. Keep an
independent management session available. Do not test on production first.

1. In SSH Manager create a temporary named list with explicit non-management
   IPv4 and IPv6 test sources. Verify the list and its Hub revision.
2. In Firewall Manager create a non-management TCP standard rule and select
   the named source list. Use the same named list for a Node-RED binding if a
   disposable test instance is available. Verify the desired config retains
   the names, not expanded copies.
3. Preview effective rules: the IPv4/IPv6 candidates must contain the expected
   sources and ports, with no unintended ANY. Confirm no UFW mutation happened.
4. Use only the existing guarded local Apply and its rollback/fresh-session
   acknowledgement when required. Reopen the menu: the semantic diff must be
   empty. Verify the concrete host-local Hub report.
5. Edit the temporary list; sync and reopen Firewall Manager. Verify pending
   changes and the exact semantic diff. A changed effective source between
   preview and confirmation must cancel activation. Do not accept a stale
   preview.
6. Disable/remove the disposable bindings and rules, explicitly review and
   Apply the cleanup, then remove the temporary list.

No timer, Hub sync, editor save, or web action may mutate UFW or SSH. The
existing guarded manual Apply remains the only firewall activation path.
