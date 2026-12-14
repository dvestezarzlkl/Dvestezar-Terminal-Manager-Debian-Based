# Hub multigroup acceptance (schema 016)

Redmine #3693. Do not execute this against production until all Hub clients know
schema 016, a verified database backup exists, and the coordinated release is ready.

## Compatibility and ownership

- On a separate schema-005 or schema-015 database, assign one legacy primary
  group, upgrade through the trusted Hub migrator, and verify that the
  canonical membership table contains exactly that association.
- Before 016, scope resolution uses the legacy single group. After 016,
  an absent canonical membership must never be replaced by the primary
  display mirror. Host inventory synchronization must not change membership.
- Use an authenticated actor with the appropriate hub.groups.read or
  hub.groups.write permission. Read the current membership snapshot before
  replacement and submit its SHA; reject stale SHA, duplicate codes,
  unknown groups, and unauthorized mutations.
- Assign two groups, remove the original group, and verify the host still
  resolves the other group. Verify that group deletion cascades membership.

## Firewall and Break-Glass

- On a disposable dual-stack host, compare host/all/two-group central
  firewall policy selection, deterministic position/UID ordering and
  policy hash. Conflicting same-scope VPN identities must fail closed.
- Changes to membership update desired state, not the live firewall.
  Existing local UFW guarded Apply remains the only live mutation path.
- Verify group-scoped Break-Glass preview and issuance resolve the same
  current group members. Change membership between preview and issuance;
  the old target snapshot SHA must be rejected. Membership changes after
  issuance must not expand an already issued grant.
- Verify central policy writes, membership replacement and delivery serialize
  on the firewall metadata lock. Test transaction rollback on any error.

Dynamic source groups and central named source references are a subsequent
stage; do not mark #3693 complete merely because membership targeting works.
