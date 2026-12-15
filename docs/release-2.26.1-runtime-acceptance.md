# SysApps 2.26.1 — runtime acceptance

## Scope and preconditions

This patch includes PRs #157, #158 and #159 (Redmine #3839–#3841).
Update only the development VM using the normal HOME Update action (`u`).
Expected versions: SysApps 2.26.1, Firewall Manager 0.16.1, SSH Manager 1.5.1,
JBLibs 1.2.63. Record the installed versions and Hub status. Do not migrate the
shared Hub database; schema 13 remains usable. Schema 16 rollout is separate.

## Shared IP/CIDR lists

Open `lists` from HOME, Firewall Manager, SSH Manager and Hub. Compare names,
entries, counts and synchronization revision. Confirm navigation returns to
the correct caller. Do not edit production lists for testing. If a separate
test catalog is available, check a test edit and synchronization there.
Opening or editing a catalog must not apply live SSH or UFW configuration.

## SSH user group management

Use a disposable local account and an existing non-privileged test group.
Compare the primary group and supplementary count in the main list and detail
with `id -gn USER`, `id -g USER` and `id -Gn USER` (exclude the primary
GID and its aliases from the supplementary count). Enter `groups`, cancel a
change, then add and remove the test group with explicit confirmation.
Verify the exact membership after each operation, with no change to the
primary group or unrelated supplementary groups. Existing sessions retain
their credentials until a new login. Verify that UID 0, managed-profile and
SFTP accounts cannot edit memberships, and policy-owned groups cannot be
changed using the generic editor. Primary group is read-only.

## First UFW activation

Use a disposable VM with out-of-band console access, a known working SSH
connection and inactive UFW; do not disable an active firewall merely to
perform this test. Verify local desired rules, CIDR lists and previews remain
accessible. Use the actual SSH listening port (including a non-default port
if configured). Without a matching explicit TCP allow for that port, first
activation must be blocked and must not mutate UFW state. UDP, deny or rules
restricted to another source are not sufficient. Prepare an appropriate
restricted TCP allow using the existing editor. Preview and follow the
existing guarded Apply, rollback timer and fresh SSH confirmation procedure.
Verify reconnect and final rules; test timeout/rollback only on the
disposable VM. The preflight checks explicit allowances, not complete
iptables reachability, and does not replace the rollback guard.

## Exit criteria

Record actual runtime results against Redmine #3839, #3840 and #3841.
Keep the shared database and other servers unchanged until coordinated
acceptance, verified backups and an agreed migration plan. Dynamic central
CIDR references and global inventory integration remain separate work.
