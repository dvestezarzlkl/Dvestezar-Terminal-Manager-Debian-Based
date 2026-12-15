# SysApps 2.26.0: coordinated runtime acceptance

This is the first coordinated test of the current main after the security,
Desired-State, Hub and firewall changes. It is not approval for production
rollout. The normal immutable release tag is globally visible to update checks;
install it initially only on the designated isolated dev-vm.

## Before installation

- Use a disposable VM snapshot or verified rollback point and an independent
  console/management session. Do not test with the only production SSH path.
- Verify that the VM has its own machine ID and does not receive production
  desired policy. Keep Hub and centralized settings automatic import/sync off,
  or connect exclusively to an isolated test Hub using its own credentials.
  Use the existing SysApps settings UI, not direct edits to live system policy.
- Record the current version, Git HEAD and JBLibs gitlink, UFW status and
  managed rules, SSH effective authentication, and Node-RED/SFTP service state.
  Do not include passwords, private keys or credentials in the test report.

## Standard Update and read-only smoke

1. Open `sys_apps` and choose HOME -> `Update me` (u). Confirm the update
   summary, including setup and mandatory JBLibs. Restart SysApps.
2. Expect SysApps 2.26.0, Firewall Manager 0.16.0 and JBLibs 1.2.63. Verify
   the exact release tag and submodule with read-only Git commands from the
   actual installation directory, e.g.:

   ```sh
   git -C /opt/sys_apps describe --tags --exact-match HEAD
   git -C /opt/sys_apps submodule status libs/JBLibs
   sudo sshd -t
   sudo ufw status
   ```

3. Open SSH Manager audit/user menus, Firewall Manager effective Preview,
   Node-RED, Hub and SFTP menus. Confirm no change to live SSH/UFW during
   normal startup, preview or Hub cache sync. On an active unchanged firewall
   the guarded Apply candidate should show no semantic change.
4. Desired-State CLI is read-only: validate, inspect and plan a known
   non-secret fixture according to [desired-state.md](desired-state.md).
   No generic command handler or headless Apply is expected.

## Focused acceptance on the disposable VM

- Follow [firewall-shared-network-sources.md](firewall-shared-network-sources.md)
  for a disposable IPv4/IPv6 CIDR list, ordinary rule, optional Node-RED
  binding, exact preview and stale-preview guard. First compare the read-only
  candidate, and use only explicit local guarded Apply after a separate
  management session is available. Verify cleanup and empty semantic diff.
- Use only a separate Hub test database for schema 014–016 migration and
  membership tests. Follow [hub-multigroup-acceptance.md](hub-multigroup-acceptance.md).
  Verify desired/delivered/applied separation and that old issued Break-Glass
  grants do not expand when membership changes.
- Test identity template export/import/preview with a disposable user and
  no copied secrets. Test Node-RED state/port preview on a disposable instance.
  Do not issue access grants or change production firewall/SSH state.
- Keep production Hub schema unchanged. Do not run its migration until every
  Hub-enabled client supports the new schema, a verified backup exists and
  migration is explicitly approved. Dynamic central source-group and named
  source-reference materialization is still a separate unfinished task.

Record actual version, tag, status/output, expected vs observed result and any
failure. Stop at a failed update or validation; do not bypass the updater,
guarded Apply, rollback or fresh-SSH acknowledgement.
