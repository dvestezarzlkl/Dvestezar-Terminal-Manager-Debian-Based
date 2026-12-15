# SSH user groups (SSH Manager 1.5.3)

Redmine #3840. The main SSH user list uses the Disk Manager-style selectable
c_menu table: User | Primary group | Grp+ | Sudo | Mgd | Auth. Widths follow
actual data, without truncating names or counts. Unknown groups show `?`.
The original row selection and full user detail are unchanged.
The detail and groups submenu display the primary name and numeric GID
separately from supplementary memberships. The primary group is read-only:
usermod -g can change home file ownership and requires a separate migration
workflow, not a side effect of supplementary group editing.

## Runtime acceptance

- Add/remove group uses the shared `JBLibs.input.select(itemsOnPage=25)`.
  Verify PgUp/PgDn, Home/End, F3/f filter, clearing/invalid/cancel and the
  exact selected group on a long group catalog. Remove is disabled when
  no editable supplementary membership exists. Callback still validates
  the selected group and current ownership before mutation.
  For example, filter `^backup` on a test catalog, navigate back and forth,
  enter an empty filter to restore the full catalog, and press ESC to cancel
  without changing membership. The original choice number and `(name, gid)`
  stay associated even when the visible rows change.

- Verify column alignment with both short names and long backup account/group
  names, including multi-digit group and key counts. Open two different rows
  using their original numbered selections; the detail must show the exact
  selected username. `Sudo` retains the existing SSH Manager sudo flag;
  the administrator audit remains the place for effective SSH security checks.

- Open SSH Manager after standard SysApps Update. Compare a disposable user's
  group summary with id -gn and id -Gn. Primary GID aliases are excluded from
  the supplementary count.
- Enter the user detail and Unix groups submenu. Add an existing ordinary
  test group, confirm, then verify the exact membership and unchanged primary
  group. Remove that one group and verify again. Existing sessions can keep
  their previous group credentials until a new login.
- Cancellation and stale account/group state must not mutate memberships.
  The editor uses JBLibs ensure_user_group/remove_user_group; it does not
  replace the full supplementary list or create groups.
- UID0/root, authoritative or invalid managed identity profiles and
  SFTP-managed accounts are read-only. sudo, dialout, root and TOTP/SSH
  policy group names and protected GID aliases are not selectable here.
  Use their dedicated management paths. Group membership may change file
  access and SSH privileges; review each confirmation on a disposable account.

Do not change a production administrator's groups merely to test this menu.
