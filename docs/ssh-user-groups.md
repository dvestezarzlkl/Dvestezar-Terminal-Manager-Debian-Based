# SSH user groups (SSH Manager 1.5.4)

Redmine #3840. The main SSH user list uses the Disk Manager-style selectable
c_menu table: User | Primary group | Grp+ | Sudo | Mgd | Auth. Widths follow
actual data, without truncating names or counts. Unknown groups show `?`.
The original row selection and full user detail are unchanged.
The detail and groups submenu display the primary name and numeric GID
separately from supplementary memberships. The primary group can be changed explicitly for verified local non-sudo accounts.
JBLibs validates local user/group records and exact UID/GIDs, then runs the
standard usermod -g operation and verifies memberships. Its home ownership
side effects and potential additional permissions are explicitly confirmed;
no filesystem rollback is promised. The pre-change effective-sudo check is not
a prediction of custom sudoers group policy. After a successful GID change,
positive or unknown effective sudo access is reported as a review-required
result; the actual group change is not silently reverted.
The parent menu shows counts only; `g` opens the single paged membership view.

## Runtime acceptance

- Add/remove group uses the shared `JBLibs.input.select(itemsOnPage=25)`.
  Verify PgUp/PgDn, Home/End, F3/f filter, clearing/invalid/cancel and the
  exact selected group on a long group catalog. Protected memberships are
  non-selectable information rows. The view is disabled only for an empty list;
  selection directly confirms removal, without a second list. Callback validates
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

- On a disposable local non-sudo user, select an existing ordinary primary
  group, cancel once, then confirm. Compare `id -g`, `id -Gn`, explicit group
  memberships and home file group ownership before and after. The old primary
  group is not silently added as a supplementary group. Verify a stale UID/GID,
  protected target GID and an unknown/positive effective sudo result block change.

Do not change a production administrator's groups merely to test this menu.
