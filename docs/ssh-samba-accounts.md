# Local system-user Samba accounts

SysApps 2.26.7, SSH Manager 1.5.7, JBLibs 1.2.68 (Redmine #3842).

## Account profiles

The main SSH Manager table displays Profile:

- UNIX: ordinary Unix identity without a known Samba account.
- UNIX+SMB: ordinary Unix identity with a matching local Samba account.
- SMB ONLY: explicit restriction profile, ordinary UID/GID and home retained for Samba shares and ACLs. Terminal actions are absent, shell is nologin, Unix password is locked, and an independent managed sshd DenyUsers rule denies SSH (including SSH file transfer). The ordinary Unix group editor is shared by both account menus. Primary group and supplementary ACL groups remain editable subject to ownership/privilege checks.
- SMB ONLY !: incomplete transition or observed restriction/passdb drift; use the explicit repair action. PROFILE ? or UNIX ? indicates unknown metadata/inventory, not confirmed absence.

Choose UNIX, UNIX+SMB or SMB ONLY during user creation when the local backend is supported. For existing accounts, Profile explicitly restricts or repairs the account; returning to ordinary access is separately confirmed and retains the locked Unix password. Existing SSH keys and per-user policies are preserved, not re-created. Active user processes prevent a profile transition; disconnect existing sessions/backup jobs first. An incomplete transition keeps the restriction intent. Do not manually delete the root-managed registry to unlock a user.

The host-bound local registry is /etc/jb_sys_apps/local_user_access_profiles.json (0600). It records username, UID, transition state and previous shell; no credential. Missing or unreadable identity/profile information is handled conservatively. SSH config changes use the shared managed config backend, verify effective settings and preserve root settings; existing SSH daemon sessions are not killed.

## Passwords and deletion

Open the smb submenu. It shows account/backend state, server role and global Unix password sync. States: ABSENT, PRESENT, DISABLED, UNAVAILABLE, UNSUPPORTED, UNKNOWN, PROTECTED. Local standalone tdbsam/smbpasswd is supported with either global Unix password sync setting. Root-local passdb commands do not update Unix shadow or modify Samba configuration. Choose Samba password only or the explicit combined Unix + Samba action. A password is entered once, passed via stdin and never stored, exported, logged or sent to Hub. Unix lock is retained, disabled Samba state preserved. A two-backend change can partially succeed; retries are manual. An external SMB password change with global sync enabled may alter Unix shadow; independent SSH denial and nologin remain, and the next profile check reports drift.

UID0, authoritative Hub identities and SFTP-managed accounts/service credentials are protected. Group editing is explicit, never automatically edits share ACLs; a primary group change can change file ownership in the home. Privileged group choices are excluded for SMB-only accounts, and newly granted or unverifiable sudo triggers membership rollback attempts and a diagnostic. Removing only Samba leaves the Unix identity, files and profile intact. Confirmed Unix deletion uses the existing verified backup and passdb cleanup before userdel; profile and owned SSH denial are removed only after verified Unix deletion. Nonstandard/symlinked home deletion remains deliberately blocked.

## Runtime acceptance

Use an isolated ordinary non-sudo account on a test/backup host with local Samba:

1. Create each of the three profiles; verify the user table, ordinary home and expected account menu.
2. SMB ONLY: check nologin, locked Unix password and actual denied SSH authentication; check access to an existing Samba share using a client. Edit primary and supplementary ACL groups; verify membership and access. Reconnect SMB after group changes.
3. Change only Samba password; verify Unix state unchanged. Change both explicitly, verify the Unix lock and Samba access. Exercise global sync both on and off without changing server-wide configuration from SysApps.
4. Explicitly return to ordinary profile; Unix password stays locked. Convert back after disconnecting active processes. Confirm the profile-specific detail menu changes.
5. On disposable accounts only, test Samba-only removal and complete Unix removal with backup. Unknown backend, stale profile and protected identities must not trigger unsafe mutations.

The library CI uses disposable real Samba fixtures with both sync settings. Target runtime acceptance is separate.

Read-only diagnostics: command -v smbd pdbedit smbpasswd testparm; sudo testparm -s --parameter-name='server role'; sudo testparm -s --parameter-name='passdb backend'; sudo testparm -s --parameter-name='unix password sync'; sudo pdbedit -L. Never export password hashes for diagnostics.
