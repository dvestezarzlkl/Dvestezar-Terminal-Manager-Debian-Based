# Local system-user Samba accounts

SysApps 2.26.6, SSH Manager 1.5.6, JBLibs 1.2.67 (Redmine #3842).

Open SSH Manager, select a system user and open the Samba account (smb) submenu. States: ABSENT, PRESENT, DISABLED, UNAVAILABLE (no server), UNSUPPORTED (not a supported local standalone backend or global Unix password sync enabled), UNKNOWN (query/tool/identity error). PROTECTED identifies root and the app-owned SFTP service account. Ordinary local account creation and password changes offer Unix only or an explicit combined mode when supported; cancel changes nothing. A password is entered once and sent via stdin, never stored, exported, logged or sent to Hub. A disabled Samba account remains disabled; a locked Unix password remains locked. A Samba-only change does not change the Unix password. Two-backend changes can partially succeed; the error explains what changed, and retries are manual.

Supported local standalone Samba with tdbsam/smbpasswd and unix password sync disabled. No AD/LDAP/member-server mutation; no global configuration edits or service restart. SFTP-managed accounts, UID0 and authoritative Hub ownership are protected. No automatic share/ACL changes. Removing the Samba identity alone leaves Unix and existing files intact; established SMB connections may persist until disconnected. Unix deletion through SSH Manager uses its existing confirmation flow, standard /home/user backup and verified userdel; no removal if backup or passdb verification fails. Nonstandard/symlinked home deletion is deliberately blocked in this path. Samba deletion precedes Unix deletion to avoid an orphan; Unix failure after Samba removal is reported, not automatically compensated with an unknown password.

## Runtime acceptance

Use an isolated normal non-sudo account on a test/backup host with a supported local Samba server. No production account is required for testing:
1. Create Unix only; Samba state ABSENT. Create Samba identity in submenu; verify PRESENT and local access against a preconfigured share.
2. Change Samba password alone; confirm Unix password/lock unchanged. Change Unix password with combined mode; both new credentials should work where permitted, old ones should not. Repeat with locked Unix password and confirm lock retained.
3. Delete Samba account alone; Unix remains. Recreate, then delete test Unix user with explicit backup and Samba cleanup; verify both identities are absent. Use the existing confirmation path, never delete an account holding important data. Cancel or unsupported state must not mutate Samba.
4. If Samba is absent, Unix-only management remains available.

The isolated library CI uses a real disposable standalone Samba tdbsam fixture. Runtime target acceptance remains a separate step.

## Read-only diagnostics when Samba is unavailable or unsupported

Check `command -v smbd pdbedit smbpasswd testparm`, `sudo testparm -s --parameter-name='server role'`, `sudo testparm -s --parameter-name='passdb backend'` and `sudo testparm -s --parameter-name='unix password sync'`. These settings are not changed by SysApps. Do not use a hash-export command to diagnose the account. `sudo pdbedit -L` is sufficient to verify presence without exposing password hashes. If Unix password sync is enabled, this implementation intentionally refuses the Samba mutation rather than risk a second Unix password change or loss of the lock state. Do not blindly change the server-wide setting merely to enable this menu.
