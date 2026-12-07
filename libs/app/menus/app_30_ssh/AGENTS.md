# SSH Manager instructions

- SSH Manager controls ordinary system-user SSH access: the managed key may be used for an interactive terminal login and, through the same account, also for SCP/SFTP file transfer. Do not describe this account as an SFTP-only sandbox.
- Ordinary SSH users should use Bash for the expected interactive terminal experience. Read and change the configured login shell through `JBLibs.systemUserManager.sshMng`; never rewrite `/etc/passwd` directly. If an existing account is not using Bash, show the current shell and offer an explicit confirmed switch to `/bin/bash` instead of changing it automatically.
- Key delivery uses the shared `libs.app.mail_hlp` SMTP wrapper and `libs.app.ssh_key_bundle`; do not implement another SMTP client or ZIP writer in this menu.
- The recipient for a system user is stored in the user-owned XDG file `~/.config/jb_sys_apps/contact.jsonc` through `libs.app.user_contact`. Keep the directory mode `0700`, file mode `0600`, and ownership assigned to that system user.
- Contact configuration contains no SMTP credentials and no SSH key material. Key files are read from the current `~/.ssh/sshManager` state only when a mail is sent.
- Imported public-only keys use a dummy private file internally only for manager bookkeeping. UI must identify them as `PUB`, never display the dummy as a private key, and must not offer mail delivery. Generated managed pairs are `PUB+PRIVATE` and may expose public/private display and mail delivery.
- User/key safety decisions must use the effective active `authorized_keys` count, not only keys present in `~/.ssh/sshManager`. The user detail must show managed-key and authorized-key counts separately so externally provisioned keys remain visible.
- Key material must not appear in text/HTML mail bodies or logs. The subject, body, and ZIP README must state that the package is for ordinary SSH terminal access, with optional SCP/SFTP transfer through the same account; the concrete server host remains separate.
- The ZIP README may document default SSH port 22, terminal login, Total Commander, and WinSCP usage.
- WinSCP uses only the private key. Total Commander Secure FTP/SFTP requires both private and public key files. Password remains empty unless delivered separately.

- Shared IPv4/IPv6 CIDR collections must use JBLibs `edit_ip_cidr_list()` rather than whole-list CSV text replacement. Named shared network-list rows and root source-policy rows should display compact counts in the parent menu; detailed addresses belong in the editor/preview, not in long `atRight` strings.
- Root SSH source-list references are edited with the standard JBLibs `select()` toggle workflow. Parent-menu status must show selected-list count and CIDR counts without forcing entry into an input/editor merely to inspect state.
- Guarded root Apply evaluates its read-only preflight while rendering the menu. Missing root key, non-root sudo+SSH-key fallback or current-source allowlist prerequisites disable Apply with the blocking reason; callback/live apply must still revalidate before mutation.

- Per-user SSH password source policy is owned by `user_password_policy.py` + `menu_user_password_policy.py`. The authoritative modes are `INHERIT`, `DISABLED` and `SOURCES`; do not reintroduce the old direct `setPasswordLogin()` UI as a parallel path.
- Source restriction and authentication method are orthogonal. Root remains fixed key-only + source allowlist. For ordinary users, `SOURCES` means password is accepted only from resolved named/direct CIDR and all other addresses are key-only. Shared network-list edits change desired resolution only; live sshd changes exclusively through explicit local Apply.
- Managed TOTP has higher precedence than per-user password SOURCES. A user with active key+TOTP must not be switched to source-restricted password mode unless the policies are explicitly redesigned together.
- Parent menus and headers show only counts/mode for source policies; full resolved CIDR content belongs in editor/preview so the terminal layout remains bounded.
