# Live firewall diagnostics and fresh SSH confirmation

SysApps 2.26.5 / Firewall Manager 0.16.3 / SSH Manager 1.5.5 / JBLibs 1.2.66.

## Live rules

In Firewall Manager, under inspection, `f` shows the currently loaded rules and `x` exports a fresh diagnostic snapshot to `/tmp/cur_fw.rules` (owner-only 0600). Both are available with active and inactive UFW. They run only the fixed read-only commands:

- `ufw status verbose` (native UFW status)
- `iptables-save -c` (IPv4 loaded tables and counters)
- `ip6tables-save -c` (IPv6 loaded tables and counters)
- `nft list ruleset` when the executable is available (additional nftables view, potentially overlapping iptables-nft output)

The report is timestamped, explicitly identifies failed sections and is not an iptables-restore input file. Missing nft is noted; no claim is made about native nft rules without that tool. An incomplete report may still aid diagnosis and is marked partial both in its text and in the result. The commands do not reload or change UFW; the export refuses symlink, hard-linked and foreign-owner targets and uses atomic private file publication. The command snapshots are sequential observations, not an atomic kernel transaction.

## Fresh SSH acknowledgement

The SSH wizard and guarded firewall Apply use one JBLibs renderer. Copy the full one-line command into a **client-side** terminal. It opens a distinct connection with SSH multiplexing disabled, invokes only the one-time remote ACK, and exits. Existing independent rollback and token/session validation are unchanged. Keep the standalone remote command for custom NAT, DNS or other unreachable advertised interface addresses. Never log live ACK tokens.

## Acceptance on a disposable test host

1. Install the immutable 2.26.5 tag through normal SysApps Update; check component versions.
2. Compare `f` output and `x` report with the actual read-only command outputs; verify IPv4, IPv6, native/managed chains, 0600 permissions and no changed firewall state. Repeat with inactive UFW; empty rules and failed sources must be distinguishable.
3. With an independent recovery route available, perform a guarded change that requires ACK. Execute a displayed command from the client using the intended address/port; verify that it exits after ACK, and that original Apply finalizes. Repeat on the SSH wizard for applicable auth profiles; a multiplexed/original connection must still be rejected. Check an expired/no-ACK case only on an isolated recoverable VM.
4. Check shared list counts no longer have duplicate parentheses.

No new Hub migration or automatic activation is required. The unreleased #3843 read-only compatibility preflight already on main is included in this tag; it does not install or activate an automatic scheduler.

For a long report use `sudo less /tmp/cur_fw.rules`; verify the file with `stat -c '%a %U %n' /tmp/cur_fw.rules`. The file is a local diagnostic report and can expose network policy, so keep its private permissions and delete it when no longer needed. The native UFW terminal (`u`) remains separate from the complete live snapshot.
