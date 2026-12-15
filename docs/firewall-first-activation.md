# First UFW activation (Firewall Manager 0.16.1)

Redmine #3841. Test on a disposable VM with independent console access.

- With UFW installed but inactive, open Firewall Manager. Local rules,
  shared CIDR lists, Node-RED bindings, import and read-only previews must
  remain available. No save or preview enables UFW.
- The activation item must be disabled when effective SSH ports cannot be
  resolved or no explicit inbound TCP allow defines each port. In the example
  with SSH configured on 12345, an allow for 22 or UDP/12345 is insufficient.
  The blocked reason includes the missing port(s).
- Create the intended restricted TCP allow in the local desired editor, or
  use an already persisted native UFW rule. Reopen the menu. A direct
  port-specific allow in the resolved IPv4/IPv6 candidate or native user
  rules can satisfy the gate; a named UFW application is represented by its
  persistent compiled rules. IPv6-only allowance is not counted when UFW
  IPv6 is disabled. A known current SSH source/destination/family must match.
  A rule bound to an interface cannot be proven to cover the current SSH
  transport by SSH_CONNECTION alone.
- This is a conservative explicit-rule declaration check, not an evaluator
  of arbitrary iptables chains or a guarantee of reachability. It never
  creates a broad rule or changes SSH settings. Confirm only a reviewed
  candidate, then use the existing independent rollback, UFW dry run and
  mandatory fresh SSH acknowledgement. Declining/missing the ACK restores the
  previous inactive state and managed files.
- If the native rules, SSH ports or UFW defaults change during the guarded
  activation, it must abort before live enable; after staging, it must restore
  the managed files. Test this in the existing isolated regression fixture.

Never test first activation on a production server with only one management
path. Hub, startup, timer and remote settings may not perform UFW Apply.

## Compact diagnostics (0.16.2)

When first activation is blocked, the status at the right is short and the
reason appears below it in separate choice-less information rows. Verify on
a normal-width terminal that the full missing SSH port and reason remain
readable without stretching the header. Each diagnostic content line is at
most 68 characters before standard c_menu alignment padding. No automatic
OFF marker is shown for an unavailable action. Existing preflight, rollback
and fresh SSH confirmation remain unchanged.
