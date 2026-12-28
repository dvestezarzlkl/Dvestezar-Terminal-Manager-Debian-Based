# SysApps Desired-State Engine

SysApps Desired-State is a declarative host-configuration pipeline built on the
reusable JBLibs `desired_state` package.

It is **not** a remote shell executor.

## Layering

```text
JBLibs desired_state
  parse / validate
  typed document
  target matching
  resources
  handler registry
  plan / change model
            |
            v
SysApps desired_state_executor
  safe source loading + SHA-256
  inspect / redacted preview
  risk gate
  dedicated Apply lock
  snapshot -> precondition -> apply -> verify
  reverse rollback on failure
  redacted JSONL audit
            |
            v
concrete capability handlers
  identity/user (guarded local Apply)
  filesystem.file / filesystem.directory (guarded local transaction backend)
  systemd.service / systemd.timer (guarded existing-unit state)
  firewall.policy (guarded existing Firewall Manager desired state)
  node_red.instance (guarded existing instance config/runtime state)
```

Hub integration is a later distribution/revision layer. The Hub provides desired
state; the host remains responsible for validation, policy and verified Apply.

## Current development state

The headless CLI exposes only read-only commands:

```text
sys_apps desired-state validate FILE
sys_apps desired-state inspect FILE --device-id DEVICE
sys_apps desired-state plan FILE --device-id DEVICE
```

`plan` fails closed when no handler is registered for a matching capability.
No generic shell/command capability exists.

The first production capability is `identity.user`. Headless `desired-state`
remains read-only; Identity/User mutation is exposed only through the explicit
local SSH Manager template menu, which previews the exact plan and invokes the
same guarded transaction API with `allow_guarded=True` and
`allow_destructive=False`.

## Identity/User templates

A non-root SSH account can be exported to one inert
`identity.user-template` Desired-State JSON. The portable document contains
policy/state, not secrets:

- Unix groups and sudo/dialout intent;
- password presence/lock state with `keep-local` secret policy, never a hash;
- TOTP mode with `keep-local` secret policy, never the TOTP secret;
- active public SSH keys only, never private keys;
- resolved password/public-key SSH source CIDRs and TOTP requirement.

Export refuses a user-access policy that is not currently effective. Templates
remain inert under the `__template__:identity.user:<user>` target until import
binds them explicitly to the current host `machine_id`. Local templates are
stored atomically as mode 0600 under
`/etc/jb_sys_apps/identity_templates/<user>.json`.

The interactive user menu can export the current profile, import a validated
JSON for the same selected username, preview the bound plan and perform an
explicit guarded Apply. The imported source file is never executed directly:
it is validated, copied into the local template slot, reloaded, bound and
planned from there.

The `identity.user` handler composes existing owners rather than duplicating
them: JBLibs owns Unix groups and transactional `authorized_keys`; the
existing SysApps SSH access backend owns live sshd placement, validation and
live rollback on failed Apply. User policy Apply is authorized by the explicit
local guarded menu confirmation; it does not wait for a second SSH session.
TOTP enrollment is not copied
or created by template Apply. A password+TOTP template requires a safe local
secret and effective local binding already prepared by the SSH security wizard;
TOTP drift fails closed.

Public keys and generic groups are additive. Sudo/dialout/shell/password-lock
and managed SSH access are explicit guarded state. Before mutation the handler
also proves that the resulting account retains at least one supported SSH login
path. Any stale precondition, failed verification or audit failure enters the
generic reverse rollback.

## Filesystem capability pack

The first phase-6 capability pack adds `filesystem.file` and
`filesystem.directory`. Both capabilities expose only `action="ensure"` and
are always classified as `GUARDED`.

The contract is intentionally narrow:

- the subject is one absolute, non-root path;
- parent directories must already exist and symlinked parent/leaf paths fail
  closed;
- `mode`, `owner` and `group` are explicit required desired state;
- files reference a named Desired-State resource; inline text/base64 resources
  are supported, while external references are rejected until a dedicated
  resolver is available;
- plan state stores only kind/mode/uid/gid and, for files, SHA-256 + size. File
  contents are not retained in Change before/after state;
- Apply composes JBLibs `managed_fs` bounded snapshot + atomic replacement
  primitives;
- rollback restores the exact prior file bytes/metadata or removes only a leaf
  that was originally absent. Directory rollback is deliberately non-recursive
  and fails if external content appeared.

There is no delete action, recursive tree mirroring, implicit parent creation,
remote shell, or automatic headless Apply. The existing executor lock,
precondition, explicit guarded policy, verify, reverse rollback and redacted
audit invariants remain authoritative.

## Systemd capability pack

The second phase-6 capability pack adds `systemd.service` and
`systemd.timer`. It intentionally manages only the runtime/enable state of an
already existing non-template unit. Unit-file bytes remain owned by
`filesystem.file`; the systemd handler does not create, edit, remove or
daemon-reload unit files.

Each operation is `action="ensure"`, always `GUARDED`, and requires explicit
boolean `enabled` and `running` fields. Planning reads the raw state already
exposed by JBLibs `systemdService` rather than collapsing it to booleans:

- only `enabled` / `disabled` unit-file states are accepted;
- only `active` / `inactive` runtime states are accepted;
- `static`, `masked`, `indirect`, `failed`, `activating`,
  `deactivating` and other states fail closed during planning because exact
  rollback is not guaranteed from an externally supplied state;
- if an attempted Apply itself leaves `ActiveState=failed`, rollback may use
  JBLibs 1.2.63 `resetFailed()` solely to clear that failed marker before
  restoring the captured reversible state;
- template/instance subjects are intentionally excluded from the first version.

Enable state and runtime state are independent, so a service may deliberately
be disabled but currently running. Apply uses existing JBLibs
`enable/disable/start/stop` methods and verifies the raw state after every
mutation instead of trusting legacy return-value conventions. Snapshot,
precondition, verify and rollback use the exact reversible state pair.

There is no implicit unit creation, unit-file mutation, restart action, generic
systemctl command channel or unattended headless Apply.

## Firewall capability pack

The third phase-6 capability is `firewall.policy`. It is deliberately a
bridge to the existing Firewall Manager, not another firewall configuration or
UFW backend.

The Desired-State operation does **not** carry firewall rules, VPN servers,
named source lists or the cached central policy. Those remain owned by
Firewall Manager `firewall.json`, the shared network-list catalog and the
existing Hub central-policy cache/composition. The operation has:

- subject exactly `local`;
- `action="ensure"`;
- one parameter `expected_policy_hash`, a lowercase SHA-256 identity of the
  exact compiled managed IPv4/IPv6 candidate already materialized from the
  current local + cached central desired state;
- risk always `GUARDED`.

Planning uses Firewall Manager's existing
`effective_config -> composition -> compiler -> build_candidate` path and
stores only hashes/status in the public Change state. A source change that
produces a different effective compiled candidate fails against
`expected_policy_hash` instead of silently applying newer rules.

Mutation remains exclusively in `app_40_firewall/apply.py`. The bridge adds a
read-only inspection API and a verified public restore of the backup already
created by `apply_local_config()`; it does not add another UFW writer.
Desired-State rollback therefore reuses the same backup and previous
active/inactive state if a later capability or final audit persistence fails.

The production registry intentionally wires `firewall.policy` with no
acknowledgement callback by default. Planning works, but Apply fails closed
unless a specific **local guarded UI** explicitly supplies the live
acknowledgement callback. Hub sync, timers, web/remote callbacks and the
headless Desired-State CLI remain unable to confirm or automatically activate
UFW.

This capability is separate from Redmine #3834 WAN SSH port rotation; it does
not invent, rotate or schedule SSH ports.

## Node-RED capability pack

The fourth phase-6 capability is `node_red.instance`. It manages only the
reversible operational state of an **existing** SysApps-owned Node-RED instance
and composes the existing Node-RED Manager classes instead of parsing or
rewriting instance files independently.

The subject is the instance system user. The typed params are exactly:

- `title`: printable instance title, max 160 characters;
- `port`: integer 1..65535, rejected if another known Node-RED instance owns it;
- `enabled`: systemd enable state;
- `running`: runtime state.

The handler is always `GUARDED`. It loads/saves configuration only through
`cfg_data`, and service state only through the existing `c_service_node`
adapter plus the shared reversible systemd-state helpers. Because
`cfg_data.save()` restarts the instance by design, the handler always restores
the exact desired enabled/running pair after a config Save.

Rollback captures only title, port and reversible service state. If title/port
changed, rollback writes them back through `cfg_data.save()`, then restores the
captured service state and verifies exact equality. Port collisions detected
during rollback fail closed rather than overwriting another instance's binding.

The capability intentionally does **not** carry or modify:

- Node-RED editor users or bcrypt hashes;
- HTTP-node/UI authentication credentials;
- arbitrary `muj-node-config.js` content;
- HTTPS private material;
- firewall bindings;
- install/remove/update actions;
- Node.js/npm lifecycle.

Those remain under their existing SysApps owners and can receive separate typed
capabilities only when they have an explicit safe rollback contract.

## Audit safety

Default plan/audit serialization intentionally excludes:

- operation `params`,
- Change `before`,
- Change `after`.

A future handler may inspect sensitive local state, but it must not place secret
material in public plan fields (`subject`, `reason`, identifiers). Secret payloads
belong behind external resource references/vault resolution.

## Apply invariants

Before the first mutation:

1. every changed capability must implement the full execution contract;
2. all `guarded` / `destructive` changes must be explicitly permitted;
3. a dedicated headless Apply lock must be acquired;
4. snapshots for all changed operations are captured;
5. each capability confirms its optimistic precondition against that snapshot;
6. the `APPLYING` audit event must be persisted.

Only after all preconditions pass may mutation start. After each mutation the handler must verify the result. Any exception, failed
verification, or failure to persist the final `APPLIED` audit event triggers
reverse-order rollback of every Change whose Apply was attempted. The outcome is
persisted as `ROLLED_BACK` or `ROLLBACK_FAILED`.

These invariants are orchestration policy. Concrete handlers may add stricter
guards (fresh SSH ACK, candidate config validation, service-specific rollback,
etc.).
