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
  identity/user (planned)
  files/services/firewall/... (future)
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

The transaction API is currently exercised with test handlers only. A production
Apply CLI/UI is intentionally not exposed until the first concrete capability
handler provides an explicit snapshot/apply/verify/rollback contract.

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
