# Scheduler release compatibility — stage 1 (#3843)

The installed Hub schema checker and the candidate release verifier share
one contract. Every migration is explicitly classified in
`libs/app/hub/schema_policy.json`. New required migrations prevent an
unattended update on older schemas; missing optional additive suffixes are
allowed. Unknown applied migrations, gaps and differing SHA-256 checksums
are never compatible.

`read_target_hub_contract(root, sha=..., version=...)` reads regular Git
blobs from a fetched exact SHA (with replacement objects disabled), validates
the version and policy, and computes checksums from the candidate SQL source
with the same newline normalization as the installed loader. It does not
execute or import candidate code, check out a branch, fetch a remote, apply
SQL or expose credentials. Old releases without this policy cannot qualify
for unattended installation.

`HubSchemaManager.check_candidate(connection, contract)` reads the existing
migration ledger using the same two SELECTs as its installed schema check.
It cannot initialize or migrate anything. Existing manual migration and
provider minimum-schema behavior remain in the owning Hub layer.
Historical MariaDB integration fixtures construct a matching historical
contract rather than changing the migration list independently of its policy.

The opt-in `ApplicationUpdater(root, scheduled_target=target)` path now
checks the exact newer release selected by the caller again against remote
refs. After fetching and validating the tag and ancestry, but before
fast-forward, it verifies the target Hub contract and (when Hub is enabled)
the actual database ledger. An unavailable or incompatible Hub blocks the
scheduled update; a disabled Hub does not initiate a connection. Manual
updates retain their existing behavior. The caller must load runtime
configuration first. This is not a scheduler rollout: interactive and Hub
sync locks, OS/Python/setup compatibility and recovery of partial setup
failures still need to be integrated and tested.
The scheduler stage now owns one five-minute systemd tick, local release-check
and Hub cadences, persistent job status and a UI that shows each next due time
separately. Do not enable unattended installation until end-to-end canary
verification.
