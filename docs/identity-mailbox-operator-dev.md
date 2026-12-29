# Private DEV mailbox operator and bounded retention (Phase 02; candidate)

This is a separate console executable, excluded from the backend build/publish and Docker
context. No public mailbox route, email delivery, background worker in the Free Render
web instance, or production operation. No new package references or schema migration.
The deployment still has Identity disabled until ALL release gates are reviewed.

## Private operator setup (not provisioned by this PR)

Build from the reviewed DEV commit using the pinned .NET SDK:

```sh
dotnet restore YSuper-BE.csproj --locked-mode
dotnet build tools/IdentityMailboxOperator/IdentityMailboxOperator.csproj -c Release
```

Run only on a trusted operator-controlled POSIX workstation/private runner. The tool fixes
the DB identity to **ysuper_mailbox_operator**, port 5432, database ysuper, exact DEV direct
host candidate `ep-flat-heart-brsjan71.c-6.ap-southeast-1.aws.neon.tech` and VerifyFull TLS.
Confirm this direct hostname and branch **dev** in Neon before any cloud provisioning.
Do not pass a connection string or change target through arguments. Disposable CI uses
loopback / ysuper_ci only with GITHUB_ACTIONS=true; a DEV target under GitHub Actions is denied.

Inject these values through approved private secret handling; never place actual values
in shell history, Git, chat, CI artifacts or Render application environment:

| Variable | Scope |
|---|---|
| YSUPER_MAILBOX_TARGET | dev (fixed target); ci only on disposable CI |
| YSUPER_MAILBOX_OPERATOR_PASSWORD | dedicated login password, not migrator/runtime |
| YSUPER_MAILBOX_TEST_EMAILS | exact same 2–10 comma-separated synthetic @example.invalid addresses as DEV server |
| YSUPER_MAILBOX_DP_PFX_0 / YSUPER_MAILBOX_DP_PASSWORD_0 | private absolute path to DP-only PFX, separate password |
| YSUPER_MAILBOX_DP_PFX_1/2 and YSUPER_MAILBOX_DP_PASSWORD_1/2 | optional contiguous historical DP certs used for key rotation |

Operator only needs **Data Protection** decrypt certificate(s), not signing or OpenIddict
encryption private keys. Separate encrypted XML repository refuses writes, unencrypted or
unrecognized XML, empty/unreadable key ring, wrong role or excessive key-ring size;
automatic key generation is disabled. Claim preflights decryption of stored keys before
leasing. Protect private certificate copies, destroy/revoke them per rotation procedure.
Owner must separately approve the scope of key access and delivery channel, provision the
dedicated login, and verify grants. Do not copy sensitive values into this documentation.

## CLI

```sh
dotnet run --project tools/IdentityMailboxOperator/IdentityMailboxOperator.csproj -c Release --no-build -- status
dotnet run --project tools/IdentityMailboxOperator/IdentityMailboxOperator.csproj -c Release --no-build -- sweep
dotnet run --project tools/IdentityMailboxOperator/IdentityMailboxOperator.csproj -c Release --no-build -- claim
```

- status returns only aggregate state counts and number of eligible tombstones, not recipient,
  identifiers, payload, credentials, or key material. No PFX needed.
- sweep atomically scrubs **max 100** expired/exhausted rows per invocation via SKIP LOCKED;
  preserves live rows and metadata tombstones. No PFX needed. Proposed private scheduler:
  one sweep every minute with a single local runner/lock and alert if count=100 repeatedly
  or exit nonzero. A later invocation resumes safely. Schedule is NOT deployed; it requires
  an approved private always-on runner with secret management. Do not add a paid service.
- claim rejects redirected input/output/error and missing/dumb TERM before reading config
  or leasing. Use a private, non-recorded interactive terminal, never an SSH session or
  terminal with shared screen/scrollback capture, shell transcript, CI or telemetry.
  Operator explicitly types REVEAL (no payload in ordinary output or audit). Exactly one
  synthetic message revealed directly in terminal for the intended authorized DEV tester.
  Manually input proof into intended DEV interaction; do not send by email, chat, clipboard
  sync, screenshots, or logs. Proof and challenge are credentials; no dump/list endpoint.
  ACK only after safe handoff, RETRY releases with backoff, other input/crash leaves lease
  for recovery. 60-second lease capped at expiry; old/expired leases cannot commit.
  Auth challenge service remains authoritative on superseded/consumed proofs; the CLI
  cannot check account state and does not claim exactly-once external delivery.
  Clear protected terminal session/scrollback afterward. Terminal detection does not
  guarantee recording is impossible; private operator workstation policy is required.
- All commands emit only UTC, fixed command and outcome in stderr audit; no exception
  text, address, challenge, proof, lease ID, password, SQL, connection string or PFX.
  Keep aggregate operation logs under restricted access (proposed 7 days); no durable
  external audit sink is configured. Exit 0 success/cancel/empty, 1 failure or unacknowledged,
  2 usage or redirect denial.

## Retention: separate DBA runbook (NOT scheduled or cloud executed)

Existing operator grant has **no DELETE**; runtime has only five-column INSERT.
Proposal: retain metadata-only terminal tombstones at least 7 days after both expiry and
last transition/backoff. `scripts/mailbox-retention-dev.sql` scrubs no payload and deletes
at most 100 eligible terminal ciphertext-free, lease-free rows per transaction via
SKIP LOCKED. Never deletes pending/leased rows, accounts, challenges, key ring or sessions.
Expiry sweep updates AvailableAt at scrub time; premature tombstone removal avoided.
DBA run is manual, only after separate approval tied to file checksum + exact Neon DEV
target + candidate count. SQL guard checks DB/session role, not Neon branch; verify
project YSuper / dev br-spring-cloud-brf3l0zs / ysuper in console, exact migration
history and grants before run. Do not give this operator/migrator credential to web app
or private scheduler. Preview candidate count (CLI status or read-only DBA query);
if approval obtained, run one batch and verify count, state/privileges. No auto delete
or cloud execution in CI: tests use temporary local PG with fixture rows only.

## Candidate grants and remaining release gates

See identity-mailbox-dev.md (writer 5-column INSERT; operator SELECT outbox/DataProtectionKeys,
UPDATE State/Attempts/LeaseId/LeaseUntil/AvailableAt/Ciphertext only + schema USAGE).
No new grants required by these commands, no new roles, seeds, schema, secret or switches
applied. No account data privileges, key writes, DELETE, DDL, or admin membership for operator.
Verify role LOGIN privilege without inherited membership, direct TLS and branch target.
Runtime identity DML and exact Customer role / OIDC client seed subject to separate owner
approval. Actual FE/BFF callback, same-origin interaction, proxy trust, encrypted key ring,
private CLI workflow, secure external runner, and two-account cloud UAT still required.
