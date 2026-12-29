# DEV durable mailbox candidate (Phase 02)
 
Scope: synthetic addresses on the explicitly configured 2–10 address allowlist, exact
`@example.invalid` domain. No SMTP, external email, HTTP inbox route or cloud provisioning.
The independent `IdentityServer:UserFlows:MailboxMode=DurableDev` is valid only within
the existing parent + user-flow opt-ins. Do not activate any gate until the operator
workflow, proxy trust and cloud key-ring/role/client readiness are validated.

- Operational SQL-only outbox table, versioned EF migration
  `20261229010000_IdentityMailboxOutbox`. No existing table changes, seed, role or grant.
  EF snapshot is unchanged because the operational table is deliberately not EF-tracked.
  Full idempotent script and incremental mailbox.sql are published by locked CI.
  Apply only the reviewed incremental artifact after owner approval and target/history checks.
  **Existing /health/ready checks pending migrations; apply approved schema before merging/deploying.**
- Same scoped account transaction queues registration, resend/recovery proof and password-change
  notice. Messaging failure rolls back account changes; legacy in-memory CI fixtures retain
  previous behavior. Challenge ID is message ID; duplicate enqueue is a no-op. A password
  change generates its own ID once within the reset transaction. No external send.
- ASP.NET Data Protection purpose separated by message UUID and existing issuer application
  discriminator. Address/purpose/challenge/proof/expiry encrypted and authenticated. No
  plaintext recipient or proof in table. Only synthetic addresses accepted. No payload logs.
- Operator integration service is deliberately not registered in web host or mapped to HTTP.
  It requires a separate direct login and an independently configured read-only DP key-ring
  provider with appropriate decryption certs. A private operator UI/CLI, operator identity
  provisioning and daily retention/reaper scheduling are **separate release gates**.
  Claims use atomic SKIP LOCKED, 60s lease capped at expiry, new lease ID per attempt,
  30s × attempt backoff, five attempts maximum. Expired leases can be recovered. Stale
  acknowledgements rejected. Completion and expired/exhausted rows clear ciphertext.
  Expiry/reaping occurs when the private operator service runs, not automatically via DB.
  A proof may have been invalidated by account service before operator reads it; the
  authoritative challenge service rejects superseded/consumed/expired proofs.
  No claim of exactly-once delivery; retry delivers the same message ID and secret.
  No plaintext output beyond authorized caller's process memory. Metadata-only tombstones
  remain pending an owner-approved bounded cleanup policy. Do not log leases or secrets.
  
Proposed scoped privileges below are **not cloud applied**. Existing tested identity
runtime privileges from identity-activation-dev.md remain separate. No account/role/client
access for mailbox operator; no INSERT/DELETE on outbox for operator, no SELECT/UPDATE/DELETE
for runtime, and no key writes for operator. Restrict public schema CREATE as already required.
  
```sql
-- Only after exact approval and role/owner/privilege preflight; NEVER run on main/production.
GRANT INSERT ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext")
ON public."IdentityMailboxOutbox" TO ysuper_runtime;
-- Dedicated LOGIN ysuper_mailbox_operator provisioned independently, no inherited owner/runtime privileges.
GRANT USAGE ON SCHEMA public TO ysuper_mailbox_operator;
GRANT SELECT ON public."IdentityMailboxOutbox", public."DataProtectionKeys" TO ysuper_mailbox_operator;
GRANT UPDATE ("State","Attempts","LeaseId","LeaseUntil","AvailableAt","Ciphertext")
ON public."IdentityMailboxOutbox" TO ysuper_mailbox_operator;
```

Before real DEV UAT: confirm exact incremental SQL checksum/locked CI, apply approved migration,
verify tenant/DB/branch and history; review separate runtime+operator grant and role/credential
provisioning, ensure encrypted key ring readable in private operator process; implement secured
operator CLI and expiry/retention runbook; review real FE/BFF client callback + same-origin
consent interaction, seed exact approved role/client, verify HTTPS immediate proxy header trust.
Keep feature flags false until all release gates are satisfied.
