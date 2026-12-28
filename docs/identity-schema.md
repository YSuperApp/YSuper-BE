# Phase 02 schema foundation: owner-approved provider and policy

Owner approved email/password with verified email; ASP.NET Core Identity + OpenIddict self-hosted on DEV,
isolated test mailbox before delivery provider, access token <=15 minutes, rolling refresh with absolute
7-day lifespan and server revocation. No YMo/main/Production or paid services.

This draft introduces the real backend's EF Identity, profile, challenge, session and OIDC grant model;
no routes or public registration/authentication are enabled yet. Stable Guid subject, normalized email unique,
roles managed by server, profile FK, per-device/client session expiry/revocation, one-time challenge digest,
attempt/expiry constraints, optimistic concurrency tokens (must be advanced atomically by future services).
OpenIddict tables and DataProtection key table are included; the actual persistent signing/encryption keys and
encrypted Data Protection key configuration must precede public identity traffic.

Normal verify remains locked and must not be bypassed. A draft-only CI job generates the additive migration and
new lockfile, tests SQL twice with an isolated PostgreSQL fixture and publishes files for review.
Commit reviewed generated sources and lock, remove preparation workflow before normal CI, inspect SQL,
derive exact runtime grants, request owner approval for the migration and safe sequencing before applying Neon.
Cloud DB baseline remains intact until then. The public Identity/Users/Session endpoints and full acceptance
(including recovery, mail sink, CSRF, device logout/revocation, replay, rotation, privacy and audit) are follow-up,
not supplied by the schema itself. No temporary test bypass in cloud.
