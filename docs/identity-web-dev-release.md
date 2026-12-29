# DEV web interaction and release candidate (no cloud execution)

The existing user-flow gate now serves HTML login when a validated /connect/authorize
GET explicitly accepts text/html. Credential login stays same-origin on the issuer,
via the existing CSRF-protected JSON endpoint; external JS/CSS are served only through
the gated user-flow host. Authenticated authorization GET renders encoded hidden
fields with anti-forgery and protected consent proof, explicit approve/deny, accessible
Vietnamese labels, no inline scripts. Native form POST requires same Origin, CSRF,
exact consent proof and a single valid decision. Existing header-based API contract
remains; mixed/duplicate proof channels, wrong origin and tampered requests denied.
Previously bound browser interaction requires fresh credential authentication on re-entry, not a second grant.
Deny yields access_denied with no code; approval commits before redirect. CSP blocks
framing and third-party resources; form action permits issuer and exact callback
origin for the browser redirect. No login/consent HTML when gates disabled.

## Exact proposed first-party DEV client (owner approval before seed)

Organization YSuperApp / Neon project YSuper icy-butterfly-83284493 / branch dev
br-spring-cloud-brf3l0zs / DB ysuper. Issuer https://ysuper-be-dev.onrender.com/.
Owner-only seed proposed: exactly one Customer role (normalized CUSTOMER, never Admin
or System), one public client `ysuper-web-dev`, `ConsentTypes.Explicit`, sole callback
`https://ysuper-fe-dev.vercel.app/api/auth-callback` and PKCE S256. Use the existing
OpenIddict application manager / role manager in a reviewed private owner-only runner
with transaction and verify preflight absence, no replacement of unexpected existing seed.
Descriptor fields: ClientType Public; Permissions Endpoints.Authorization, Endpoints.Token,
GrantTypes.AuthorizationCode, ResponseTypes.Code, Prefixes.Scope + profile.read;
Requirements.Features.ProofKeyForCodeExchange. No client secret, wildcard, grant for
refresh/client credentials/implicit, admin or profile.write yet. The BFF intentionally
does not request offline_access until durable session serialization/refresh design is ready.
The existing BE policy remains 15 minute access / seven-day absolute sessions and refresh
where explicitly permitted, tested in disposable CI. Seed not run; exact owner-only
runner/checksum and narrowly scoped grant script require release review.

## Exact grants proposed (not executed)

Existing approved SELECT/INSERT DataProtectionKeys and SELECT migration history remain.
Runtime ysuper_runtime: SELECT AspNetRoles, OpenIddictApplications, OpenIddictScopes;
SELECT/INSERT AspNetUserRoles; SELECT/INSERT/UPDATE AspNetUsers, UserProfiles,
IdentitySessions, IdentityChallenges, OpenIddictTokens, OpenIddictAuthorizations;
INSERT only ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext") on IdentityMailboxOutbox.
Dedicated login ysuper_mailbox_operator: USAGE public, SELECT IdentityMailboxOutbox,
DataProtectionKeys, UPDATE only ("State","Attempts","LeaseId","LeaseUntil","AvailableAt",
"Ciphertext") on IdentityMailboxOutbox. No owner membership, account access, DELETE,
DDL/role/client administration, grant option, key writes, or credential sharing.
See identity-activation-dev.md, identity-mailbox-dev.md and identity-mailbox-operator-dev.md.
Neon DEV direct host confirmed from Connect view with pooling off: ep-flat-heart-brsjan71.c-6.ap-southeast-1.aws.neon.tech.
Review role inheritance, existing grants and migration history,
private DP-only certificate access/runner/synthetic test allowlist before approval.
No migration, grant, seed, credential distribution, live mailbox or retention operation
in this PR. Vercel BFF separate AES key needs independent approval; no cert reuse.

## Proxy/key-ring release gate

Render's official Web Services documentation states TLS terminates at its load balancer
and forwards HTTP (https://render.com/docs/web-services). It does not establish a
stable, verifiable immediate peer IP and forwarded-proto sanitization contract for
this specific service. Do NOT trust all IPs, trust arbitrary X-Forwarded-Proto, use
forwarded client identity, or disable OpenIddict HTTPS. Get a documented trusted
immediate proxy contract or a reviewed alternate HTTPS architecture, then verify
actual discovery, JWKS, scheme and persisted encrypted DP restart/readiness with
explicit approval. For now IdentityServer:Enabled=false, UserFlows:Enabled=false,
Vercel BFF absent/false; do not flip any flags, no login UAT on live cloud. Check
provider callback/log query redaction. No main/Production/YMo or paid plan changes.
