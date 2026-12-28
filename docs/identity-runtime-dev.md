# DEV Identity runtime — discovery-only rollout

This is a **disabled-by-default** configuration milestone, not a usable identity provider yet.
It advertises metadata/JWKS when explicitly enabled over trusted HTTPS. All /connect endpoints
return 404; there is no authorization, token, registration, password, email or recovery endpoint,
no client seed, no runtime access expansion, and no migration. Do not connect real applications
to this metadata as if login were available.

## Certificates and secrets

Use separate RSA signing (digitalSignature), encryption (keyEncipherment), and Data Protection
(keyEncipherment) certificates, each password-protected PKCS#12 with unique key pairs, no CA bit.
Use persistent DEV secrets (Render service's encrypted environment configuration); never commit,
log, attach, or send the private PFX/passwords in chat. Use a durable owner-controlled backup
or approved secret manager. Certificates must be valid; only historical DP decryption certs
can be expired. Generate new credentials outside CI and outside the app, not on each startup.
Do not use Development/Ephemeral keys or YMo/TLS keys.

Environment key names (values are intentionally omitted):
- IdentityServer__Enabled (leave unset/false until activation is approved and ready)
- IdentityServer__Issuer = https://ysuper-be-dev.onrender.com/
- IdentityServer__Signing__0__Pkcs12Base64 / IdentityServer__Signing__0__Password
- IdentityServer__Encryption__0__Pkcs12Base64 / IdentityServer__Encryption__0__Password
- IdentityServer__DataProtection__0__Pkcs12Base64 / IdentityServer__DataProtection__0__Password
- IdentityServer__TrustedProxyAddresses__0 (verified Render immediate proxy IP; further exact entries optional)

Do not set global ASPNETCORE_FORWARDEDHEADERS_ENABLED or trust-all; do not accept forwarded host
or derive issuer from user request headers. Render documents TLS termination and public HTTP-to-HTTPS
redirect. Verify the immediate forwarding peer and stability across redeploy/cold start before
configuring it; a guessed IP/CIDR or arbitrary inbound header is not proof. A direct HTTPS deployment
can omit proxy entries. If the proxy cannot be securely pinned, leave the identity feature off.
Don't weaken OpenIddict transport security.

## Database review before activation

Existing Neon YSuper branch dev / database ysuper already has the DataProtectionKeys table.
No new migration. Ask the owner before modifying privileges; verify current database, branch,
runtime role/ownership and existing privileges. Proposed **only** role grant for key ring:
SELECT and INSERT on public."DataProtectionKeys", and USAGE on its specific identity sequence
only if confirmed necessary (resolve via pg_get_serial_sequence). No UPDATE/DELETE/DDL or
grants to OpenIddict tables yet. Test catalog and key-ring health, encrypted contents using
counts/boolean metadata only, no XML/key plaintext output. Identity readiness creates a
protected key on first startup if the key ring is empty. It does not create users or clients.

## Rotation and gate

Keep old signing/encryption certificates as overlapping entries (indices 1/2) during the window;
the provider selects the valid preferred credential; preserve old decryption until all applicable
grants expire. Never remove DP decryption certificate(s) while any historical key record still
needs them. DP entry 0 encrypts newly generated keys, older entries decrypt the ring.
Back up before rotation, test actual old/new tokens when grant issuance exists, and test
protected payload across restart before user onboarding. Maximum 3 certificates per role;
more history requires a reviewed key-retention/migration design. Do not delete key-ring rows to rotate.

Policy configuration: authorization code + PKCE, 2-minute codes, 15-minute access/id tokens,
rolling refresh and non-sliding maximum 7 days, persisted token/authorization entry validation.
This is not proof of session-bound authorization, refresh reuse handling or revocation. Wire
grant/session/client binding, cookie/CSRF/nonce/state, exact client redirects, rate limits,
account verification/recovery and mailbox before enabling actual token issuance. CI uses
loopback HTTPS with a pinned fixture TLS certificate, randomly generated role certificates,
an isolated PostgreSQL data-protection key ring, and no cloud keys or users.
