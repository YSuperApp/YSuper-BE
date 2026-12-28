# YSuperApp architecture baseline — YS-00-001 / YS-00-002

Date: 28/12/2026. Scope: YSuper-FE, YSuper-BE, YMo-FE-User, YMo-BE.

## Baseline (pinned before first DEV changes)

| Repository | Ref / SHA |
|---|---|
| YSuper-FE | main 9ac5576de5bf2c792a768a1b0e5d536a236e544f |
| YSuper-BE | main 6d19ca4ac913ee1174e49e161a3a6772dceea2c8 |
| YMo-FE-User | dev 5f57a92cfea12bd5cc6afa8e23e36167678be9e4 |
| YMo-BE | dev bafcf6937390a6c4ce19c81834be5fc7b4d6df7f |

YSuper FE/BE main initially had only the UI/HTTP foundations. YMo CustomerBearer, CustomerIdentity(issuer,subject), existing Customer ownership and SuperAppSessionAdapter are integration boundaries; use the real adapter following the D-012 agreement. Do not modify YMo Driver/Admin auth or Driver wallet. Existing DEV-only credentials remain isolated; no merging identities by email or phone.

Owner confirmed 28/12/2026: email + password with verified email, Web DEV first (Android/iOS later), Vercel/Render/Neon only DEV and no new costs. SSO provider, mail provider, OIDC issuer/audience, scopes, refresh/revoke policy, and exact YMo contract still require a spike and approval before implementation.

## Context

    Browser → YSuper-FE → YSuper-BE → YSuper DB
                              │
                      scoped authorization / APIs / events
                              │
                 YMo-FE-User → YMo-BE → YMo DB

YSuper-BE is a modular monolith and each major business app is independently deployed. A single YSuper DB and a separate YMo DB; no cross-database join, credentials, or writes. Per-app opaque stable identity references. No direct sharing of refresh/access tokens in launch URLs. Future YMo integration prefers standard OIDC authorization code + PKCE, server exchange, audience-scoped authorization, and revocation via agreed backchannel and revalidation.

## Module ownership

| Module | Owner system | Data |
|---|---|---|
| Identity | YSuper | Verified email, credentials, auth clients/grants, session/revoke |
| Users | YSuper | Authoritative profile, stable subject, roles |
| MiniApps | YSuper | Registry, scopes, allowed origins, availability |
| Notifications | YSuper | Messages, read state, preferences |
| Wallet / Payments | YSuper | Customer ledger, payment intents, refunds, reconciliation |
| Rewards | YSuper | Loyalty points/awards |
| Ride | YMo | Quote, trips, driver/vehicle/dispatch, tracking/history, ratings |
| Driver/Admin | YMo | Existing auth, wallet/settlements, operations |

Inside YSuper-BE, introduce Modules/<Name> with feature-local API/application/domain and data mappings as each module is implemented; Infrastructure and Shared only for cross-cutting support. Do not create empty placeholder endpoints or business tables merely to imply completion. Migration is owned by the application, not by other databases.

## Onboarding UX acceptance (YS-00-002)

Register via email/password, generic response for existing identifier, expiring single-use email-verification link, invalid/expired/retry states, verified-account login, generic wrong-credentials/unverified handling consistent with policy, password recovery with one-time token, profile and revoke/logout. DEV mail goes only to approved test recipients or a local mail sink; no unsolicited messages. Owner approval of password/recovery policy, email provider, UX, terms/privacy and test accounts still pending. No raw password, token, PII or secrets in logs; no synthetic success.

## Invariants

- Approved DEV data only, separate issuer/keys/clients from PROD.
- Preserve cash-first YMo booking until wallet sandbox is approved.
- Stable opaque subject from validated issuer; no spoofable customer ID.
- No shared signing key with Driver/Admin; validate audience, lifetime, scope; fail closed.
- Backend service owns its DB; transactional outbox/events later, no distributed DB joins.
- Provider selection and exact D-012 contract are unresolved tasks, not confirmed behavior.
