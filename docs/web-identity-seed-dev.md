# Private DEV web identity seed — review and isolated CI only

`tools/IdentityWebSeed` is a standalone owner-only console application, excluded from Render web build/publish and Docker via existing project exclusion. It is never invoked by startup, an API route or a scheduled workflow. It uses Identity RoleManager and OpenIddict ApplicationManager; no raw cloud INSERT/UPDATE, no auto migration. The only proposed persistent rows are Customer (no role claims) and exact public web client `ysuper-web-dev`, application type web, explicit consent, sole callback `https://ysuper-fe-dev.vercel.app/api/auth-callback`, authorization/token endpoints, authorization code + refresh grants, code response, S256 PKCE requirement, `profile.read` only. OpenIddict special `openid`/`offline_access` need no extra scope permissions. No write/admin/system or additional endpoint, redirect, requirement, claim, secret, setting, user, membership, token or authorization grant is seeded. Existing matching rows are preserved; mismatch of either stops both creates. Existing Customer memberships are left untouched; the operator must review preflight user/role counts independently. Never update or delete a mismatching client/role to force success.

Guard: explicit dev target, fixed direct verified DEV TLS endpoint/DB and exact ysuper_migrator login, exact four migration IDs before DEV runs, no connection during noninteractive rejection. `plan` only compares within a serializable rollback transaction. `apply` additionally requires a nonredirected private terminal and explicit typed phrase, reads the approved migrator password only via private environment, creates only missing roles/client in one serializable transaction (cooperating advisory lock plus unique constraints), no automatic retry. If uncertain commit, repeat **plan** first; do not blindly retry. Error output is bounded status only, no raw SQL/secret/exception. A provider access-log review and exact preflight post-check remain required. This tool does not remove the need for independent affirmative owner authorization before real DEV seed, or grant a new database role or secret. Do not run on a shared CI runner with actual credentials, browser console, Render shell, or log-recorded terminal.

After separately approving the migration and seed with exact PR/checksum, provision the existing migrator credential *only* in the owner's non-recorded private terminal; never copy it to Git, chat, Vercel, Render, or command-line args. Use `YSUPER_WEB_SEED_TARGET=dev`, secure environment injection `YSUPER_WEB_SEED_MIGRATOR_PASSWORD`, run `dotnet run --project tools/IdentityWebSeed/IdentityWebSeed.csproj --configuration Release -- plan`. Verify plan and Neon project/branch/database, confirm scope with owner, run the corresponding `-- apply` in private interactive terminal, type exact displayed confirmation, verify plan again and aggregate DB state. No cloud usage performed by CI. CI mode explicitly pinned to GITHUB_ACTIONS disposable `127.0.0.1/ysuper_ci` and fixture-only password; allows 3 or 4 exact known migrations solely for independent PR compatibility. `fixture-apply` cannot be used outside CI mode. CI tests plan read-only, create, idempotency, no user/token/membership, conflicting role/client refusal without partial create, and noninteractive DEV denial. Cloud activation remains blocked by required BFF role/grants/secret, private mailbox operator, trusted proxy & DP/key ring, combined real wire/UAT and FE audit.

## Optional protected DEV release adapter (review separately)

Standalone private-terminal mode remains available. The new release adapter is
OFF unless the operator sets repository variable `YSUPER_DEV_SEED_PLAN_SHA` to
one exact tested commit that is still current protected `dev`. The existing
protected dev-release job runs migration first, verifies exact artifact and
current dev SHA, and invokes a separately packaged checksummed seed executable.
The only credential is the already existing `YSUPER_DEV_MIGRATION_CONNECTION`
for ysuper_schema_migrator; no admin credential, new secret, runtime credential,
Render shell, direct SQL seed or public endpoint. This additional use of the
existing credential requires owner approval before setting the opt-in variable.

- Plan SHA only: run the exact seed executable in read-only transaction; logs
  only role/client missing/match outcome, no row identifiers or secrets.
- After independent owner approval, set `YSUPER_DEV_SEED_APPLY_SHA` to the SAME
  reviewed current dev SHA and rerun the protected release. It re-plans, creates
  only missing Customer and ysuper-web-dev via the standard managers, commits
  atomically, and plans again. Both opt-ins are commit-specific. No unrelated
  data, users, memberships, roles, clients, grants or tokens allowed in this
  initial seed; deny if present. No update/delete existing rows, no retries on
  failure or uncertain commit; inspect plan first. No automatic seed on later
  commits. Remove or clear both vars after verification (old values are inert
  for different commits). Keep auth disabled pending real mailbox/operator and
  HTTPS/DP/JWKS preflight. This is not an additional migration.
- The executable independently checks GitHub Actions push/ref/repo/protection,
  exact plan/apply SHA, direct pinned DEV hostname/DB/port/VerifyFull TLS,
  bounded schema owner role and zero membership, migration history, advisory
  lock with the migration runner and exact allowed role/client scope.
  CI uses only an isolated loopback DB with restricted fixture owner to test
  read-only plan, creation, no-op, no account data, and unapproved release denial.
