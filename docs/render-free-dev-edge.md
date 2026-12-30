# Render Free DEV HTTPS edge preflight

This is an optional, deliberately narrow provider-specific adapter for the existing
ysuper-be-dev Render service, not a replacement for general trusted proxy configuration.
**Default off. No identity enablement or database change in this PR.**

## Provider contract / required independent verification

- Render [Web Services](https://render.com/docs/web-services) documents that the
  public listener's load balancer terminates TLS; public HTTP redirects to HTTPS,
  and the application's bound port is not directly reachable from the internet.
- Render [Deploy for Free](https://render.com/docs/free#other-limitations) and
  [Private Network](https://render.com/docs/private-network) specifically say
  Free web services cannot receive private network traffic. This qualification
  is critical: do not use this adapter on paid plan or private ingress.
- [Default environment variables](https://render.com/docs/environment-variables)
  document service ID, service name/type, external hostname/URL, git branch.
  The mode binds to all of these and the fixed canonical DEV issuer; it does not
  discover, trust, or persist arbitrary proxy IPs.
- There is no documented runtime plan variable. Confirm exact service Free and
  absence of private/direct inbound paths in Render before EVERY enablement,
  redeploy and operational plan/network change. **Disable edge mode and user
  flows before any plan upgrade, custom ingress, or VPS move**; configure a
  separately verified explicit trusted proxy or end-to-end TLS there.
  If this hosting contract cannot be confirmed, do not enable this mode.

This boundary derives HTTPS assurance from the documented exclusive ingress,
not a client-controlled header. A single exact `X-Forwarded-Proto: https` is an
additional required compatibility marker; absent, ambiguous or unexpected scheme
fails closed. Host and port must match the exact issuer. It never processes
forwarded host/client IP, preserves the existing IdentityRuntime checks and
OpenIddict transport requirements, refuses global forwarded-header trust and
explicit-proxy mixing. Keep all normal auth and scope checks.

## Staged deployment (DEV-only, separately approved operational config)
1. Merge reviewed PR after required CI; deploy through normal migration-gated
   exact-SHA pipeline. No new EF migration or new secrets. Existing flags OFF.
2. Confirm current service ID srv-dcp0q47lk1mc738f8njg, Free, repo/branch dev,
   canonical origin. Set `IdentityServer__RenderFreeEdge__Enabled=true` and
   `IdentityServer__RenderFreeEdge__ProbeEnabled=true` **only** in this service;
   `IdentityServer__Enabled=false`, nested flow/vault flags OFF. Save and redeploy
   via approved release pipeline; no direct out-of-pipeline deploy.
3. After exact new deployment Live/Ready, GET
   https://ysuper-be-dev.onrender.com/.well-known/ysuper-dev-transport
   must return JSON status=edge-preflight-ok, without peer IP, headers, keys,
   configuration data or credentials. Normal HTTP must redirect to HTTPS before
   reaching the public app. Verify health and existing disabled auth 404.
   Run separate read-only negative requests (no cookies/token) with wrong Host,
   comma/duplicate or HTTP scheme headers. Edge may strip/overwrite injected
   scheme; only normalizing secure external ingress is acceptable. No auth
   functionality is enabled by a successful probe.
4. Before enabling discovery, turn ProbeEnabled OFF, retain only verified edge
   mode as applicable, ensure readiness includes the actual encrypted DP key ring,
   and confirm JWKS/discovery and issuer/HTTPS contract. User flows and WebVault
   remain OFF until scoped grants, private seed, mailbox operator and cloud UAT
   conditions are separately satisfied. Any uncertainty: keep Identity OFF.

## Limits
App-side tests cover opt-in, exact service/issuer, no mixed trust settings,
scheme/host rejection and unchanged peer/host identity. They do not simulate
Render control-plane or prove provider network isolation; the actual DEV
dashboard, provider contract and public smoke are separate evidence. This is
not a production security certification. No auth keys, proof, account data,
role grants, client seed or external email in this PR.
