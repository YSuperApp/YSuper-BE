# CI fixture only. Don't print authorization codes, passwords, or token responses.
import base64, hashlib, http.cookiejar, json, os, secrets, urllib.error, urllib.parse, urllib.request, uuid
base = "http://127.0.0.1:5298"
redirect = "http://127.0.0.1:5299/callback"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def client():
    return urllib.request.build_opener(NoRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def request(opener, path, data=None, headers=None):
    req = urllib.request.Request(base + path, data=data, headers=headers or {})
    try:
        with opener.open(req, timeout=10) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as response:
        return response.code, response.headers, response.read()

def login(opener, email, password):
    return request(opener, "/fixture/login", json.dumps({"email": email, "password": password}).encode(),
                   {"Content-Type": "application/json"})[0]

def equal(actual, expected, label):
    if actual != expected:
        raise AssertionError(label)
    print("PASS " + label)

password = os.environ["FIXTURE_PASSWORD"]
guest = client()
status, _, body = request(guest, "/.well-known/openid-configuration")
equal(status, 200, "discovery")
metadata = json.loads(body)
equal(metadata["issuer"].rstrip("/"), base, "issuer")
assert "S256" in metadata["code_challenge_methods_supported"]
jwks = metadata["jwks_uri"]
assert jwks.startswith(base + "/")
status, _, body = request(guest, jwks[len(base):])
equal(status, 200, "JWKS")
assert json.loads(body)["keys"]
equal(request(guest, "/fixture/me")[0], 401, "guest profile denied")
equal(login(client(), "unverified@example.invalid", password), 401, "unverified denied")
equal(login(client(), "disabled@example.invalid", password), 401, "disabled denied")
equal(login(client(), "verified-a@example.invalid", "incorrect-value"), 401, "bad password denied")

def flow(email):
    browser = client()
    equal(login(browser, email, password), 204, "verified login")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(24)
    query = {"client_id": "ysuper-ci", "response_type": "code", "scope": "openid profile.read",
             "redirect_uri": redirect, "state": state, "nonce": secrets.token_urlsafe(24)}
    missing = request(browser, "/connect/authorize?" + urllib.parse.urlencode(query))
    assert "code=" not in missing[1].get("Location", "")
    print("PASS missing PKCE rejected")
    query.update(code_challenge=challenge, code_challenge_method="S256")
    invalid = request(browser, "/connect/authorize?" + urllib.parse.urlencode(dict(query, redirect_uri=redirect + "x")))
    assert not invalid[1].get("Location", "").startswith(redirect + "x")
    print("PASS unregistered redirect rejected")
    status, headers, _ = request(browser, "/connect/authorize?" + urllib.parse.urlencode(query))
    equal(status, 302, "authorization code redirect")
    location = urllib.parse.urlparse(headers["Location"])
    assert location.scheme + "://" + location.netloc + location.path == redirect
    params = urllib.parse.parse_qs(location.query)
    assert params["state"] == [state] and "code" in params
    payload = {"grant_type": "authorization_code", "client_id": "ysuper-ci", "redirect_uri": redirect,
               "code": params["code"][0], "code_verifier": verifier}
    def exchange(fields):
        return request(client(), "/connect/token", urllib.parse.urlencode(fields).encode(),
                       {"Content-Type": "application/x-www-form-urlencoded"})
    # A bad verifier attempt may invalidate the authorization code per provider policy.
    # Test success and replay independently here; negative verifier is a follow-up.
    status, _, body = exchange(payload)
    equal(status, 200, "PKCE exchange")
    result = json.loads(body)
    assert 0 < result["expires_in"] <= 900 and result.get("id_token")
    token = result["access_token"]
    status, headers, body = request(client(), "/fixture/me", headers={"Authorization": "Bearer " + token})
    equal(status, 200, "audience/scope-protected profile")
    assert "no-store" in headers["Cache-Control"]
    subject = str(uuid.UUID(json.loads(body)["subject"]))
    equal(exchange(payload)[0], 400, "redeemed code rejected")
    equal(request(client(), "/fixture/me", headers={"Authorization": "Bearer " + token + "x"})[0], 401, "tampered token denied")
    return subject

assert flow("verified-a@example.invalid") != flow("verified-b@example.invalid")
print("PASS distinct opaque account subjects")
for _ in range(5):
    equal(login(client(), "verified-b@example.invalid", "incorrect-value"), 401, "invalid credential")
equal(login(client(), "verified-b@example.invalid", password), 401, "rate/lockout after repeated failures")
