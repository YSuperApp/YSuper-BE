"""Render-specific adapter. Migration itself is independent of the hosting service."""
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def reject(reason):
    print(reason, file=sys.stderr)
    return 2


def main():
    sha = os.environ.get("GITHUB_SHA", "")
    if os.environ.get("GITHUB_EVENT_NAME") != "push" or os.environ.get("GITHUB_REF") != "refs/heads/dev" or not re.fullmatch(r"[0-9a-f]{40}", sha):
        return reject("Render deploy requires a push to dev at an exact commit.")
    raw = os.environ.get("YSUPER_RENDER_DEV_DEPLOY_HOOK", "")
    if not raw:
        return reject("Render DEV deploy hook is missing.")
    try:
        parts = urllib.parse.urlsplit(raw)
        query = urllib.parse.parse_qs(parts.query, strict_parsing=True)
    except ValueError:
        return reject("Render DEV deploy hook is malformed.")
    if (parts.scheme != "https" or parts.netloc != "api.render.com"
        or parts.path != "/deploy/srv-dcp0q47lk1mc738f8njg"
        or parts.fragment or set(query) != {"key"} or len(query["key"]) != 1
        or not query["key"][0]):
        return reject("Render DEV deploy hook does not match the approved service.")
    url = urllib.parse.urlunsplit((parts.scheme,parts.netloc,parts.path,
        urllib.parse.urlencode({"key":query["key"][0], "ref":sha}),""))
    request = urllib.request.Request(url, data=b"", method="POST")
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
            status = response.status
    except urllib.error.HTTPError as error:
        # The request URL and error body can include the deploy hook key.
        status = error.code
        error.close()
        return reject(f"Render DEV deploy hook returned HTTP {status}.")
    except (urllib.error.URLError, TimeoutError):
        return reject("Render DEV deploy hook connection failed.")
    if status not in (200, 202):
        return reject(f"Render DEV deploy hook returned HTTP {status}.")
    print("Render accepted exact commit deploy request; readiness/revision verification follows.")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        # Do not print the potentially secret hook URL.
        print("Render deploy request rejected or failed.", file=sys.stderr)
        sys.exit(2)
