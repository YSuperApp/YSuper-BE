"""Verify the release adapter with a synthetic hook and no network access."""
import contextlib
import importlib.util
import io
import os
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "render_release", Path(__file__).with_name("render-release.py")
)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
sha = "1" * 40
fixture_key = "synthetic-hook-key"
hook = "https://api.render.com/deploy/srv-dcp0q47lk1mc738f8njg?key=" + fixture_key
env = {
    "GITHUB_SHA": sha,
    "GITHUB_EVENT_NAME": "push",
    "GITHUB_REF": "refs/heads/dev",
    "YSUPER_RENDER_DEV_DEPLOY_HOOK": hook,
}


class RenderReleaseTest(unittest.TestCase):
    def run_adapter(self, *, env_overrides=None, error=None, status=200):
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, env | (env_overrides or {}), clear=True),
            patch.object(release.urllib.request, "build_opener") as build_opener,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            opener = build_opener.return_value.open
            opener.side_effect = error
            opener.return_value.__enter__.return_value.status = status
            result = release.main()
        output = stderr.getvalue()
        self.assertNotIn(fixture_key, output)
        return result, output, opener

    def test_accepted_responses_deploy_the_exact_dev_commit(self):
        for status in (200, 202):
            with self.subTest(status=status):
                result, output, opener = self.run_adapter(status=status)
                self.assertEqual(result, 0)
                self.assertEqual(output, "")
                request = opener.call_args.args[0]
                self.assertEqual(request.get_method(), "POST")
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)
                self.assertEqual(query, {"key": [fixture_key], "ref": [sha]})

    def test_http_error_reports_only_the_status(self):
        for status in (401, 404, 409, 503):
            with self.subTest(status=status):
                error = urllib.error.HTTPError(hook, status, fixture_key, None, None)
                result, output, _ = self.run_adapter(error=error)
                self.assertEqual(result, 2)
                self.assertEqual(output, f"Render DEV deploy hook returned HTTP {status}.\n")
                self.assertTrue(error.closed)

    def test_connection_errors_omit_transport_details(self):
        for error in (urllib.error.URLError(fixture_key), TimeoutError(fixture_key)):
            with self.subTest(error=type(error).__name__):
                result, output, _ = self.run_adapter(error=error)
                self.assertEqual(result, 2)
                self.assertEqual(output, "Render DEV deploy hook connection failed.\n")

    def test_invalid_inputs_cannot_trigger_requests(self):
        for overrides in (
            {"GITHUB_REF": "refs/heads/main"},
            {"YSUPER_RENDER_DEV_DEPLOY_HOOK": ""},
            {"YSUPER_RENDER_DEV_DEPLOY_HOOK": hook + "&" + fixture_key},
            {"YSUPER_RENDER_DEV_DEPLOY_HOOK": hook.replace("api.render.com", "example.invalid")},
        ):
            with self.subTest(override=next(iter(overrides))):
                result, output, opener = self.run_adapter(env_overrides=overrides)
                self.assertEqual(result, 2)
                self.assertTrue(output)
                opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
