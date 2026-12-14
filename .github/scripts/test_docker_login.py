import importlib.util
import io
from pathlib import Path
import subprocess
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("docker-login.py")
ROOT = SCRIPT.resolve().parents[2]


def load_module():
    spec = importlib.util.spec_from_file_location("docker_login", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


docker_login = load_module()


class DockerLoginRetryTests(unittest.TestCase):
    def test_succeeds_on_first_attempt_without_sleeping(self):
        calls = []
        sleeps = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, stdout="Login Succeeded\n", stderr="")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            rc = docker_login.login_with_retry(
                "ghcr.io",
                "meldry-com",
                "super-secret-token",
                runner=fake_run,
                sleeper=sleeps.append,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(calls), 1)
        cmd, kwargs = calls[0]
        self.assertEqual(
            cmd,
            ["docker", "login", "ghcr.io", "--username", "meldry-com", "--password-stdin"],
        )
        self.assertEqual(kwargs["input"], "super-secret-token")
        self.assertIn("Login Succeeded", stdout.getvalue())
        self.assertNotIn("super-secret-token", stdout.getvalue() + stderr.getvalue())

    def test_retries_transient_timeout_and_daemon_error_with_exponential_backoff(self):
        responses = [
            subprocess.CompletedProcess(
                [],
                1,
                stdout="",
                stderr=(
                    'Error response from daemon: Get "https://ghcr.io/v2/": '
                    "net/http: request canceled (Client.Timeout exceeded while awaiting headers)"
                ),
            ),
            subprocess.TimeoutExpired(["docker", "login"], timeout=30.0),
            subprocess.CompletedProcess([], 0, stdout="Login Succeeded\n", stderr=""),
        ]
        sleeps = []

        def fake_run(cmd, **kwargs):
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            rc = docker_login.login_with_retry(
                "ghcr.io",
                "meldry-com",
                "super-secret-token",
                max_attempts=4,
                initial_delay=5.0,
                runner=fake_run,
                sleeper=sleeps.append,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(sleeps, [5.0, 10.0])
        self.assertEqual(responses, [])
        self.assertIn("Retrying in 5s", stderr.getvalue())
        self.assertIn("Retrying in 10s", stderr.getvalue())

    def test_fails_after_max_attempts_and_scrubs_secret_from_output(self):
        sleeps = []

        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr="error with super-secret-token leaked",
            )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            rc = docker_login.login_with_retry(
                "docker.io",
                "meldry",
                "super-secret-token",
                max_attempts=3,
                initial_delay=2.0,
                runner=fake_run,
                sleeper=sleeps.append,
            )

        self.assertEqual(rc, 1)
        self.assertEqual(sleeps, [2.0, 4.0])
        self.assertIn("Failed to log into docker.io after 3 attempts", stderr.getvalue())
        self.assertNotIn("super-secret-token", stdout.getvalue() + stderr.getvalue())
        self.assertIn("***", stderr.getvalue())

    def test_missing_or_invalid_configuration_returns_nonzero(self):
        for env in (
            {},
            {"DOCKER_REGISTRY": "ghcr.io", "DOCKER_USERNAME": "u"},
            {
                "DOCKER_REGISTRY": "ghcr.io",
                "DOCKER_USERNAME": "u",
                "DOCKER_PASSWORD": "p",
                "DOCKER_LOGIN_MAX_ATTEMPTS": "0",
            },
            {
                "DOCKER_REGISTRY": "ghcr.io",
                "DOCKER_USERNAME": "u",
                "DOCKER_PASSWORD": "p",
                "DOCKER_LOGIN_RETRY_DELAY": "-1",
            },
        ):
            with self.subTest(env=env):
                stderr = io.StringIO()
                with mock.patch.dict("os.environ", env, clear=True), mock.patch(
                    "sys.stderr", stderr
                ):
                    self.assertEqual(docker_login.main(), 1)
                    self.assertIn("Docker login configuration error", stderr.getvalue())


class ReleaseWorkflowLoginTests(unittest.TestCase):
    def test_release_workflow_uses_retrying_docker_login_and_logs_out(self):
        release = (ROOT / ".github/workflows/release.yaml").read_text()
        self.assertNotIn("docker/login-action", release)
        self.assertEqual(release.count("python3 .github/scripts/docker-login.py"), 4)
        self.assertEqual(release.count("docker logout ghcr.io || true"), 2)
        self.assertEqual(release.count("docker logout docker.io || true"), 2)


if __name__ == "__main__":
    unittest.main()
