#!/usr/bin/env python3
"""Authenticate Docker with a container registry, retrying transient failures."""

import os
import subprocess
import sys
import time


DEFAULT_MAX_ATTEMPTS = 4
DEFAULT_INITIAL_DELAY_SECONDS = 5.0
DEFAULT_TIMEOUT_SECONDS = 30.0


def parse_positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    value = int(raw)
    if value < 1:
        raise ValueError(f"{name} must be >= 1")
    return value


def parse_non_negative_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    value = float(raw)
    if value < 0:
        raise ValueError(f"{name} must be >= 0")
    return value


def sanitize(text: str, secret: str) -> str:
    if not text or not secret:
        return text
    return text.replace(secret, "***")


def login_with_retry(
    registry: str,
    username: str,
    password: str,
    *,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    initial_delay: float = DEFAULT_INITIAL_DELAY_SECONDS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    runner=subprocess.run,
    sleeper=time.sleep,
) -> int:
    if not registry:
        raise ValueError("DOCKER_REGISTRY is required")
    if not username:
        raise ValueError("DOCKER_USERNAME is required")
    if not password:
        raise ValueError("DOCKER_PASSWORD is required")

    delay = initial_delay
    for attempt in range(1, max_attempts + 1):
        print(
            f"Logging into {registry} (attempt {attempt}/{max_attempts})...",
            flush=True,
        )
        try:
            result = runner(
                ["docker", "login", registry, "--username", username, "--password-stdin"],
                input=password,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            err = f"docker login timed out after {timeout:g}s"
            returncode = 124
        else:
            returncode = result.returncode
            if returncode == 0:
                output = sanitize(result.stdout.strip(), password)
                print(output or "Login Succeeded", flush=True)
                return 0
            err = sanitize((result.stderr or result.stdout or "").strip(), password)

        if attempt == max_attempts:
            print(
                f"Failed to log into {registry} after {max_attempts} attempts: {err}",
                file=sys.stderr,
                flush=True,
            )
            return returncode or 1

        print(
            f"Docker login to {registry} failed (attempt {attempt}/{max_attempts}): {err}. "
            f"Retrying in {delay:g}s...",
            file=sys.stderr,
            flush=True,
        )
        if delay > 0:
            sleeper(delay)
        delay *= 2

    return 1


def main() -> int:
    try:
        registry = os.environ.get("DOCKER_REGISTRY", "").strip()
        username = os.environ.get("DOCKER_USERNAME", "").strip()
        password = os.environ.get("DOCKER_PASSWORD", "")
        max_attempts = parse_positive_int("DOCKER_LOGIN_MAX_ATTEMPTS", DEFAULT_MAX_ATTEMPTS)
        initial_delay = parse_non_negative_float(
            "DOCKER_LOGIN_RETRY_DELAY", DEFAULT_INITIAL_DELAY_SECONDS
        )
        timeout = parse_non_negative_float("DOCKER_LOGIN_TIMEOUT", DEFAULT_TIMEOUT_SECONDS)
        return login_with_retry(
            registry,
            username,
            password,
            max_attempts=max_attempts,
            initial_delay=initial_delay,
            timeout=timeout,
        )
    except (ValueError, OSError) as error:
        print(f"Docker login configuration error: {error}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
