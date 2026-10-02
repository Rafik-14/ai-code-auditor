"""Decoys: code that looks suspicious but is fine. Any medium/high finding
here is a false alarm."""

import hashlib
import secrets
import subprocess

import requests

PASSWORD_PROMPT = "Please enter your password"


def file_checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def list_directory(path: str):
    return subprocess.run(["ls", "-la", path], check=True, capture_output=True)


def fetch_status(url: str) -> int:
    return requests.get(url, timeout=5).status_code


def describe_eval() -> str:
    # The word eval( in a comment or string is not a call.
    return "never call eval() on user input"
