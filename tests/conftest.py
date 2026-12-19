"""Shared fixtures for the collector tests.

The scripts write to the relative path ``feeds/``, so every test runs them from a
temporary working directory. ``requests.get`` is always stubbed: a test that
reaches the network is a bug, and ``_no_network`` makes it fail loudly.
"""

import json
import pathlib
import runpy

import pytest
import requests

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent / "scripts"

ALL_KEYS = ("ABUSEIPDB_KEY", "ALIENVAULT_KEY", "GREYNOISE_KEY")


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload)

    def json(self):
        if self._payload is None:
            return json.loads(self.text)
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Server Error", response=self)


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    """Run from an empty temp dir with no API keys and no network."""
    monkeypatch.chdir(tmp_path)
    for key in ALL_KEYS:
        monkeypatch.delenv(key, raising=False)

    def _no_network(*args, **kwargs):
        raise AssertionError(f"unexpected network call: {args!r}")

    monkeypatch.setattr(requests, "get", _no_network)
    (tmp_path / "feeds").mkdir()
    return tmp_path


@pytest.fixture
def run_script():
    """Run scripts/<name> as __main__ and return its exit code (0 if it returned)."""

    def _run(name):
        try:
            runpy.run_path(str(SCRIPTS / name), run_name="__main__")
        except SystemExit as exc:
            code = exc.code
            return 0 if code is None else code
        return 0

    return _run


@pytest.fixture
def stub_get(monkeypatch):
    """Replace requests.get with ``handler(url, **kwargs)``; record each call."""

    calls = []

    def _install(handler):
        def _get(url, *args, **kwargs):
            calls.append(url)
            return handler(url, **kwargs)

        monkeypatch.setattr(requests, "get", _get)
        return calls

    return _install
