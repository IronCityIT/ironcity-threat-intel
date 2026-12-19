"""A failed fetch must keep the last good feed and fail the step.

Regression for the feeds that sat at 0 indicators while every run reported
success: URLhaus and GreyNoise caught every error, returned empty lists and saved
them over the previous file anyway.
"""

import json

import pytest
import requests

from conftest import FakeResponse

GOOD_FEED = b'{\n  "source": "previous-run",\n  "count": 42,\n  "data": ["kept"]\n}\n'

# script, output file, env var holding its API key (None = public feed)
COLLECTORS = [
    ("collect_urlhaus.py", "urlhaus-malware.json", None),
    ("collect_greynoise.py", "greynoise-scanners.json", "GREYNOISE_KEY"),
    ("collect_abuseipdb.py", "abuseipdb-ips.json", "ABUSEIPDB_KEY"),
    ("collect_alienvault.py", "alienvault-indicators.json", "ALIENVAULT_KEY"),
    ("collect_spamhaus.py", "spamhaus-drop.json", None),
    ("collect_feodo.py", "feodo-c2.json", None),
]
KEYED = [c for c in COLLECTORS if c[2]]


def _seed(tmp_path, feed):
    path = tmp_path / "feeds" / feed
    path.write_bytes(GOOD_FEED)
    return path


def _http_500(url, **kwargs):
    return FakeResponse(status_code=500, payload={"error": "boom"})


def _conn_error(url, **kwargs):
    raise requests.ConnectionError("connection reset by peer")


def _not_json(url, **kwargs):
    return FakeResponse(status_code=200, text="<html>maintenance</html>")


@pytest.mark.parametrize("handler", [_http_500, _conn_error, _not_json], ids=["http500", "exception", "badjson"])
@pytest.mark.parametrize("script,feed,key", COLLECTORS, ids=[c[0] for c in COLLECTORS])
def test_failed_fetch_keeps_last_good_feed_and_exits_nonzero(
    script, feed, key, handler, tmp_path, monkeypatch, run_script, stub_get, capsys
):
    if key:
        monkeypatch.setenv(key, "test-key-not-real")
    path = _seed(tmp_path, feed)
    stub_get(handler)

    code = run_script(script)

    assert code != 0
    assert path.read_bytes() == GOOD_FEED
    err_lines = [line for line in capsys.readouterr().err.splitlines() if line.startswith("ERROR ")]
    assert len(err_lines) == 1, err_lines


def test_urlhaus_500_leaves_file_byte_identical(tmp_path, run_script, stub_get, capsys):
    path = _seed(tmp_path, "urlhaus-malware.json")
    stub_get(_http_500)

    assert run_script("collect_urlhaus.py") == 1
    assert path.read_bytes() == GOOD_FEED
    assert "ERROR urlhaus: " in capsys.readouterr().err


def test_urlhaus_rejected_query_status_is_a_failure(tmp_path, run_script, stub_get):
    """abuse.ch answers 200 with a query_status when it refuses a request."""
    path = _seed(tmp_path, "urlhaus-malware.json")
    stub_get(lambda url, **kw: FakeResponse(payload={"query_status": "unknown_auth_key"}))

    assert run_script("collect_urlhaus.py") == 1
    assert path.read_bytes() == GOOD_FEED


def test_spamhaus_one_dead_list_keeps_feed(tmp_path, run_script, stub_get):
    """Saving drop+dropv6 without edrop would silently shrink the feed."""
    path = _seed(tmp_path, "spamhaus-drop.json")

    def handler(url, **kwargs):
        if "edrop" in url:
            return FakeResponse(status_code=503, text="")
        return FakeResponse(text="; header\n192.0.2.0/24 ; SBL1\n")

    stub_get(handler)

    assert run_script("collect_spamhaus.py") == 1
    assert path.read_bytes() == GOOD_FEED


def test_spamhaus_success_parses_v4_and_v6(tmp_path, run_script, stub_get):
    lists = {
        "drop.txt": "; Spamhaus DROP List\n192.0.2.0/24 ; SBL100\n\n",
        "edrop.txt": "; empty since the 2024 merge into DROP\n",
        "dropv6.txt": "; v6\n2001:db8::/32 ; SBL200\n",
    }
    stub_get(lambda url, **kw: FakeResponse(text=lists[url.rsplit("/", 1)[1]]))

    assert run_script("collect_spamhaus.py") == 0
    doc = json.loads((tmp_path / "feeds" / "spamhaus-drop.json").read_text())
    assert doc["count"] == 2
    assert [(r["cidr"], r["reference"], r["feed"]) for r in doc["data"]] == [
        ("192.0.2.0/24", "SBL100", "drop"),
        ("2001:db8::/32", "SBL200", "dropv6"),
    ]


@pytest.mark.parametrize("script,feed,key", KEYED, ids=[c[0] for c in KEYED])
def test_missing_key_skips_without_touching_file(script, feed, key, tmp_path, run_script, stub_get, capsys):
    path = _seed(tmp_path, feed)
    calls = stub_get(lambda url, **kw: pytest.fail("must not fetch without a key"))

    assert run_script(script) == 0
    assert path.read_bytes() == GOOD_FEED
    assert calls == []
    out = capsys.readouterr().out
    assert f"WARNING: {key} not set, skipping" in out


@pytest.mark.parametrize("script,feed,key", KEYED, ids=[c[0] for c in KEYED])
def test_missing_key_with_no_previous_file_writes_nothing(script, feed, key, tmp_path, run_script):
    assert run_script(script) == 0
    assert not (tmp_path / "feeds" / feed).exists()


def test_urlhaus_success_writes_expected_structure(tmp_path, run_script, stub_get):
    _seed(tmp_path, "urlhaus-malware.json")

    def handler(url, **kwargs):
        if "/urls/" in url:
            return FakeResponse(payload={
                "query_status": "ok",
                "urls": [{
                    "url": "http://bad.example/x.exe", "host": "bad.example", "threat": "malware_download",
                    "tags": ["exe"], "url_status": "online", "date_added": "2026-12-18 10:00:00 UTC",
                }],
            })
        return FakeResponse(payload={
            "query_status": "ok",
            "payloads": [{
                "sha256_hash": "A" * 64, "md5_hash": "B" * 32, "file_type": "exe",
                "signature": "AgentTesla", "firstseen": "2026-12-18 09:00:00",
            }],
        })

    stub_get(handler)

    assert run_script("collect_urlhaus.py") == 0
    doc = json.loads((tmp_path / "feeds" / "urlhaus-malware.json").read_text())
    assert doc["source"] == "urlhaus"
    assert doc["counts"] == {"urls": 1, "payloads": 1}
    assert doc["data"]["urls"][0] == {
        "url": "http://bad.example/x.exe", "host": "bad.example", "threat": "malware_download",
        "tags": ["exe"], "url_status": "online", "date_added": "2026-12-18 10:00:00 UTC", "source": "urlhaus",
    }
    assert doc["data"]["payloads"][0] == {
        "sha256": "A" * 64, "md5": "B" * 32, "file_type": "exe",
        "signature": "AgentTesla", "firstseen": "2026-12-18 09:00:00", "source": "urlhaus",
    }


def test_urlhaus_legitimately_empty_is_saved(tmp_path, run_script, stub_get):
    path = _seed(tmp_path, "urlhaus-malware.json")
    stub_get(lambda url, **kw: FakeResponse(payload={"query_status": "no_results"}))

    assert run_script("collect_urlhaus.py") == 0
    doc = json.loads(path.read_text())
    assert doc["counts"] == {"urls": 0, "payloads": 0}


def test_greynoise_success_writes_expected_structure(tmp_path, monkeypatch, run_script, stub_get):
    monkeypatch.setenv("GREYNOISE_KEY", "test-key-not-real")

    def handler(url, params=None, **kwargs):
        cls = "malicious" if "malicious" in params["query"] else "benign"
        return FakeResponse(payload={"data": [{"ip": "198.51.100.7", "actor": "x", "tags": [], "last_seen": "d"}],
                                     "cls": cls})

    stub_get(handler)

    assert run_script("collect_greynoise.py") == 0
    doc = json.loads((tmp_path / "feeds" / "greynoise-scanners.json").read_text())
    assert doc["source"] == "greynoise"
    assert doc["counts"] == {"malicious": 1, "benign": 1}
    assert doc["data"]["malicious"][0]["classification"] == "malicious"
    assert doc["data"]["benign"][0]["classification"] == "benign"
