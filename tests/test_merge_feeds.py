"""merge_feeds.py must handle every shape a collector can legitimately produce."""

import importlib.util
import json

from conftest import SCRIPTS


def _load_merge():
    spec = importlib.util.spec_from_file_location("merge_feeds", SCRIPTS / "merge_feeds.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_urlhaus(tmp_path, payloads):
    doc = {"source": "urlhaus", "updated": "x", "counts": {"urls": 0, "payloads": len(payloads)},
           "data": {"urls": [], "payloads": payloads}}
    (tmp_path / "feeds" / "urlhaus-malware.json").write_text(json.dumps(doc))


def test_md5_only_payload_does_not_crash(tmp_path):
    """Regression: `sig` was only bound inside the sha256 branch (NameError)."""
    _write_urlhaus(tmp_path, [{"sha256": None, "md5": "ABCDEF0123456789ABCDEF0123456789",
                               "file_type": "exe", "signature": "Emotet", "source": "urlhaus"}])

    hashes = _load_merge().merge_malicious_hashes()

    assert hashes == {"abcdef0123456789abcdef0123456789": "malware|urlhaus|signature:Emotet"}


def test_sha256_and_md5_payload(tmp_path):
    _write_urlhaus(tmp_path, [{"sha256": "AA" * 32, "md5": "BB" * 16, "file_type": "dll",
                               "signature": "Qakbot", "source": "urlhaus"}])

    hashes = _load_merge().merge_malicious_hashes()

    assert hashes == {
        "aa" * 32: "malware|urlhaus|signature:Qakbot|type:dll",
        "bb" * 16: "malware|urlhaus|signature:Qakbot",
    }


def test_md5_only_payload_after_a_full_one_uses_its_own_signature(tmp_path):
    """Before the fix a stale `sig` from the previous item could leak in."""
    _write_urlhaus(tmp_path, [
        {"sha256": "CC" * 32, "md5": "DD" * 16, "file_type": "exe", "signature": "First"},
        {"sha256": None, "md5": "EE" * 16, "file_type": "exe", "signature": "Second"},
    ])

    hashes = _load_merge().merge_malicious_hashes()

    assert hashes["ee" * 16] == "malware|urlhaus|signature:Second"
