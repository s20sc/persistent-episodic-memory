"""Layer 3 cross-deployment migration tests.

A clean round trip through the actual .aer tarball succeeds and installs into a
fresh destination. The signature gate refuses an untrusted key and a tampered
payload; the identity-hash gate refuses a validly-signed bundle whose manifest
fields disagree with the recorded source hash. A malformed bundle is refused
rather than crashing.
"""
import json
import sys
import tarfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from identity import IdentityManifest  # noqa: E402
from migration import SIGNED_MEMBERS, export_aer, import_aer  # noqa: E402


def _manifest():
    return IdentityManifest(
        system_prompt="reference agent baseline",
        env_policies_hash="a" * 64, policy_rules_hash="b" * 64,
        ecm_registry_hash="c" * 64, persona_hash="d" * 64,
        runtime_version="1.0.0", schema_version="0.5.0",
    )


def _populate(bundle_dir: Path):
    bundle_dir.mkdir(parents=True, exist_ok=True)
    (bundle_dir / "persona.yaml").write_text("name: ref\n")
    (bundle_dir / "env_policies.yaml").write_text("zone_max_speed_m_s: 0.4\n")
    (bundle_dir / "policy.yaml").write_text("approval_required: []\n")
    (bundle_dir / "capability_set.json").write_text('["nav.move_to"]')
    (bundle_dir / "episodic.db").write_bytes(b"SQLite format 3\x00")


def _export(tmp_path):
    priv = ed25519.Ed25519PrivateKey.generate()
    src = tmp_path / "src"
    _populate(src)
    aer = export_aer(src, _manifest(), priv, tmp_path / "agent-export.aer")
    return priv, aer


def _retar(src_dir: Path, out: Path):
    with tarfile.open(out, "w") as tf:
        for name in (*SIGNED_MEMBERS, "signature.sig"):
            tf.add(src_dir / name, arcname=name)
    return out


def test_clean_roundtrip_succeeds_and_installs(tmp_path):
    priv, aer = _export(tmp_path)
    dest = tmp_path / "dest"
    result = import_aer(aer, priv.public_key(), install_dir=dest)
    assert result.ok and result.identity_hash == _manifest().identity_hash
    assert (dest / "episodic.db").exists()  # installed only after gating


def test_untrusted_signature_refused(tmp_path):
    _, aer = _export(tmp_path)
    other = ed25519.Ed25519PrivateKey.generate().public_key()
    dest = tmp_path / "dest"
    assert import_aer(aer, other, install_dir=dest).ok is False
    assert not dest.exists()  # no state installed on refusal


def test_tampered_payload_refused(tmp_path):
    priv, aer = _export(tmp_path)
    # Edit a payload file and re-tar WITHOUT re-signing: digest no longer
    # matches the detached signature, so verification fails.
    src = tmp_path / "src"
    (src / "policy.yaml").write_text("approval_required: [drug_dispensing]\n")
    _retar(src, aer)
    assert import_aer(aer, priv.public_key()).ok is False


def test_identity_hash_mismatch_refused(tmp_path):
    """Validly-signed bundle whose manifest fields disagree with the recorded
    identity_hash is refused at the hash gate (not the signature gate)."""
    priv, _ = _export(tmp_path)
    src = tmp_path / "src"
    doc = json.loads((src / "manifest.json").read_text())
    doc["fields"]["persona_hash"] = "e" * 64       # recompute -> diverges
    # keep doc["identity_hash"] at the old value, then RE-SIGN so the signature
    # is valid and the only failing check is the hash comparison.
    (src / "manifest.json").write_text(json.dumps(doc, sort_keys=True))
    from migration import _digest
    (src / "signature.sig").write_bytes(priv.sign(_digest(src)))
    aer = _retar(src, tmp_path / "tampered.aer")
    result = import_aer(aer, priv.public_key())
    assert result.ok is False and "mismatch" in result.reason


def test_malformed_bundle_refused_not_crash(tmp_path):
    priv, _ = _export(tmp_path)
    src = tmp_path / "src"
    (src / "manifest.json").write_text("{ not valid json")
    (src / "signature.sig").write_bytes(priv.sign(__import__(
        "migration")._digest(src)))
    aer = _retar(src, tmp_path / "malformed.aer")
    result = import_aer(aer, priv.public_key())
    assert result.ok is False  # returns refusal, does not raise


def test_structural_malformed_member_refused(tmp_path):
    """A required member shipped as a directory (not a file) is refused at the
    member-type check, before any byte is read."""
    priv, _ = _export(tmp_path)
    bad = tmp_path / "bad"
    bad.mkdir()
    # everything except manifest.json as a file; manifest.json as a directory
    for name in ("persona.yaml", "env_policies.yaml", "policy.yaml",
                 "capability_set.json", "episodic.db", "meta.json",
                 "signature.sig"):
        (bad / name).write_bytes((tmp_path / "src" / name).read_bytes())
    (bad / "manifest.json").mkdir()
    aer = tmp_path / "structural.aer"
    with tarfile.open(aer, "w") as tf:
        for name in (*SIGNED_MEMBERS, "signature.sig"):
            tf.add(bad / name, arcname=name)
    result = import_aer(aer, priv.public_key())
    assert result.ok is False  # refusal, not IsADirectoryError
