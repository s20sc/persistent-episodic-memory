"""Signed .aer bundle export/import with an import-side identity-hash gate.

Export produces a tarball whose members carry the identity manifest, the
configuration that produced its hashes, the episodic store, exporter metadata,
and a detached Ed25519 signature over the canonical concatenation of the other
members.

Import is conservative and ordered. It extracts the tarball into a scratch
directory, verifies the detached signature against a trusted public key,
recomputes the identity hash from the imported manifest, and refuses the
bundle unless the recomputed hash is byte-equal to the source hash recorded in
manifest.json. Only after every check passes are files installed into the
destination directory, so a refused bundle never mutates destination state.

Scope (matching the paper's Section 2.4): identity is verified through the
manifest fields and the detached signature that covers every member, so any
tampered payload byte changes the digest and fails signature verification.
Binding each configuration file to its manifest hash field is a
deployment-process concern and is out of scope for this reference.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from identity import IdentityManifest

# Members signed and shipped, in canonical order. signature.sig covers the
# others and is appended after the digest is computed.
SIGNED_MEMBERS = (
    "manifest.json",
    "persona.yaml",
    "env_policies.yaml",
    "policy.yaml",
    "capability_set.json",
    "episodic.db",
    "meta.json",
)


@dataclass
class ImportResult:
    ok: bool
    reason: str
    identity_hash: Optional[str] = None


def _digest(bundle_dir: Path) -> bytes:
    h = hashlib.sha256()
    for name in SIGNED_MEMBERS:
        h.update(name.encode("utf-8"))
        h.update(b"\x00")
        h.update((bundle_dir / name).read_bytes())
    return h.digest()


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract a flat bundle, refusing any path that escapes dest."""
    dest = dest.resolve()
    for member in tar.getmembers():
        target = (dest / member.name).resolve()
        if dest not in target.parents and target != dest:
            raise tarfile.TarError(f"unsafe path in bundle: {member.name}")
        if not (member.isfile() or member.isdir()):
            raise tarfile.TarError(f"unexpected member type: {member.name}")
    tar.extractall(dest)


def export_aer(bundle_dir: Path, manifest: IdentityManifest,
               private_key: ed25519.Ed25519PrivateKey,
               out_path: Path) -> Path:
    """Write the signed .aer tarball from a populated bundle directory.

    The caller is expected to have written persona.yaml, env_policies.yaml,
    policy.yaml, capability_set.json, and episodic.db into bundle_dir. This
    function writes manifest.json and meta.json, signs, and tars.
    """
    bundle_dir = Path(bundle_dir)
    (bundle_dir / "manifest.json").write_text(json.dumps({
        "fields": {k: getattr(manifest, k)
                   for k in manifest.__dataclass_fields__},
        "identity_hash": manifest.identity_hash,
    }, sort_keys=True))
    (bundle_dir / "meta.json").write_text(json.dumps({
        "runtime_version": manifest.runtime_version,
        "schema_version": manifest.schema_version,
    }, sort_keys=True))

    signature = private_key.sign(_digest(bundle_dir))
    (bundle_dir / "signature.sig").write_bytes(signature)

    out_path = Path(out_path)
    with tarfile.open(out_path, "w") as tf:
        for name in (*SIGNED_MEMBERS, "signature.sig"):
            tf.add(bundle_dir / name, arcname=name)
    return out_path


def import_aer(aer_path: Path, public_key: ed25519.Ed25519PublicKey,
               install_dir: Optional[Path] = None) -> ImportResult:
    """Extract, verify signature, gate on identity-hash byte-equality.

    Returns an ImportResult; ok is True only when the bundle extracts cleanly,
    the signature is valid, and the recomputed identity hash matches the source
    hash in manifest.json. Files are installed into install_dir (if given) only
    after every check passes, so a refused bundle never mutates destination
    state.
    """
    aer_path = Path(aer_path)
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        try:
            with tarfile.open(aer_path, "r") as tf:
                _safe_extract(tf, work)
        except (tarfile.TarError, FileNotFoundError, OSError):
            return ImportResult(False, "unreadable bundle")

        # Every required member must be present as a regular file. This
        # rejects structurally malformed bundles (missing members, or a member
        # shipped as a directory) before _digest reads any bytes.
        for name in (*SIGNED_MEMBERS, "signature.sig"):
            if not (work / name).is_file():
                return ImportResult(False, "missing or malformed member")

        try:
            signature = (work / "signature.sig").read_bytes()
            public_key.verify(signature, _digest(work))
        except (InvalidSignature, FileNotFoundError):
            return ImportResult(False, "untrusted or missing signature")

        try:
            manifest_doc = json.loads((work / "manifest.json").read_text())
            source_hash = manifest_doc["identity_hash"]
            recomputed = IdentityManifest(**manifest_doc["fields"]).identity_hash
        except (json.JSONDecodeError, KeyError, TypeError, OSError):
            return ImportResult(False, "malformed manifest")

        if recomputed != source_hash:
            return ImportResult(False, "identity hash mismatch")

        if install_dir is not None:
            install_dir = Path(install_dir)
            install_dir.mkdir(parents=True, exist_ok=True)
            for name in SIGNED_MEMBERS:
                shutil.copy2(work / name, install_dir / name)

        return ImportResult(True, "ok", identity_hash=recomputed)
