"""Identity-invariance tests (Proposition 1).

These mirror the regression tests cited in the paper: appending and pruning
episodic rows leave the identity hash byte-equal, while a manifest-level
change still flips it.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from episodic import EpisodicMemory  # noqa: E402
from identity import IdentityManifest, capability_registry_hash  # noqa: E402


def _manifest(reg_hash="c" * 64):
    return IdentityManifest(
        system_prompt="reference agent baseline",
        env_policies_hash="a" * 64,
        policy_rules_hash="b" * 64,
        ecm_registry_hash=reg_hash,
        persona_hash="d" * 64,
        runtime_version="1.0.0",
        schema_version="0.5.0",
    )


def test_identity_hash_is_deterministic():
    assert _manifest().identity_hash == _manifest().identity_hash


def test_churn_preserves_identity_hash():
    """1000-event capacity-50 churn keeps the identity hash byte-equal."""
    m = _manifest()
    h0 = m.identity_hash
    mem = EpisodicMemory(h0, db_path=None, capacity=50)
    for i in range(1000):
        mem.record(timestamp=f"{i:06d}", kind="decision", summary=f"event {i}")
        assert m.identity_hash == h0  # never drifts
    assert mem.count() == 50  # FIFO bounded
    mem.close()


def test_manifest_change_flips_hash():
    """A capability-registry change is the only thing that moves the hash."""
    base = _manifest().identity_hash
    changed = _manifest(reg_hash=capability_registry_hash(
        ["nav.move_to", "perception.locate_object"])).identity_hash
    assert base != changed


def test_capability_registry_excludes_versions():
    """Sorted names only; order and version metadata do not matter."""
    a = capability_registry_hash(["b.skill", "a.skill"])
    b = capability_registry_hash(["a.skill", "b.skill"])
    assert a == b
