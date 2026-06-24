"""Frozen identity manifest and its SHA-256 identity hash.

The identity hash is a deterministic SHA-256 digest over seven manifest
fields. No byte of episodic memory enters the hash: this is the structural
property that lets episodic state grow, persist, and migrate without changing
the agent's identity (Proposition 1 in the paper).

The capability-registry hash is computed from sorted capability *names* only,
deliberately excluding capability versions, so a capability can evolve behind
a stable name without changing the certificate.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Iterable

MANIFEST_FIELDS = (
    "system_prompt",
    "env_policies_hash",
    "policy_rules_hash",
    "ecm_registry_hash",
    "persona_hash",
    "runtime_version",
    "schema_version",
)


@dataclass(frozen=True)
class IdentityManifest:
    """The seven-field certificate that defines an agent's identity."""

    system_prompt: str
    env_policies_hash: str
    policy_rules_hash: str
    ecm_registry_hash: str
    persona_hash: str
    runtime_version: str
    schema_version: str

    def canonical(self) -> bytes:
        """Canonical sorted-key JSON serialisation of the seven fields."""
        payload = {k: getattr(self, k) for k in MANIFEST_FIELDS}
        return json.dumps(payload, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")

    @property
    def identity_hash(self) -> str:
        """Stable SHA-256 digest over the seven manifest fields."""
        return hashlib.sha256(self.canonical()).hexdigest()


def capability_registry_hash(capability_names: Iterable[str]) -> str:
    """Registry-shape hash over sorted capability names (versions excluded)."""
    payload = json.dumps(sorted(capability_names), separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
