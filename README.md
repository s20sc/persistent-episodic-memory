# Identity-Invariant Persistent Episodic Memory

Reference implementation and reproduction harness for the paper *Identity-Invariant
Persistent Episodic Memory for Long-Running Embedded Software Systems*.

The core idea is an **invariance discipline**: an agent's identity is a frozen
SHA-256 certificate over seven manifest fields, and no byte of episodic memory
enters that hash. Episodic memory can therefore grow, persist across restarts,
and migrate across deployment hosts without changing the agent's identity.

## Contents

| File | Role |
|------|------|
| `identity.py` | Frozen `IdentityManifest` and its SHA-256 identity hash (Proposition 1) |
| `episodic.py` | SQLite-backed episodic store, partitioned by identity hash, FIFO capacity |
| `migration.py` | Signed `.aer` bundle export/import with an import-side byte-equality gate |
| `tests/` | Regression suite: identity invariance, episodic persistence, migration round-trip |
| `data/fig5_raw.json` | Raw measurements underlying Figure 5 (import latency and bundle size) |
| `reproduce.py` | One-command harness: runs the suite and summarises the Figure 5 data |

## Requirements

- Python 3.9+
- `cryptography` (Ed25519 signatures)
- `pytest` (test runner)

```bash
pip install cryptography pytest
```

## Reproduce

```bash
python reproduce.py
```

This runs the full regression suite and prints the shipped Figure 5 summary.
The regression tests are deterministic and assert byte-equal identity hashes
under a 1000-event capacity-50 churn, multi-identity partitioning, restart
recovery, and migration refusal on tampered bundles. The Figure 5 latency
numbers are wall-clock timings that vary by machine and are reported from the
shipped data rather than re-asserted.

## What the tests show

- **Identity invariance.** Appending and pruning 1000 episodic events leaves
  the identity hash byte-equal; only a manifest-level change flips it.
- **Episodic persistence.** Records survive close/reopen, FIFO capacity is
  enforced per identity, and one database file holds multiple identities
  without leakage.
- **Migration integrity.** A clean round trip through the signed `.aer`
  tarball succeeds and installs into a fresh destination; an untrusted
  signature, a tampered payload, a validly-signed identity-hash mismatch, and
  a malformed bundle are each refused before any state is installed.

## License

MIT. See `LICENSE`.
