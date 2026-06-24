"""Layer 1 episodic-persistence tests: restart recovery, FIFO pruning, and
multi-identity partitioning in a single database file.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from episodic import EpisodicMemory  # noqa: E402


def test_append_close_reopen_recovers_records(tmp_path):
    db = tmp_path / "episodic.db"
    h = "88f4e30d" + "0" * 56
    mem = EpisodicMemory(h, db_path=str(db))
    for i in range(10):
        mem.record(timestamp=f"{i:06d}", kind="decision", summary=f"event {i}")
    mem.close()

    reopened = EpisodicMemory(h, db_path=str(db))
    assert reopened.count() == 10
    newest = reopened.recent(limit=1)[0]
    assert newest[3] == "event 9"
    reopened.close()


def test_capacity_enforced_via_pruning():
    mem = EpisodicMemory("a" * 64, db_path=None, capacity=50)
    for i in range(120):
        mem.record(timestamp=f"{i:06d}", kind="decision", summary=f"e{i}")
    assert mem.count() == 50
    assert mem.recent(limit=1)[0][3] == "e119"
    mem.close()


def test_multi_identity_partition_in_one_file(tmp_path):
    db = tmp_path / "shared.db"
    a = EpisodicMemory("a" * 64, db_path=str(db))
    b = EpisodicMemory("b" * 64, db_path=str(db))
    for i in range(5):
        a.record(timestamp=f"{i:06d}", kind="decision", summary=f"A{i}")
    for i in range(3):
        b.record(timestamp=f"{i:06d}", kind="decision", summary=f"B{i}")
    assert a.count() == 5  # each identity sees only its own rows
    assert b.count() == 3
    a.close()
    b.close()
