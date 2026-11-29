"""Rebuild one-off dos playbooks dos skill books para o schema v2 (win_conditions).

Uso:  python scripts/rebuild_playbooks_v2.py
Idempotente: só regrava quando schema_version != PLAYBOOK_SCHEMA_VERSION.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db.session import SessionLocal
from app.models.models import VulnerabilityLearning
from app.services.skill_book_service import (
    PLAYBOOK_SCHEMA_VERSION,
    SOURCE_KIND_BOOK,
    _build_family_playbook,
)


def main() -> None:
    db = SessionLocal()
    try:
        rows = db.query(VulnerabilityLearning).filter(
            VulnerabilityLearning.source_kind == SOURCE_KIND_BOOK
        ).all()
        updated = 0
        skipped = 0
        for row in rows:
            raw_extraction = dict(row.raw_extraction or {})
            book = dict(raw_extraction.get("skill_book") or {})
            playbook = dict(book.get("playbook") or {})
            if int(playbook.get("schema_version") or 0) == PLAYBOOK_SCHEMA_VERSION:
                skipped += 1
                continue
            family_id = str(row.vulnerability_type or book.get("family_id") or "")
            book["family_id"] = family_id
            book["playbook"] = _build_family_playbook(family_id, book)
            raw_extraction["skill_book"] = book
            row.raw_extraction = raw_extraction
            updated += 1
        db.commit()
        print(f"playbooks atualizados: {updated} | já em v{PLAYBOOK_SCHEMA_VERSION}: {skipped} | total: {len(rows)}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
