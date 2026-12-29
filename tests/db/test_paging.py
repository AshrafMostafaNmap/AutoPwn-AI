"""L4: a lab with 10,000 findings is read to the end, page by page, without OFFSET."""
from __future__ import annotations

import pytest
from sqlalchemy import event, insert, text

from autopwn.db.paging import BadCursor, encode, page
from autopwn.db.repositories import FindingFilter, findings_page
from autopwn.db.tables import FindingRow, Lab, User


def _lab(db, count, owners=("a",)):
    with db.session() as s:
        for o in owners:
            s.add(User(id=o, username=o, role="student", password_hash="h"))
        s.flush()
        s.add(Lab(id="lab", name="lab", owner_id=owners[0]))
        s.flush()
        s.execute(insert(FindingRow), [
            {"id": f"{i:08x}", "lab_id": "lab", "owner_id": owners[i % len(owners)], "source": "pipeline", "fingerprint": f"v1:{i}",
             "title": "t", "band": "high", "risk_score": float(i % 50) / 5, "status": "detected"} for i in range(count)])


def test_every_row_once_in_order_without_offset(db):
    _lab(db, 10_000)
    statements, seen, after = [], [], None
    event.listen(db.engine, "before_cursor_execute", lambda c, cur, sql, *a: statements.append(sql))
    while True:
        with db.session() as s:
            p = findings_page(s, FindingFilter("lab"), limit=200, after=after)
        seen += [(f.risk_score, f.id) for f in p.items]
        if not (after := p.next):
            break
    assert len(seen) == len(set(seen)) == 10_000 and seen == sorted(seen, reverse=True)
    assert not any("OFFSET" in sql.upper().replace("LIMIT ? OFFSET ?", "") for sql in statements)


def test_new_rows_do_not_shift_the_next_page(db):
    _lab(db, 20)
    with db.session() as s:
        first = findings_page(s, FindingFilter("lab"), limit=5)
        s.execute(insert(FindingRow), {"id": "new", "lab_id": "lab", "owner_id": "a", "source": "agent", "fingerprint": "v1:n",
                                       "title": "t", "band": "critical", "risk_score": 10.0, "status": "detected"})
        second = findings_page(s, FindingFilter("lab"), limit=5, after=first.next)
    assert not {f.id for f in first.items} & {f.id for f in second.items} and "new" not in {f.id for f in second.items}


def test_filters(db):
    _lab(db, 20, owners=("a", "b"))
    with db.session() as s:
        mine = findings_page(s, FindingFilter("lab", owner_id="b"))
        assert len(mine.items) == 10 and {f.owner_id for f in mine.items} == {"b"} and mine.next is None
        assert findings_page(s, FindingFilter("lab", status="fixed")).items == []
        assert findings_page(s, FindingFilter("other")).items == []


@pytest.mark.parametrize("cursor", ["!!!", "bm9wZQ", encode([1]), encode(["x", "y"]), encode([True, "y"]), encode([1.0, 5])])
def test_a_bad_cursor_is_refused(sqlite, cursor):
    with sqlite.session() as s, pytest.raises(BadCursor):
        findings_page(s, FindingFilter("lab"), after=cursor)


def test_the_limit_is_capped(sqlite):
    _lab(sqlite, 300)
    from sqlalchemy import select
    with sqlite.session() as s:
        assert len(page(s, select(FindingRow), (FindingRow.id,), limit=10_000).items) == 200
        assert len(page(s, select(FindingRow), (FindingRow.id,), limit=-1).items) == 1


def test_decode_rejects_non_finite_float_cursors():
    import base64

    from autopwn.db.paging import BadCursor, decode

    for raw_json in ("[NaN, \"id1\"]", "[Infinity, \"id1\"]", "[-Infinity, \"id1\"]"):
        tok = base64.urlsafe_b64encode(raw_json.encode()).decode().rstrip("=")
        with pytest.raises(BadCursor):
            decode(tok, (FindingRow.risk_score, FindingRow.id))


@pytest.mark.pg
def test_the_list_uses_its_index(pg):
    _lab(pg, 5000)
    with pg.session() as s:
        s.execute(text("ANALYZE findings"))
        plan = "\n".join(r[0] for r in s.execute(text(
            "EXPLAIN SELECT * FROM findings WHERE lab_id = 'lab' AND (risk_score, id) < (5.0, 'ff') ORDER BY risk_score DESC, id DESC LIMIT 50")))
    assert "Index" in plan and "Sort" not in plan, plan
