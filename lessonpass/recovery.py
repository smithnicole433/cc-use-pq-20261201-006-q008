from __future__ import annotations

import json
from sqlite3 import Row

from . import audit, crypto, sessions
from .protocol import conflict, invalid, missing
from .sessions import StaffActor
from .storage import Transaction

KINDS = ("credential_lost", "eligibility_revoked", "eligibility_granted", "boundary", "resolution")
OUTCOMES = ("granted", "revoked")
VIEW = (
    "evidence_id", "site", "reference", "lead", "kind", "effective_at", "member_id",
    "through", "resolves", "outcome", "note", "state", "effect", "recorded_at", "recorded_by",
)


def _site(tx: Transaction, site: str) -> Row:
    row = tx.one("SELECT code, name, enabled FROM site WHERE code=?", (site,))
    if row is None:
        raise missing("教学点")
    return row


def _state(tx: Transaction, site: str) -> Row:
    row = tx.one("SELECT * FROM site_recovery WHERE site=?", (site,))
    if row is None:
        # 未经过恢复流程的站点按正常开放处理，由恢复隔离显式关闭。
        tx.execute(
            "INSERT INTO site_recovery(site, state, declared_through, coverage_through, "
            "declared_at, declared_by, opened_at, opened_by, updated_at) "
            "VALUES (?, 'open', 0, 0, ?, 'system', ?, 'system', ?)",
            (site, tx.now, tx.now, tx.now),
        )
        row = tx.one("SELECT * FROM site_recovery WHERE site=?", (site,))
    return row


def _view(row: Row) -> dict:
    item = {key: row[key] for key in VIEW}
    item["effect"] = json.loads(item["effect"] or "{}")
    return item


def _touch_coverage(tx: Transaction, site: str, effective_at: int) -> None:
    state = _state(tx, site)
    if effective_at > state["coverage_through"]:
        tx.execute(
            "UPDATE site_recovery SET coverage_through=?, updated_at=? WHERE site=?",
            (effective_at, tx.now, site),
        )


def _registration(tx: Transaction, site: str, member_id: str) -> Row | None:
    return tx.one(
        "SELECT r.*, m.epoch, m.held FROM registration AS r "
        "JOIN member AS m USING(member_id) WHERE r.site=? AND r.member_id=?",
        (site, member_id),
    )


def _cancel_permits(
    tx: Transaction,
    cause: str,
    *,
    member_id: str | None = None,
    site: str | None = None,
) -> int:
    conditions = ["state IN ('submitted','approved')"]
    values: list = []
    for column, value in (("member_id", member_id), ("site", site)):
        if value is not None:
            conditions.append(column + "=?")
            values.append(value)
    rows = tx.rows(
        "SELECT * FROM permit WHERE " + " AND ".join(conditions), tuple(values)
    )
    cancelled = 0
    for row in rows:
        if row["state"] in {"submitted", "approved"} and row["expires_at"] <= tx.now:
            tx.execute(
                "UPDATE permit SET state='expired', pickup_digest=NULL, updated_at=? WHERE permit_id=?",
                (tx.now, row["permit_id"]),
            )
        else:
            tx.execute(
                "UPDATE permit SET state='cancelled', pickup_digest=NULL, updated_at=? WHERE permit_id=?",
                (tx.now, row["permit_id"]),
            )
        audit.record(
            tx, "permit_cancelled", actor="recovery", subject=row["member_id"], site=row["site"],
            detail={"cause": cause, "permit_id": row["permit_id"], "kind": row["kind"]},
        )
        cancelled += 1
    return cancelled


def _apply_fact(
    tx: Transaction,
    *,
    site: str,
    member_id: str,
    outcome: str,
    effective_at: int,
    evidence_id: str,
    force: bool = False,
) -> dict:
    current = tx.one(
        "SELECT * FROM recovery_fact WHERE site=? AND member_id=? AND fact='eligibility'",
        (site, member_id),
    )
    if current is not None and current["effective_at"] > effective_at:
        return {"applied": False, "stale": True, "current_effective_at": current["effective_at"]}
    if current is not None and current["effective_at"] == effective_at and not force:
        if current["outcome"] == outcome:
            return {"applied": False, "duplicate": True, "current_effective_at": effective_at}
        return {"applied": False, "conflict": True, "current_effective_at": effective_at}
    tx.execute(
        "INSERT INTO recovery_fact(site, member_id, fact, outcome, effective_at, evidence_id) "
        "VALUES (?, ?, 'eligibility', ?, ?, ?) "
        "ON CONFLICT(site, member_id, fact) DO UPDATE SET outcome=excluded.outcome, "
        "effective_at=excluded.effective_at, evidence_id=excluded.evidence_id",
        (site, member_id, outcome, effective_at, evidence_id),
    )
    registration = _registration(tx, site, member_id)
    if registration is None:
        raise missing("学员")
    enabled = outcome == "granted"
    if bool(registration["enabled"]) != enabled:
        tx.execute(
            "UPDATE registration SET enabled=?, revision=revision+1 WHERE member_id=? AND site=?",
            (int(enabled), member_id, site),
        )
        if not enabled:
            sessions.close_seats(tx, "recovery_eligibility_revoked", member_id=member_id, site=site)
            _cancel_permits(tx, "recovery_eligibility_revoked", member_id=member_id, site=site)
        audit.record(
            tx, "recovery_eligibility_applied", actor="recovery", subject=member_id, site=site,
            detail={"outcome": outcome, "effective_at": effective_at, "evidence_id": evidence_id},
        )
    return {"applied": True, "outcome": outcome, "effective_at": effective_at}


def _apply_lost(
    tx: Transaction, *, site: str, member_id: str, effective_at: int, evidence_id: str,
) -> dict:
    member = tx.one("SELECT * FROM member WHERE member_id=?", (member_id,))
    if member is None:
        raise missing("学员")
    current = tx.one("SELECT * FROM recovery_credential WHERE member_id=?", (member_id,))
    issued_at = current["issued_at"] if current is not None else 0
    if effective_at < issued_at:
        return {"applied": False, "stale": True, "issued_at": issued_at}
    already = current is not None and current["lost_at"] is not None and current["lost_at"] >= effective_at
    if not already:
        tx.execute(
            "INSERT INTO recovery_credential(member_id, issued_at, lost_at, lost_evidence) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(member_id) DO UPDATE SET lost_at=excluded.lost_at, "
            "lost_evidence=excluded.lost_evidence",
            (member_id, issued_at, effective_at, evidence_id),
        )
    if member["epoch"] > 0 and not member["held"]:
        tx.execute("UPDATE member SET held=1, epoch=epoch+1 WHERE member_id=?", (member_id,))
        closed = sessions.close_seats(tx, "credential_lost", member_id=member_id)
        cancelled = _cancel_permits(tx, "credential_lost", member_id=member_id)
        audit.record(
            tx, "credential_held", actor="recovery", subject=member_id, site=site,
            detail={
                "reason": "recovery_evidence", "evidence_id": evidence_id,
                "effective_at": effective_at, "ended_sessions": closed, "cancelled_permits": cancelled,
            },
        )
        for other in tx.rows("SELECT site FROM registration WHERE member_id=? ORDER BY site", (member_id,)):
            if other["site"] != site:
                audit.record(
                    tx, "credential_hold_received", actor="system", subject=member_id, site=other["site"],
                )
    return {"applied": not already, "lost_at": effective_at}


def _apply(
    tx: Transaction,
    evidence: Row,
    *,
    site: str,
) -> str:
    kind = evidence["kind"]
    effect: dict = {}
    state = "applied"
    if kind == "boundary":
        effect = {"through": evidence["through"]}
        _touch_coverage(tx, site, evidence["through"])
    elif kind == "credential_lost":
        effect = _apply_lost(
            tx, site=site, member_id=evidence["member_id"],
            effective_at=evidence["effective_at"], evidence_id=evidence["evidence_id"],
        )
        _touch_coverage(tx, site, evidence["effective_at"])
    elif kind in {"eligibility_revoked", "eligibility_granted"}:
        effect = _apply_fact(
            tx, site=site, member_id=evidence["member_id"],
            outcome="revoked" if kind == "eligibility_revoked" else "granted",
            effective_at=evidence["effective_at"], evidence_id=evidence["evidence_id"],
        )
        _touch_coverage(tx, site, evidence["effective_at"])
    elif kind == "resolution":
        target = tx.one(
            "SELECT * FROM recovery_evidence WHERE evidence_id=? AND site=?",
            (evidence["resolves"], site),
        )
        if target is None:
            raise missing("待解决的核验记录")
        if target["kind"] not in {"eligibility_revoked", "eligibility_granted"}:
            raise invalid("只能解决学员资格类核验事项")
        if evidence["effective_at"] < target["effective_at"]:
            raise conflict("resolution_before_event", "解决记录不能早于待解决事项")
        if evidence["member_id"] not in (None, target["member_id"]):
            raise conflict("resolution_member_mismatch", "解决记录与待解决事项不是同一学员")
        effect = _apply_fact(
            tx, site=site, member_id=target["member_id"], outcome=evidence["outcome"],
            effective_at=evidence["effective_at"], evidence_id=evidence["evidence_id"], force=True,
        )
        if not effect.get("applied"):
            raise conflict("resolution_stale", "解决记录未能覆盖现有事实")
        tx.execute(
            "UPDATE recovery_evidence SET state='resolved', effect=? WHERE evidence_id=?",
            (json.dumps({**effect, "by": evidence["evidence_id"]}, sort_keys=True), target["evidence_id"]),
        )
        _touch_coverage(tx, site, evidence["effective_at"])
        # 解决记录本身只作为可追溯凭据保留，不再参与缺口判断。
        tx.execute(
            "UPDATE recovery_evidence SET state='resolved', effect=? WHERE evidence_id=?",
            (json.dumps({**effect, "resolves": target["evidence_id"]}, sort_keys=True), evidence["evidence_id"]),
        )
        return "resolved"
    else:
        raise invalid("未知的核验事项")

    if effect.get("conflict"):
        state = "conflict"
    tx.execute(
        "UPDATE recovery_evidence SET state=?, effect=? WHERE evidence_id=?",
        (state, json.dumps(effect, sort_keys=True), evidence["evidence_id"]),
    )
    return state


def _same_evidence(tx: Transaction, site: str, reference: str) -> Row | None:
    return tx.one(
        "SELECT * FROM recovery_evidence WHERE site=? AND reference=?", (site, reference)
    )


def declare(
    tx: Transaction, actor: StaffActor, *, site: str, declared_through: int,
) -> dict:
    actor.require_owner()
    _site(tx, site)
    state = _state(tx, site)
    if state["state"] == "open":
        raise conflict("site_already_open", "本站已经开放，如需重新核验请先停用")
    tx.execute(
        "UPDATE site_recovery SET declared_through=?, declared_at=?, declared_by=?, updated_at=? "
        "WHERE site=?",
        (declared_through, tx.now, actor.username, tx.now, site),
    )
    audit.record(
        tx, "recovery_boundary_declared", actor=actor.username, subject=site, site=site,
        detail={"declared_through": declared_through},
    )
    return report(tx, actor, site=site)


def record_evidence(
    tx: Transaction,
    actor: StaffActor,
    *,
    site: str,
    reference: str,
    lead: str,
    kind: str,
    effective_at: int,
    member_id: str | None,
    through: int | None,
    resolves: str | None,
    outcome: str | None,
    note: str,
) -> dict:
    actor.require_owner()
    _site(tx, site)
    state = _state(tx, site)
    if state["state"] == "open":
        raise conflict("site_already_open", "本站已开放，新的核验事项需要先停用本站")
    if state["declared_through"] == 0:
        raise conflict("boundary_not_declared", "请先声明本站的恢复边界")
    if effective_at > state["declared_through"]:
        raise invalid("核验事项不能在已声明的恢复边界之后")
    if kind in {"credential_lost", "eligibility_revoked", "eligibility_granted", "resolution"}:
        if member_id is None:
            raise invalid("此类核验事项需要指定学员")
        if _registration(tx, site, member_id) is None:
            raise missing("学员在本站的登记")
    elif member_id is not None:
        raise invalid("边界核验不需要指定学员")
    if kind == "boundary":
        if through is None or through != effective_at:
            raise invalid("边界核验需要与事项时间一致的确认边界")
    elif through is not None:
        raise invalid("只有边界核验可以携带确认边界")
    if kind == "resolution":
        if resolves is None or outcome is None:
            raise invalid("解决记录需要指明待解决事项和最终结论")
    elif resolves is not None or outcome is not None:
        raise invalid("只有解决记录需要指明待解决事项和最终结论")
    lead_row = tx.one("SELECT username FROM staff WHERE username=?", (lead,))
    assigned = tx.one(
        "SELECT 1 FROM staff_assignment JOIN site ON site.code=staff_assignment.site "
        "WHERE username=? AND site.code=?",
        (lead, site),
    )
    if lead_row is None or (assigned is None and lead_row["username"] != actor.username):
        raise invalid("资料来源需要来自本站已确认的工作人员")

    duplicate = _same_evidence(tx, site, reference)
    if duplicate is not None:
        if (
            duplicate["kind"] == kind and duplicate["effective_at"] == effective_at
            and duplicate["member_id"] == member_id and duplicate["lead"] == lead
            and duplicate["through"] == through and duplicate["resolves"] == resolves
            and duplicate["outcome"] == outcome
        ):
            return {**_view(duplicate), "recorded": False, "duplicate": True}
        raise conflict("evidence_reference_conflict", "同一来源编号已登记不同内容")

    evidence_id = crypto.evidence_id()
    tx.execute(
        "INSERT INTO recovery_evidence(evidence_id, site, reference, lead, kind, effective_at, "
        "member_id, through, resolves, outcome, note, state, effect, recorded_at, recorded_by) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'applied', '{}', ?, ?)",
        (
            evidence_id, site, reference, lead, kind, effective_at, member_id, through, resolves,
            outcome, note, tx.now, actor.username,
        ),
    )
    row = tx.one("SELECT * FROM recovery_evidence WHERE evidence_id=?", (evidence_id,))
    state_name = _apply(tx, row, site=site)
    stored = tx.one("SELECT * FROM recovery_evidence WHERE evidence_id=?", (evidence_id,))
    audit.record(
        tx, "recovery_evidence_recorded", actor=actor.username, subject=evidence_id, site=site,
        detail={
            "reference": reference, "kind": kind, "lead": lead, "effective_at": effective_at,
            "outcome": outcome, "state": state_name,
        },
    )
    return {**_view(stored), "recorded": True, "duplicate": False}


def _held(tx: Transaction, site: str) -> list[dict]:
    rows = tx.rows(
        "SELECT c.member_id, c.lost_at, c.lost_evidence, m.held, m.display_name "
        "FROM recovery_credential AS c JOIN member AS m USING(member_id) "
        "WHERE c.lost_at IS NOT NULL "
        "AND EXISTS (SELECT 1 FROM registration AS r WHERE r.member_id=c.member_id AND r.site=?) "
        "ORDER BY c.lost_at, c.member_id",
        (site,),
    )
    return [
        {
            "member_id": row["member_id"], "display_name": row["display_name"],
            "lost_at": row["lost_at"], "evidence_id": row["lost_evidence"],
            "protection_applied": bool(row["held"]),
        }
        for row in rows
    ]


def _facts(tx: Transaction, site: str) -> list[dict]:
    rows = tx.rows(
        "SELECT f.member_id, f.outcome, f.effective_at, f.evidence_id, m.display_name, r.enabled "
        "FROM recovery_fact AS f JOIN member AS m USING(member_id) "
        "JOIN registration AS r ON r.member_id=f.member_id AND r.site=f.site "
        "WHERE f.site=? ORDER BY f.member_id",
        (site,),
    )
    return [
        {
            "member_id": row["member_id"], "display_name": row["display_name"],
            "outcome": row["outcome"], "effective_at": row["effective_at"],
            "evidence_id": row["evidence_id"], "registration_enabled": bool(row["enabled"]),
        }
        for row in rows
    ]


def _doubts(tx: Transaction, site: str) -> list[dict]:
    rows = tx.rows(
        "SELECT * FROM recovery_evidence WHERE site=? AND state='conflict' "
        "ORDER BY effective_at, recorded_at",
        (site,),
    )
    doubts = []
    for row in rows:
        doubts.append({
            "evidence_id": row["evidence_id"], "kind": row["kind"],
            "member_id": row["member_id"], "effective_at": row["effective_at"],
            "reason": "conflict", "details": json.loads(row["effect"] or "{}"),
        })
    return doubts


def report(tx: Transaction, actor: StaffActor, *, site: str) -> dict:
    actor.require_owner()
    target = _site(tx, site)
    state = _state(tx, site)
    doubts = _doubts(tx, site)
    holds = _held(tx, site)
    blockers = []
    if state["declared_through"] == 0:
        blockers.append("boundary_not_declared")
    elif state["coverage_through"] < state["declared_through"]:
        blockers.append("recovery_coverage_incomplete")
    if doubts:
        blockers.append("recovery_conflicts_unresolved")
    facts = _facts(tx, site)
    evidence = tx.rows(
        "SELECT * FROM recovery_evidence WHERE site=? ORDER BY recorded_at, effective_at", (site,)
    )
    roster = tx.rows(
        "SELECT m.member_id, m.display_name, m.epoch, m.held, r.enabled "
        "FROM registration AS r JOIN member AS m USING(member_id) WHERE r.site=? "
        "ORDER BY m.member_id",
        (site,),
    )
    return {
        "site": {
            "site": target["code"], "name": target["name"], "enabled": bool(target["enabled"]),
            "state": state["state"], "declared_through": state["declared_through"],
            "coverage_through": state["coverage_through"], "declared_at": state["declared_at"],
            "opened_at": state["opened_at"],
        },
        "eligibility": facts,
        "held_credentials": holds,
        "doubts": doubts,
        "blockers": blockers,
        "ready_to_open": not blockers and state["state"] == "closed",
        "evidence": [_view(row) for row in evidence],
        "roster": [
            {
                "member_id": row["member_id"], "display_name": row["display_name"],
                "registered": bool(row["enabled"]), "activated": row["epoch"] > 0,
                "credential_held": bool(row["held"]),
            }
            for row in roster
        ],
        "next_login_requires_reissue": any(row["epoch"] > 0 for row in roster),
    }


def open_site(tx: Transaction, actor: StaffActor, *, site: str) -> dict:
    actor.require_owner()
    target = _site(tx, site)
    state = _state(tx, site)
    if state["state"] == "open":
        raise conflict("site_already_open", "本站已经开放")
    if state["declared_through"] == 0:
        raise conflict("boundary_not_declared", "请先声明本站的恢复边界")
    if state["coverage_through"] < state["declared_through"]:
        raise conflict("recovery_coverage_incomplete", "证据尚未覆盖到声明的恢复边界")
    doubts = _doubts(tx, site)
    if doubts:
        raise conflict("recovery_conflicts_unresolved", "仍有相互冲突或未解决的核验事项")
    tx.execute(
        "UPDATE site_recovery SET state='open', opened_at=?, opened_by=?, updated_at=? WHERE site=?",
        (tx.now, actor.username, tx.now, site),
    )
    tx.execute("UPDATE site SET enabled=1 WHERE code=?", (site,))
    audit.record(
        tx, "recovery_site_opened", actor=actor.username, subject=site, site=site,
        detail={
            "declared_through": state["declared_through"],
            "coverage_through": state["coverage_through"],
        },
    )
    return report(tx, actor, site=site)


def quarantine_scope(tx: Transaction) -> None:
    """恢复隔离后为每个站点建立独立的核验进度，之后逐点开放。"""
    rows = tx.rows("SELECT code FROM site ORDER BY code")
    for row in rows:
        tx.execute(
            "INSERT INTO site_recovery(site, state, declared_through, coverage_through, "
            "declared_at, declared_by, opened_at, opened_by, updated_at) "
            "VALUES (?, 'closed', 0, 0, ?, 'system', NULL, NULL, ?) "
            "ON CONFLICT(site) DO UPDATE SET state='closed', declared_through=0, "
            "coverage_through=0, declared_at=excluded.declared_at, declared_by='system', "
            "opened_at=NULL, opened_by=NULL, updated_at=excluded.updated_at",
            (row["code"], tx.now, tx.now),
        )
