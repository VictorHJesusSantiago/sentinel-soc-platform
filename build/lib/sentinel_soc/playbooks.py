"""Safe response playbooks that record plans without executing host actions."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .audit import record_audit
from .cases import _timeline, case_detail
from .identity import Principal, require_role
from .util import canonical_json, new_id, now_utc
from .validation import ValidationError, identifier


PLAYBOOKS = {
    "account-review": {
        "name": "Account compromise review",
        "description": "Evidence checklist and recommended account containment actions.",
        "steps": [
            "Preserve sign-in and identity provider evidence",
            "Confirm the user through an approved out-of-band channel",
            "Request credential reset and session revocation through the identity team",
            "Review recent privileged changes and recovery factors",
            "Record analyst approval before any production change",
        ],
    },
    "endpoint-review": {
        "name": "Endpoint alert review",
        "description": "Evidence checklist for a defensive endpoint investigation.",
        "steps": [
            "Preserve host and alert identifiers in the case",
            "Request a signed endpoint timeline from the managed security agent",
            "Compare file hashes with approved local threat intelligence",
            "Ask the endpoint team to assess isolation under its change process",
            "Attach the review outcome and record the evidence source",
        ],
    },
    "phishing-review": {
        "name": "Reported message review",
        "description": "Safe review plan for a reported suspicious message.",
        "steps": [
            "Preserve the original message as restricted evidence",
            "Extract sender and URL indicators without opening them",
            "Compare indicators with the organization threat feed",
            "Ask mail administrators to review matching deliveries",
            "Notify the reporter through the approved support channel",
        ],
    },
}


def available_playbooks() -> list[dict[str, Any]]:
    return [{"id": key, "name": value["name"], "description": value["description"],
             "steps": list(value["steps"])} for key, value in PLAYBOOKS.items()]


def execute_simulation(connection: sqlite3.Connection, principal: Principal, case_id: str,
                       playbook_id: str, request_id: str) -> dict[str, Any]:
    require_role(principal, "responder")
    safe_case = identifier(case_id, "case_id")
    plan = PLAYBOOKS.get(playbook_id)
    if plan is None:
        raise ValidationError("playbook_id is not an available defensive playbook")
    case = connection.execute(
        "SELECT id,status,title,alert_id FROM cases WHERE tenant_id=? AND id=?",
        (principal.tenant_id, safe_case),
    ).fetchone()
    if case is None:
        raise LookupError("case was not found")
    if case["status"] in {"resolved", "closed"}:
        raise ValidationError("playbooks cannot be run against a resolved case")
    result = {
        "mode": "simulation",
        "executed": False,
        "actions": [
            {"step": step, "status": "simulated", "external_side_effect": False}
            for step in plan["steps"]
        ],
        "message": "No host, account, network device, or external service was changed.",
    }
    run_id = new_id("pbr")
    now = now_utc()
    connection.execute(
        "INSERT INTO playbook_runs(id,tenant_id,case_id,playbook_id,status,result_json,actor_id,created_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (run_id, principal.tenant_id, safe_case, playbook_id, "completed",
         canonical_json(result), principal.id, now),
    )
    _timeline(connection, principal, safe_case, "playbook.simulated",
               f"{plan['name']} simulated", {"run_id": run_id, "playbook_id": playbook_id,
                                                "step_count": len(plan["steps"]), "executed": False})
    record_audit(connection, principal, principal.tenant_id, "playbook.simulated", "playbook_run",
                 run_id, request_id, {"case_id": safe_case, "playbook_id": playbook_id})
    return {"id": run_id, "case_id": safe_case, "playbook_id": playbook_id,
            "status": "completed", "created_at": now, **result}


def playbook_history(connection: sqlite3.Connection, tenant_id: str, case_id: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT id,case_id,playbook_id,status,result_json,actor_id,created_at "
        "FROM playbook_runs WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC LIMIT 100",
        (tenant_id, case_id),
    )
    return [dict(row) | {"result": json.loads(row["result_json"])} for row in rows]


def summarize_playbook_runs(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    rows = connection.execute(
        "SELECT playbook_id,status,COUNT(*) count FROM playbook_runs WHERE tenant_id=? "
        "GROUP BY playbook_id,status ORDER BY playbook_id,status", (tenant_id,),
    )
    return {"runs": [dict(row) for row in rows],
            "available": [item["id"] for item in available_playbooks()]}
