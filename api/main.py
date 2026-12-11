from __future__ import annotations

from datetime import UTC, datetime
from http import HTTPStatus
from typing import Any
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status

from api.schemas import Alert, AlertDecision
from enrichment.providers import enrich_alert
from ml.score import score
from playbooks.engine import execute_playbooks
from playbooks.approval import process_decision
from api.schemas import ApprovalDecision


load_dotenv()

app = FastAPI(
    title="SOAR ML MVP",
    version="0.1.0",
    description="SIEM alert ingestion, enrichment, and ML risk scoring.",
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/alerts", response_model=AlertDecision, status_code=status.HTTP_200_OK)
async def ingest_alert(alert: Alert) -> AlertDecision:
    alert_dict = alert.model_dump()
    try:
        enrichment = await enrich_alert(alert_dict)
        ml_result = score(
            {
                **alert_dict,
                "enrichment": enrichment,
            }
        )
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
            detail=f"Alert could not be scored: {exc}",
        ) from exc

    model_label = ml_result["label"]
    model_risk = ml_result["risk"]
    label = model_label
    risk = model_risk
    escalation_reasons: list[str] = []

    ip_enrichment = enrichment.get("ip", {})
    abuse_confidence = ip_enrichment.get("abuseipdb", {}).get("abuse_confidence")
    if isinstance(abuse_confidence, (int, float)) and abuse_confidence >= 80:
        escalation_reasons.append(
            f"AbuseIPDB abuse confidence {abuse_confidence} >= 80"
        )

    hash_enrichment = enrichment.get("file_hash", {})
    malicious_count = hash_enrichment.get("malicious")
    if isinstance(malicious_count, (int, float)) and malicious_count >= 1:
        escalation_reasons.append(
            f"VirusTotal malicious detections {malicious_count} >= 1"
        )

    escalation_reason = "; ".join(escalation_reasons) or None
    if escalation_reason:
        label = "malicious"
        risk = max(model_risk, 70)

    alert_id = alert.alert_id or str(uuid4())
    received_at = datetime.now(UTC).isoformat()
    source_ip = alert.source.ip if alert.source else None
    playbook_result = await execute_playbooks(
        alert_id=alert_id,
        alert_type=alert.alert_type,
        label=label,
        risk=risk,
        source_ip=source_ip,
        top_features=ml_result["top_features"],
    )
    return AlertDecision(
        alert_id=alert_id,
        received_at=received_at,
        alert_type=alert.alert_type,
        enrichment=enrichment,
        risk=risk,
        label=label,
        model_risk=model_risk,
        model_label=model_label,
        escalation_reason=escalation_reason,
        probability=ml_result["probability"],
        top_features=ml_result["top_features"],
        model=ml_result["model"],
        playbooks=playbook_result,
    )


@app.post("/alerts/{alert_id}/approval")
async def approve_alert(alert_id: str, decision: ApprovalDecision) -> dict[str, Any]:
    try:
        return process_decision(
            alert_id=alert_id,
            decision=decision.decision,
            analyst=decision.analyst,
            comment=decision.comment,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
