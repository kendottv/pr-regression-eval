from dataclasses import asdict

from .contracts import Document, Model, ReviewEvent

RAG = "rag_multi_agent"
BASELINE = "baseline_llm"
ROLES = (
    "Review change semantics and regression risks",
    "Review analogous historical cases and their relevance",
    "Review test gaps and scope of impact",
)
AGGREGATE = "Synthesize the three reviews into a single regression risk assessment"
SINGLE = "Assess the risk of introducing a regression"


def validate(result, allowed):
    if not isinstance(result, dict):
        raise TypeError("Expected JSON object")
    score = result.get("risk_score")
    ids = result.get("evidence_ids")
    explanation = result.get("rationale")
    if type(score) not in (int, float) or not 0 <= score <= 1:
        raise ValueError("Invalid risk_score")
    if not isinstance(ids, list) or any(not isinstance(i, str) or i not in allowed for i in ids):
        raise ValueError("Invalid evidence_ids")
    if not isinstance(explanation, str) or not explanation.strip():
        raise ValueError("Invalid rationale")
    return {"risk_score": score, "evidence_ids": ids, "rationale": explanation}


def review(model: Model, system: str, event: ReviewEvent, docs: list[Document]):
    payload = {"event": asdict(event)}
    if system == BASELINE:
        return validate(model.generate(SINGLE, payload), set())
    allowed = {doc.doc_id for doc in docs}
    payload["evidence"] = [{"doc_id": d.doc_id, "text": d.text[:1600]} for d in docs]
    payload["reviews"] = [validate(model.generate(role, payload), allowed) for role in ROLES]
    return validate(model.generate(AGGREGATE, payload), allowed)
