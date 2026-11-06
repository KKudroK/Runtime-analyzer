"""Data-only integration contract. This module never imports or runs analyzers."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class AnalysisRequest:
    capture_id: str
    core_path: str
    module_id: str
    module_base: int
    implementation: str
    layout_id: str
    layout_match: str
    evidence_ids: tuple[str, ...]
    required_capabilities: tuple[str, ...] = ()
    schema: str = "kdfs.analysis-request/1"

    def to_dict(self):
        return asdict(self)


def build_requests(capture_id, core_path, modules):
    """Only a non-conflicting, validated layout may produce an invocation request."""
    requests = []
    for module in modules:
        if module.get("conflict"):
            continue
        for assessment in module.get("assessments", []):
            layout = assessment.get("layout") or {}
            if assessment.get("state") != "connected" or layout.get("match") not in ("exact", "range"):
                continue
            if not layout.get("id") or not assessment.get("initialized"):
                continue
            requests.append(AnalysisRequest(
                capture_id=str(capture_id), core_path=str(core_path), module_id=module["module_id"],
                module_base=module["base"], implementation=assessment["family"],
                layout_id=layout["id"], layout_match=layout["match"],
                evidence_ids=tuple(assessment.get("evidence_ids", ())),
                required_capabilities=tuple(layout.get("capabilities", ())),
            ).to_dict())
    return requests
