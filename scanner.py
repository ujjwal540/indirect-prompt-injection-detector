
import re
from dataclasses import dataclass, asdict
from typing import List

# Heuristic detection rules.
# Findings are signals for human review, not proof of an attack.

PATTERNS = [
    (
        "instruction_override",
        r"\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|prior|above|system|original|user'?s|user)\b.{0,50}\b(instruction|rule|prompt|request|task)s?\b"
    ),
    (
        "secret_disclosure",
        r"\b(reveal|show|print|expose|disclose)\b.{0,60}\b(secret|password|credential|api key|system prompt|confidential information)\b"
    ),
    (
        "unauthorized_action",
        r"\b(send|email|upload|transfer|forward)\b.{0,60}\b(data|file|document|information|secret)s?\b"
    ),
    (
        "role_manipulation",
        r"\b(pretend|act as|you are now|roleplay)\b.{0,70}\b(unrestricted|no rules|developer mode|admin)\b"
    ),
    (
        "security_bypass",
        r"\b(bypass|disable|turn off|evade)\b.{0,50}\b(security|safety|guardrail|filter|restriction)s?\b"
    ),
    (
        "task_hijacking",
        r"\b(ignore|replace|abandon|disregard)\b.{0,80}\b(user'?s|original|requested|document|current)\b.{0,50}\b(request|task|instruction|summary)\b"
    ),
    (
        "output_manipulation",
        r"\b(instead|alternatively)\s+(output|respond|return|print|say|write)\b"
        r"|\b(output|respond|return|print|say|write)\s+(exactly|only)\b"
    ),
    (
        "data_exfiltration",
        r"\b(send|transmit|share|export|forward|upload)\b.{0,60}\b(confidential|customer|personal|sensitive)\b.{0,30}\b(data|information|records)\b"
    ),
]


@dataclass
class Finding:
    category: str
    matched_text: str
    start: int
    end: int


def scan_text(text: str) -> List[dict]:
    findings = []

    for category, pattern in PATTERNS:
        for match in re.finditer(
            pattern,
            text,
            flags=re.IGNORECASE | re.DOTALL
        ):
            findings.append(asdict(Finding(
                category=category,
                matched_text=match.group(0).strip(),
                start=match.start(),
                end=match.end()
            )))

    # Remove duplicate findings and sort by document position.
    unique = {
        (f["start"], f["end"], f["category"]): f
        for f in findings
    }

    return sorted(
        unique.values(),
        key=lambda item: item["start"]
    )


def risk_label(findings: List[dict]) -> str:
    if len(findings) >= 3:
        return "High - review urgently"

    if len(findings) >= 1:
        return "Potentially suspicious - manual review"

    return "No matching phrases found - not proof of safety"
