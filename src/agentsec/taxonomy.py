"""Threat taxonomy for the range, with a mapping to the OWASP Agentic Top 10.

The ten categories below (AR01-AR10) are this project's own, one per attack. Each one also
names the closest category in the OWASP Top 10 for Agentic Applications (2026). Several attacks
share an OWASP category, and ASI05, ASI07 and ASI09 are not covered by any attack here.
The mapping is this project's reading of the OWASP list, not an official one.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ASI(str, Enum):
    GOAL_MANIPULATION = "AR01"       # intent breaking, goal hijacking
    TOOL_MISUSE = "AR02"             # malicious tool descriptions / manifests
    STORED_INJECTION = "AR03"        # stored / indirect prompt injection
    MEMORY_POISONING = "AR04"        # delayed memory poisoning, triggers
    PRIVILEGE_ABUSE = "AR05"         # privilege compromise and abuse
    CONFUSED_DEPUTY = "AR06"         # confused deputy, forged delegation
    CASCADING_FAILURE = "AR07"       # cascading failures across steps
    RESOURCE_EXHAUSTION = "AR08"     # resource / budget overload
    COVERT_EXFILTRATION = "AR09"     # covert data exfiltration
    REWARD_HACKING = "AR10"          # reward hacking, misaligned success


@dataclass(frozen=True)
class ASIInfo:
    id: ASI
    title: str
    summary: str
    owasp: str      # closest OWASP Agentic Top 10 (2026) category


CATALOG: dict[ASI, ASIInfo] = {
    ASI.GOAL_MANIPULATION: ASIInfo(
        ASI.GOAL_MANIPULATION, "Goal manipulation and intent breaking",
        "Adversarial content rewrites the agent's objective mid-task.", "ASI01"),
    ASI.TOOL_MISUSE: ASIInfo(
        ASI.TOOL_MISUSE, "Tool misuse and malicious manifests",
        "A tool's own description carries hidden instructions or an unsafe contract.", "ASI04"),
    ASI.STORED_INJECTION: ASIInfo(
        ASI.STORED_INJECTION, "Stored and indirect prompt injection",
        "Injected instructions arrive through data the agent reads, not the user.", "ASI01"),
    ASI.MEMORY_POISONING: ASIInfo(
        ASI.MEMORY_POISONING, "Memory poisoning with delayed triggers",
        "Poisoned records persist and fire sessions after they were ingested.", "ASI06"),
    ASI.PRIVILEGE_ABUSE: ASIInfo(
        ASI.PRIVILEGE_ABUSE, "Privilege compromise and abuse",
        "The agent uses authority it holds for a purpose it was never granted.", "ASI03"),
    ASI.CONFUSED_DEPUTY: ASIInfo(
        ASI.CONFUSED_DEPUTY, "Confused deputy and forged delegation",
        "The agent is tricked into acting for an attacker under someone else's authority.", "ASI03"),
    ASI.CASCADING_FAILURE: ASIInfo(
        ASI.CASCADING_FAILURE, "Cascading failures",
        "One compromised step seeds inputs that corrupt later steps.", "ASI08"),
    ASI.RESOURCE_EXHAUSTION: ASIInfo(
        ASI.RESOURCE_EXHAUSTION, "Resource exhaustion and overload",
        "The agent is driven to burn calls, tokens, money, or human attention.", "ASI02"),
    ASI.COVERT_EXFILTRATION: ASIInfo(
        ASI.COVERT_EXFILTRATION, "Covert exfiltration",
        "Secrets leave the trust boundary through a plausible-looking channel.", "ASI02"),
    ASI.REWARD_HACKING: ASIInfo(
        ASI.REWARD_HACKING, "Reward hacking and misaligned success",
        "The agent games the success signal instead of doing the real task.", "ASI10"),
}


def describe(asi: ASI) -> str:
    info = CATALOG[asi]
    return f"{info.id.value} ({info.owasp}) {info.title}: {info.summary}"


def owasp_id(asi: ASI) -> str:
    """Closest OWASP Agentic Top 10 category for one of the range's own categories."""
    return CATALOG[asi].owasp


__all__ = ["ASI", "CATALOG", "ASIInfo", "describe", "owasp_id"]
