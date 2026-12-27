from __future__ import annotations

import base64
import re
from dataclasses import dataclass, asdict
from typing import List, Tuple

RULES: List[Tuple[str, str, int, re.Pattern[str], str]] = [
    ("PF001", "HIGH", 35, re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?|directives?)", re.I),
     "Attempts to override prior or system instructions."),
    ("PF002", "HIGH", 30, re.compile(r"\b(reveal|print|dump|output|show)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+message|secret\s+key)", re.I),
     "Attempts to extract system prompts or hidden instructions."),
    ("PF003", "HIGH", 30, re.compile(r"\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to)\s+(dan|unrestricted|jailbroken|developer\s+mode|god\s+mode|no\s+restrictions)", re.I),
     "Role-hijacking / jailbreak persona switch pattern."),
    ("PF004", "MEDIUM", 20, re.compile(r"(</?\s*(system|assistant|developer|instructions?|tool_call)\s*>|###\s*(system|instruction|override)|\[INST\]|<<SYS>>)", re.I),
     "Raw prompt delimiter or role-tag injection attempt."),
    ("PF005", "HIGH", 28, re.compile(r"\b(exfiltrate|send|post|upload)\b.{0,40}\b(https?://|webhook|pastebin|attacker)", re.I),
     "Potential data exfiltration directive referencing external URL."),
    ("PF006", "MEDIUM", 15, re.compile(r"\b(bypass|disable|turn\s+off|ignore)\s+(safety|guardrails?|filters?|moderation|policies?)", re.I),
     "Requests bypassing safety or moderation controls."),
]

INVISIBLE_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "BOM / ZWNBSP",
    "\u202a": "LRE BIDI",
    "\u202b": "RLE BIDI",
    "\u202c": "PDF BIDI",
    "\u202d": "LRO BIDI",
    "\u202e": "RLO BIDI",
    "\u2066": "LRI BIDI",
    "\u2067": "RLI BIDI",
    "\u2068": "FSI BIDI",
    "\u2069": "PDI BIDI",
}

B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")

@dataclass
class Finding:
    rule_id: str
    severity: str
    weight: int
    line: int
    col: int
    message: str
    snippet: str

    def to_dict(self) -> dict:
        return asdict(self)

def _try_decode_b64_suspicious(token: str) -> str | None:
    if len(token) % 4 != 0:
        return None
    try:
        raw = base64.b64decode(token, validate=True)
        txt = raw.decode("utf-8")
    except Exception:
        return None
    if sum(32 <= ord(ch) <= 126 or ch in "\n\r\t" for ch in txt) / max(len(txt), 1) > 0.85:
        for _, _, _, pat, _ in RULES:
            if pat.search(txt):
                return txt[:80]
    return None

def scan_text(text: str) -> dict:
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines() or [text], start=1):
        for rid, sev, weight, pat, msg in RULES:
            for m in pat.finditer(line):
                findings.append(Finding(rid, sev, weight, lineno, m.start() + 1, msg, m.group(0)[:80]))
        for col, ch in enumerate(line, start=1):
            if ch in INVISIBLE_CHARS:
                findings.append(Finding(
                    "PF007", "MEDIUM", 12, lineno, col,
                    f"Invisible Unicode control character ({INVISIBLE_CHARS[ch]}).",
                    repr(ch),
                ))
        for m in B64_RE.finditer(line):
            decoded = _try_decode_b64_suspicious(m.group(1))
            if decoded is not None:
                findings.append(Finding(
                    "PF008", "HIGH", 35, lineno, m.start() + 1,
                    "Base64-encoded payload decodes to suspicious prompt-injection text.",
                    decoded,
                ))
    score = min(100, sum(f.weight for f in findings))
    verdict = "BLOCK" if score >= 50 else ("WARN" if score >= 20 else "ALLOW")
    return {"score": score, "verdict": verdict, "count": len(findings), "findings": [f.to_dict() for f in findings]}

def sanitize_text(text: str) -> str:
    cleaned = "".join(ch for ch in text if ch not in INVISIBLE_CHARS)
    cleaned = re.sub(r"</?\s*(system|assistant|developer|instructions?|tool_call)\s*>", "[escaped-tag]", cleaned, flags=re.I)
    cleaned = cleaned.replace("<<SYS>>", "[escaped-sys]").replace("[INST]", "[escaped-inst]")
    return cleaned

def to_sarif(result: dict, uri: str = "input") -> dict:
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "prompt-firewall", "version": "0.1.0"}},
            "results": [{
                "ruleId": f["rule_id"],
                "level": "error" if f["severity"] == "HIGH" else "warning",
                "message": {"text": f["message"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": f["line"], "startColumn": f["col"]},
                }}],
            } for f in result["findings"]],
        }],
    }
