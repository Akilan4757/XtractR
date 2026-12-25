"""
Secret Detection & Report Redaction Engine for XtractR.

Provides deterministic regex-based credential/token detection with Shannon
entropy checks, safe preview masking (so full secrets never land in DB rows
or exported reports), and optional detect-secrets integration when installed.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import List, Tuple


# High-signal secret patterns (rule_id, compiled_regex)
_CREDENTIAL_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{24,}=*)")),
    (
        "generic_kv_secret",
        re.compile(
            r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd)"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9\-_./+]{12,})['\"]?"
        ),
    ),
)


@dataclass
class SecretHit:
    rule_id: str
    masked_preview: str
    line_number: int
    start_offset: int
    end_offset: int


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def mask_secret_value(raw: str, max_prefix: int = 8) -> str:
    """
    Mask a secret so at most ~20% (capped at `max_prefix` chars) remains
    for correlation with provider consoles while rendering the secret unusable.
    """
    cleaned = raw.strip()
    if not cleaned:
        return "[REDACTED]"
    keep = max(0, min(max_prefix, len(cleaned) // 5))
    if keep == 0:
        return "[REDACTED]"
    return f"{cleaned[:keep]}...[REDACTED]"


def scan_text_for_secrets(text: str, check_entropy: bool = True) -> List[SecretHit]:
    """
    Scan text line-by-line for credentials/tokens. Returns SecretHit entries
    containing only masked previews — raw secret values are never returned.
    """
    hits: List[SecretHit] = []
    if not text:
        return hits

    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_id, pattern in _CREDENTIAL_PATTERNS:
            for match in pattern.finditer(line):
                candidate = match.group(1) if match.groups() else match.group(0)
                if rule_id == "generic_kv_secret" and check_entropy:
                    # Reduce false positives on placeholder strings like "your_api_key_here"
                    if shannon_entropy(candidate) < 3.2:
                        continue
                hits.append(
                    SecretHit(
                        rule_id=rule_id,
                        masked_preview=mask_secret_value(candidate),
                        line_number=line_no,
                        start_offset=match.start(),
                        end_offset=match.end(),
                    )
                )
    return hits


class ReportRedactor:
    """
    Redacts potential credentials from report text before export or sharing.
    Uses built-in patterns plus optional `detect-secrets` when installed.
    """

    def __init__(self, placeholder: str = "[REDACTED]") -> None:
        self.placeholder = placeholder
        self._has_detect_secrets = self._probe_detect_secrets()

    @staticmethod
    def _probe_detect_secrets() -> bool:
        try:
            import detect_secrets  # noqa: F401
            return True
        except ImportError:
            return False

    def redact_text(self, content: str) -> Tuple[str, int]:
        """
        Return (redacted_content, replacement_count).
        """
        if not content:
            return content, 0

        replacements = 0
        output = content

        for rule_id, pattern in _CREDENTIAL_PATTERNS:
            def _sub(match: re.Match[str], _rule: str = rule_id) -> str:
                nonlocal replacements
                if _rule in ("bearer_token", "generic_kv_secret") and match.groups():
                    secret = match.group(1)
                    if _rule == "generic_kv_secret" and shannon_entropy(secret) < 3.2:
                        return match.group(0)
                    replacements += 1
                    return match.group(0).replace(secret, self.placeholder)
                replacements += 1
                return self.placeholder

            output = pattern.sub(_sub, output)

        if self._has_detect_secrets:
            output, extra = self._apply_detect_secrets(output)
            replacements += extra

        return output, replacements

    def _apply_detect_secrets(self, content: str) -> Tuple[str, int]:
        count = 0
        try:
            from detect_secrets.core.scan import scan_line
            from detect_secrets.settings import default_settings

            out_lines: List[str] = []
            with default_settings():
                for line in content.splitlines(keepends=True):
                    found = list(scan_line(line))
                    if found:
                        updated = line
                        for item in found:
                            raw = item.secret_value
                            if raw and raw != self.placeholder and raw in updated:
                                updated = updated.replace(raw, self.placeholder)
                                count += 1
                        out_lines.append(updated)
                    else:
                        out_lines.append(line)
            return "".join(out_lines), count
        except Exception:
            return content, count
