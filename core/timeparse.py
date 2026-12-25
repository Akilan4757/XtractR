"""Strict timestamp parsing. Returns UTC epoch milliseconds, or 0 when unknown."""
from datetime import datetime, timezone
import re


def iso_to_ms(value, assume_utc=False) -> int:
    """Parse ISO-8601. A value without a zone is unknown unless assume_utc is set."""
    if not value:
        return 0
    text = str(value).strip().replace("Z", "+00:00").replace(" UTC", "+00:00")
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    text = re.sub(r" (?=[+-]\d\d:?\d\d$)", "", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return 0
    if parsed.tzinfo is None:
        if not assume_utc:
            return 0
        parsed = parsed.replace(tzinfo=timezone.utc)
    return max(int(parsed.timestamp() * 1000), 0)
