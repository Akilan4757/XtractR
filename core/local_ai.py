"""
Air-Gapped Local AI Analyst Layer for XtractR.

Tuned for 6 GB VRAM laptops (e.g., AMD Ryzen 5 6600H + RTX 3050 6 GB):
- Default LLM:        `qwen2.5:7b-instruct-q4_K_M` (~4.7 GB VRAM, num_ctx=4096)
- Fast fallback LLM:  `qwen3:4b` (~2.6 GB VRAM, huge headroom)
- Default embeddings: `nomic-embed-text` (~274 MB)

Design guarantees that keep XtractR ahead of cloud-agent DFIR tools:
1. Air-gapped by default: refuses non-loopback endpoints unless explicitly overridden.
2. Zero dependency on AI: every command produces a deterministic forensic answer
   when Ollama is offline or `--no-ai` is passed.
3. Redacted prompts: secrets/tokens are scrubbed via ReportRedactor before inference.
4. Citation-locked outputs: every `[ID:N]` reference is verified against `case.db`;
   hallucinated IDs are stripped/flagged automatically.
5. Merkle-audited provenance: logs `AI_ANALYSIS_RUN` with model name, prompt hash,
   evidence ID set hash, and output hash into XtractR's immutable custody ledger.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import struct
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core.correlation import CorrelationEngine
from core.database import CaseDatabase
from core.redactor import ReportRedactor
from core.timeline import format_utc_iso

logger = logging.getLogger("xtractr.local_ai")

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_LLM_MODEL = "qwen2.5:7b-instruct-q4_K_M"
DEFAULT_FAST_MODEL = "qwen3:4b"
DEFAULT_EMBED_MODEL = "nomic-embed-text"
DEFAULT_NUM_CTX = 4096

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CITATION_RE = re.compile(r"\[ID:(\d+)\]")

_EMBED_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS artifact_embeddings (
    artifact_id INTEGER PRIMARY KEY,
    model TEXT NOT NULL,
    dim INTEGER NOT NULL,
    vector_blob BLOB NOT NULL
);
"""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _pack_vector(vec: Sequence[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def _unpack_vector(blob: bytes) -> List[float]:
    count = len(blob) // 4
    return list(struct.unpack(f"<{count}f", blob))


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for x, y in zip(a, b):
        dot += x * y
        norm_a += x * x
        norm_b += y * y
    denom = math.sqrt(norm_a) * math.sqrt(norm_b)
    return (dot / denom) if denom > 0.0 else 0.0


def _ensure_local_url(url: str, allow_remote: bool = False) -> str:
    """Enforce air-gapped loopback inference unless explicitly opted out."""
    cleaned = url.rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported Ollama URL scheme: {parsed.scheme}")
    host = (parsed.hostname or "").lower()
    if not allow_remote and host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-local AI endpoint '{host}'. XtractR keeps evidence air-gapped by default. "
            "Set XTRACTR_ALLOW_REMOTE_AI=1 only if you explicitly approve remote inference."
        )
    return cleaned


@dataclass
class AnalystAnswer:
    query: str
    mode: str  # "ollama" | "deterministic_fallback"
    model: str
    answer: str
    verified_citations: List[int]
    unverified_citations: List[int]
    evidence_count: int
    prompt_sha256: str
    output_sha256: str
    secrets_redacted: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def extract_and_verify_citations(text: str, valid_ids: Set[int]) -> Tuple[List[int], List[int]]:
    """
    Parse every `[ID:N]` token in model output and partition into
    verified IDs present in the retrieved evidence set vs hallucinated IDs.
    """
    verified: Set[int] = set()
    unverified: Set[int] = set()
    for match in _CITATION_RE.finditer(text or ""):
        cid = int(match.group(1))
        if cid in valid_ids:
            verified.add(cid)
        else:
            unverified.add(cid)
    return sorted(verified), sorted(unverified)


def _format_evidence_row(row: Dict[str, Any], redactor: ReportRedactor) -> Tuple[str, int]:
    rid = row.get("id")
    ts_iso = format_utc_iso(row.get("timestamp_utc") or 0) or "NO_TIME"
    atype = row.get("artifact_type") or "UNKNOWN"
    actor = row.get("actor") or "DEVICE"
    source = os.path.basename(str(row.get("source_path") or ""))
    details_raw = str(row.get("details") or "")[:400]
    safe_details, redacted = redactor.redact_text(details_raw)
    line = f"[ID:{rid}] {ts_iso} | {atype} | actor={actor} | src={source} | {safe_details}"
    return line, redacted


class OllamaLocalClient:
    """Minimal stdlib HTTP client for a local Ollama server."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        embed_model: Optional[str] = None,
        timeout: int = 120,
        num_ctx: int = DEFAULT_NUM_CTX,
        allow_remote: Optional[bool] = None,
    ) -> None:
        raw_url = base_url or os.environ.get("XTRACTR_OLLAMA_URL", DEFAULT_OLLAMA_URL)
        remote_flag = (
            allow_remote
            if allow_remote is not None
            else os.environ.get("XTRACTR_ALLOW_REMOTE_AI", "").strip() == "1"
        )
        self.base_url = _ensure_local_url(raw_url, allow_remote=remote_flag)
        self.model = model or os.environ.get("XTRACTR_LOCAL_MODEL", DEFAULT_LLM_MODEL)
        self.embed_model = embed_model or os.environ.get("XTRACTR_EMBED_MODEL", DEFAULT_EMBED_MODEL)
        self.timeout = timeout
        self.num_ctx = num_ctx

    def _request_json(self, path: str, payload: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    def status(self) -> Dict[str, Any]:
        """Probe Ollama availability and installed models."""
        try:
            body = self._request_json("/api/tags", timeout=3)
            models = sorted(m.get("name", "") for m in body.get("models", []) if m.get("name"))
            return {
                "available": True,
                "url": self.base_url,
                "configured_model": self.model,
                "configured_embed_model": self.embed_model,
                "installed_models": models,
                "llm_ready": any(m == self.model or m.startswith(self.model.split(":")[0]) for m in models),
                "embed_ready": any(m == self.embed_model or m.startswith(self.embed_model.split(":")[0]) for m in models),
                "hardware_profile": "6GB VRAM optimized (num_ctx=4096)",
            }
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return {
                "available": False,
                "url": self.base_url,
                "configured_model": self.model,
                "configured_embed_model": self.embed_model,
                "error": str(exc),
                "recommended_setup": [
                    f"ollama pull {DEFAULT_LLM_MODEL}",
                    f"ollama pull {DEFAULT_EMBED_MODEL}",
                ],
                "fallback_mode": "deterministic_offline_ready",
            }

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self.model,
            "prompt": user_prompt,
            "system": system_prompt,
            "stream": False,
            "options": {
                "temperature": 0.1,
                "num_ctx": self.num_ctx,
            },
        }
        body = self._request_json("/api/generate", payload=payload)
        return str(body.get("response", "")).strip()

    def embed(self, text: str) -> List[float]:
        payload = {"model": self.embed_model, "prompt": text}
        body = self._request_json("/api/embeddings", payload=payload, timeout=30)
        vec = body.get("embedding")
        if not isinstance(vec, list):
            raise ValueError("Ollama embeddings response missing 'embedding' list")
        return [float(x) for x in vec]


class ForensicAnalyst:
    """
    Hybrid FTS5 + semantic vector + citation-verified local AI analyst.
    Operates strictly read-only on evidence and seamlessly falls back to
    deterministic analysis when AI is disabled or unavailable.
    """

    def __init__(self, db: CaseDatabase, client: Optional[OllamaLocalClient] = None) -> None:
        self.db = db
        self.client = client or OllamaLocalClient()
        self.redactor = ReportRedactor()
        self._init_embed_table()

    def _init_embed_table(self) -> None:
        cur = self.db._conn.cursor()
        cur.executescript(_EMBED_TABLE_SQL)
        self.db._conn.commit()

    def index_embeddings(self, limit: int = 2000) -> Dict[str, Any]:
        """Compute and persist local embeddings for derived_artifacts rows."""
        cur = self.db._conn.cursor()
        cur.execute(
            "SELECT id, artifact_type, actor, source_path, details FROM derived_artifacts "
            "ORDER BY id ASC LIMIT ?",
            (int(limit),),
        )
        rows = [dict(r) for r in cur.fetchall()]
        indexed = 0
        skipped = 0

        for row in rows:
            doc = (
                f"{row.get('artifact_type') or ''} "
                f"{row.get('actor') or ''} "
                f"{os.path.basename(str(row.get('source_path') or ''))} "
                f"{str(row.get('details') or '')[:500]}"
            )
            doc_safe, _ = self.redactor.redact_text(doc)
            try:
                vec = self.client.embed(doc_safe)
            except Exception as exc:
                logger.warning(f"Embedding failed at artifact id={row['id']}: {exc}")
                skipped += 1
                if indexed == 0 and skipped == 1:
                    return {
                        "status": "unavailable",
                        "indexed": 0,
                        "skipped": len(rows),
                        "error": str(exc),
                    }
                continue

            cur.execute(
                "INSERT OR REPLACE INTO artifact_embeddings (artifact_id, model, dim, vector_blob) "
                "VALUES (?, ?, ?, ?)",
                (row["id"], self.client.embed_model, len(vec), _pack_vector(vec)),
            )
            indexed += 1

        self.db._conn.commit()
        return {"status": "ok", "model": self.client.embed_model, "indexed": indexed, "skipped": skipped}

    def hybrid_retrieve(self, query: str, limit: int = 20, use_embeddings: bool = True) -> List[Dict[str, Any]]:
        """
        Combine FTS5 keyword hits with optional cosine-similarity vector hits
        using Reciprocal Rank Fusion (RRF). Works cleanly with FTS5 alone.
        """
        fts_hits = self.db.search_artifacts(query=query, limit=limit * 2)
        scores: Dict[int, float] = {}
        rows_by_id: Dict[int, Dict[str, Any]] = {}

        for rank, row in enumerate(fts_hits, start=1):
            rid = int(row["id"])
            rows_by_id[rid] = row
            scores[rid] = scores.get(rid, 0.0) + (1.0 / (60.0 + rank))

        if use_embeddings and query.strip():
            cur = self.db._conn.cursor()
            cur.execute("SELECT artifact_id, vector_blob FROM artifact_embeddings WHERE model = ?", (self.client.embed_model,))
            emb_rows = cur.fetchall()
            if emb_rows:
                try:
                    q_vec = self.client.embed(query)
                    scored_vecs: List[Tuple[float, int]] = []
                    for er in emb_rows:
                        sim = _cosine_similarity(q_vec, _unpack_vector(er["vector_blob"]))
                        if sim > 0.1:
                            scored_vecs.append((sim, int(er["artifact_id"])))
                    scored_vecs.sort(key=lambda x: x[0], reverse=True)
                    top_vec_ids = [aid for _, aid in scored_vecs[: limit * 2]]
                    if top_vec_ids:
                        placeholders = ",".join("?" for _ in top_vec_ids)
                        cur.execute(
                            f"SELECT * FROM derived_artifacts WHERE id IN ({placeholders})",
                            top_vec_ids,
                        )
                        fetched = {int(r["id"]): dict(r) for r in cur.fetchall()}
                        for rank, aid in enumerate(top_vec_ids, start=1):
                            if aid in fetched:
                                rows_by_id[aid] = fetched[aid]
                                scores[aid] = scores.get(aid, 0.0) + (1.0 / (60.0 + rank))
                except Exception as exc:
                    logger.debug(f"Semantic retrieval skipped (falling back to FTS5): {exc}")

        if not rows_by_id and not fts_hits:
            # If query yields no direct match, pull most recent artifacts as minimal context
            cur = self.db._conn.cursor()
            cur.execute("SELECT * FROM derived_artifacts ORDER BY timestamp_utc DESC LIMIT ?", (min(limit, 10),))
            return [dict(r) for r in cur.fetchall()]

        ranked_ids = sorted(scores.keys(), key=lambda rid: (-scores[rid], rid))
        return [rows_by_id[rid] for rid in ranked_ids[:limit]]

    def _build_deterministic_answer(self, query: str, rows: List[Dict[str, Any]], redactor: ReportRedactor) -> str:
        if not rows:
            return f"No matching forensic artifacts found for query: {query!r}."
        lines = [f"Deterministic forensic retrieval for {query!r} ({len(rows)} matching record(s)):"]
        for row in rows[:12]:
            formatted, _ = _format_evidence_row(row, redactor)
            lines.append(f"- {formatted}")
        if len(rows) > 12:
            lines.append(f"- ... and {len(rows) - 12} additional matching record(s).")
        return "\n".join(lines)

    def _log_ai_custody(self, action: str, model: str, mode: str, prompt_hash: str, output_hash: str, ids: List[int]) -> None:
        ids_hash = _sha256_text(",".join(str(i) for i in sorted(ids)))
        details = json.dumps(
            {
                "mode": mode,
                "model": model,
                "prompt_sha256": prompt_hash,
                "evidence_ids_sha256": ids_hash,
                "output_sha256": output_hash,
            },
            sort_keys=True,
        )
        self.db.log_event(action, details, source_hash=output_hash, actor="LOCAL_AI" if mode == "ollama" else "SYSTEM")

    def ask(
        self,
        query: str,
        limit: int = 18,
        use_ai: bool = True,
        log_custody: bool = True,
    ) -> AnalystAnswer:
        """
        Answer an investigator question using hybrid retrieval.
        Forces `[ID:N]` citations and verifies every citation against `case.db`.
        Falls back deterministically if `use_ai=False` or Ollama is unavailable.
        """
        rows = self.hybrid_retrieve(query, limit=limit, use_embeddings=use_ai)
        valid_ids = {int(r["id"]) for r in rows if r.get("id") is not None}

        redacted_total = 0
        evidence_lines: List[str] = []
        for row in rows:
            line, red_count = _format_evidence_row(row, self.redactor)
            evidence_lines.append(line)
            redacted_total += red_count

        system_prompt = (
            "You are an offline digital forensics analyst. Answer strictly from the provided "
            "EVIDENCE records. For every factual claim, cite the exact record tag like [ID:12]. "
            "Do not invent facts, timestamps, or IDs. If evidence is insufficient, say so clearly."
        )
        user_prompt = (
            f"INVESTIGATOR QUESTION:\n{query}\n\n"
            f"EVIDENCE RECORDS:\n" + "\n".join(evidence_lines)
        )
        prompt_hash = _sha256_text(system_prompt + "\n" + user_prompt)

        mode = "deterministic_fallback"
        model_used = "none"
        answer_text = ""

        if use_ai and rows:
            try:
                raw_reply = self.client.generate(system_prompt, user_prompt)
                if raw_reply:
                    answer_text = raw_reply
                    mode = "ollama"
                    model_used = self.client.model
            except Exception as exc:
                logger.info(f"Local AI unavailable, using deterministic fallback: {exc}")

        if not answer_text:
            answer_text = self._build_deterministic_answer(query, rows, self.redactor)

        verified, unverified = extract_and_verify_citations(answer_text, valid_ids)
        if unverified:
            answer_text += (
                f"\n\n[VERIFICATION WARNING] Unverified citation IDs removed from trust set: {unverified}"
            )

        output_hash = _sha256_text(answer_text)
        if log_custody:
            self._log_ai_custody("AI_ANALYSIS_RUN", model_used, mode, prompt_hash, output_hash, sorted(valid_ids))

        return AnalystAnswer(
            query=query,
            mode=mode,
            model=model_used,
            answer=answer_text,
            verified_citations=verified,
            unverified_citations=unverified,
            evidence_count=len(rows),
            prompt_sha256=prompt_hash,
            output_sha256=output_hash,
            secrets_redacted=redacted_total,
        )

    def summarize_case(self, output_dir: str, use_ai: bool = True) -> Dict[str, Any]:
        """
        Generate an executive triage summary from deterministic correlation stats,
        optionally polished by the local Ollama model. Always writes both JSON
        and Markdown artifacts and logs provenance to the Merkle custody chain.
        """
        corr = CorrelationEngine(self.db).run_correlations()
        counts = corr.get("artifact_counts", {})
        top_actors = corr.get("top_actors", [])[:5]
        bursts = corr.get("cross_source_bursts", [])[:5]
        gaps = corr.get("suspicious_gaps", [])[:5]
        staleness = self.db.get_report_staleness()

        facts_blob = json.dumps(
            {
                "case_id": self.db.get_metadata("case_id") or "UNKNOWN",
                "artifact_counts": counts,
                "top_actors": top_actors,
                "cross_source_bursts": bursts,
                "suspicious_gaps": gaps,
                "report_stale": staleness.get("stale"),
            },
            indent=2,
            sort_keys=True,
        )
        safe_facts, redacted = self.redactor.redact_text(facts_blob)

        system_prompt = (
            "You are an offline digital forensics examiner. Write a concise, court-professional "
            "executive triage summary using ONLY the JSON statistics provided. Include: "
            "1) Evidence Overview, 2) Key Actors, 3) Notable Time Bursts & Gaps, 4) Next Investigative Steps."
        )
        prompt_hash = _sha256_text(system_prompt + "\n" + safe_facts)

        mode = "deterministic_fallback"
        model_used = "none"
        narrative = ""

        if use_ai:
            try:
                reply = self.client.generate(system_prompt, f"CASE TELEMETRY:\n{safe_facts}")
                if reply:
                    narrative = reply
                    mode = "ollama"
                    model_used = self.client.model
            except Exception as exc:
                logger.info(f"Local AI unavailable for summary, using deterministic template: {exc}")

        if not narrative:
            total = sum(counts.values()) if counts else 0
            lines = [
                f"# Executive Triage Summary — Case `{self.db.get_metadata('case_id') or 'UNKNOWN'}`",
                "",
                f"- **Total Artifacts Extracted:** {total}",
                f"- **Artifact Categories:** {len(counts)}",
                f"- **Cross-Source Activity Bursts:** {len(bursts)}",
                f"- **Inactivity Gaps (>6h):** {len(gaps)}",
                "",
                "## Top Artifact Types",
            ]
            for k, v in list(counts.items())[:10]:
                lines.append(f"- **{k}:** {v}")
            lines.append("")
            lines.append("## Top Communicators / Actors")
            if top_actors:
                for item in top_actors:
                    lines.append(f"- `{item['actor']}` ({item['count']} events)")
            else:
                lines.append("- None identified")
            narrative = "\n".join(lines)

        out_hash = _sha256_text(narrative)
        self._log_ai_custody("AI_CASE_SUMMARY", model_used, mode, prompt_hash, out_hash, [])

        summary_obj = {
            "mode": mode,
            "model": model_used,
            "prompt_sha256": prompt_hash,
            "output_sha256": out_hash,
            "secrets_redacted": redacted,
            "artifact_counts": counts,
            "narrative": narrative,
        }

        json_path = os.path.join(output_dir, "ai_summary.json")
        md_path = os.path.join(output_dir, "ai_summary.md")
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(summary_obj, fh, indent=2, sort_keys=True)
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write(narrative + "\n")

        summary_obj["json_path"] = json_path
        summary_obj["md_path"] = md_path
        return summary_obj
