"""
Unit tests for XtractR's air-gapped Local AI Analyst Layer.
Verifies loopback enforcement, citation verification, secret redaction,
hybrid vector ranking, deterministic offline fallback, and custody logging.
"""
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock

from core.database import CaseDatabase
from core.local_ai import (
    DEFAULT_EMBED_MODEL,
    DEFAULT_LLM_MODEL,
    ForensicAnalyst,
    OllamaLocalClient,
    _cosine_similarity,
    _ensure_local_url,
    extract_and_verify_citations,
)


def _seed_row(db: CaseDatabase, art_type: str, actor: str, ts_ms: int, details: dict) -> int:
    cur = db._conn.execute(
        """
        INSERT INTO derived_artifacts
        (execution_id, artifact_type, source_path, output_path, sha256, plugin_name,
         plugin_version, timestamp_utc, details, actor)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("exec_ai", art_type, "mmssms.db", "", "b" * 64, "sms", "1.0", ts_ms, json.dumps(details), actor),
    )
    db._conn.commit()
    return int(cur.lastrowid)


class TestLocalAI(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = CaseDatabase(os.path.join(self.tmpdir.name, "case.db"))
        self.db.set_metadata("case_id", "CASE_LOCAL_AI")

    def tearDown(self):
        self.db.close()
        self.tmpdir.cleanup()

    def test_defaults_and_airgap_guard(self):
        self.assertEqual(DEFAULT_LLM_MODEL, "qwen2.5:7b-instruct-q4_K_M")
        self.assertEqual(DEFAULT_EMBED_MODEL, "nomic-embed-text")
        self.assertEqual(_ensure_local_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434")
        with self.assertRaises(ValueError):
            _ensure_local_url("https://api.openai.com/v1")
        # Explicit opt-in still permitted when user insists
        self.assertEqual(_ensure_local_url("https://internal.lab:11434", allow_remote=True), "https://internal.lab:11434")

    def test_citation_verification(self):
        verified, unverified = extract_and_verify_citations(
            "Found message [ID:1] and call [ID:2], also fabricated [ID:999].",
            valid_ids={1, 2, 3},
        )
        self.assertEqual(verified, [1, 2])
        self.assertEqual(unverified, [999])

    def test_ask_deterministic_offline_fallback(self):
        rid = _seed_row(self.db, "SMS", "+15551112222", 1700000000000, {"body": "wire transfer tomorrow"})
        analyst = ForensicAnalyst(self.db)
        ans = analyst.ask("wire transfer", use_ai=False)
        self.assertEqual(ans.mode, "deterministic_fallback")
        self.assertEqual(ans.model, "none")
        self.assertIn(rid, ans.verified_citations)
        self.assertEqual(ans.unverified_citations, [])

        # Confirm custody event recorded
        row = self.db._conn.execute(
            "SELECT action FROM custody_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["action"], "AI_ANALYSIS_RUN")

    def test_ask_with_mocked_ollama_redacts_secrets_and_flags_hallucination(self):
        fake_key = "AKIA" + "0123456789ABCDEF"
        rid = _seed_row(self.db, "SECRET_EXPOSURE", "DEVICE", 1700000000000, {"raw": f"key={fake_key}"})

        mock_client = MagicMock(spec=OllamaLocalClient)
        mock_client.model = DEFAULT_LLM_MODEL
        mock_client.embed_model = DEFAULT_EMBED_MODEL
        mock_client.generate.return_value = f"Leaked credential detected [ID:{rid}]. Fake claim [ID:9999]."

        analyst = ForensicAnalyst(self.db, client=mock_client)
        ans = analyst.ask("key", use_ai=True)

        # Prompt must NEVER contain the raw AWS key
        sent_user_prompt = mock_client.generate.call_args[0][1]
        self.assertNotIn(fake_key, sent_user_prompt)
        self.assertGreaterEqual(ans.secrets_redacted, 1)

        # Citation verification must separate valid vs hallucinated IDs
        self.assertEqual(ans.mode, "ollama")
        self.assertEqual(ans.verified_citations, [rid])
        self.assertEqual(ans.unverified_citations, [9999])
        self.assertIn("VERIFICATION WARNING", ans.answer)

    def test_hybrid_embeddings_and_offline_summary(self):
        id1 = _seed_row(self.db, "SMS", "+15550001111", 1700000000000, {"body": "hide the ledger"})
        id2 = _seed_row(self.db, "SMS", "+15550002222", 1700000060000, {"body": "buy groceries"})

        mock_client = MagicMock(spec=OllamaLocalClient)
        mock_client.model = DEFAULT_LLM_MODEL
        mock_client.embed_model = DEFAULT_EMBED_MODEL
        # Map text deterministically to orthogonal vectors
        mock_client.embed.side_effect = lambda txt: [1.0, 0.0] if "ledger" in txt or "conceal" in txt else [0.0, 1.0]

        analyst = ForensicAnalyst(self.db, client=mock_client)
        idx_res = analyst.index_embeddings()
        self.assertEqual(idx_res["indexed"], 2)

        # Query uses synonym "conceal" (no FTS keyword match, vector match finds id1!)
        hits = analyst.hybrid_retrieve("conceal", limit=2, use_embeddings=True)
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0]["id"], id1)
        self.assertAlmostEqual(_cosine_similarity([1.0, 0.0], [1.0, 0.0]), 1.0)

        # Offline executive summary writes JSON + Markdown and logs custody
        summary = analyst.summarize_case(self.tmpdir.name, use_ai=False)
        self.assertEqual(summary["mode"], "deterministic_fallback")
        self.assertTrue(os.path.isfile(summary["json_path"]))
        self.assertTrue(os.path.isfile(summary["md_path"]))
        self.assertNotEqual(id1, id2)


if __name__ == "__main__":
    unittest.main()
