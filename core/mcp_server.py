"""
Lightweight Stdio MCP Server (JSON-RPC 2.0) for XtractR.

Zero external MCP SDK dependency — speaks standard MCP JSON-RPC 2.0 over
stdin/stdout so external AI clients or orchestrators can query XtractR's
read-only forensic tools while keeping cryptographic sealing untouched.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Callable, Dict, List

from core.attack_navigator import export_attack_layer
from core.correlation import CorrelationEngine
from core.database import CaseDatabase
from core.ioc_exporter import export_iocs
from core.local_ai import ForensicAnalyst

_PROTOCOL_VERSION = "2024-11-05"

_TOOL_DEFS: List[Dict[str, Any]] = [
    {
        "name": "search_artifacts",
        "description": "Fast FTS5 search over extracted forensic artifacts in case.db.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "artifact_type": {"type": "string"},
                "actor": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "get_artifact_counts",
        "description": "Return grouped artifact counts per category.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "correlate_time_window",
        "description": "Pivot +/- N minutes around a Unix epoch ms timestamp across all sources.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "timestamp_ms": {"type": "integer"},
                "minutes": {"type": "integer", "default": 15},
            },
            "required": ["timestamp_ms"],
        },
    },
    {
        "name": "ask_analyst",
        "description": "Citation-locked hybrid Q&A over case evidence (supports air-gapped offline fallback).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "use_ai": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "default": 18},
            },
            "required": ["query"],
        },
    },
    {
        "name": "export_iocs",
        "description": "Export deduplicated STIX 2.1 JSON and CSV IOC bundles.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "export_attack_layer",
        "description": "Export MITRE ATT&CK Navigator v4.5 JSON layer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "default": "enterprise-attack"},
            },
        },
    },
    {
        "name": "get_report_staleness",
        "description": "Check whether case data changed since the last generated report.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class XtractRMCPServer:
    """Read-only JSON-RPC 2.0 MCP server bound to an open XtractR case."""

    def __init__(self, db: CaseDatabase, case_dir: str) -> None:
        self.db = db
        self.case_dir = case_dir
        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "search_artifacts": self._h_search,
            "get_artifact_counts": lambda _a: self.db.get_artifact_counts(),
            "correlate_time_window": self._h_correlate,
            "ask_analyst": self._h_ask,
            "export_iocs": lambda _a: export_iocs(self.db, self.case_dir),
            "export_attack_layer": self._h_attack,
            "get_report_staleness": lambda _a: self.db.get_report_staleness(),
        }

    def _h_search(self, args: Dict[str, Any]) -> Any:
        return self.db.search_artifacts(
            query=args.get("query"),
            artifact_type=args.get("artifact_type"),
            actor=args.get("actor"),
            limit=int(args.get("limit", 50)),
        )

    def _h_correlate(self, args: Dict[str, Any]) -> Any:
        return CorrelationEngine(self.db).correlate_time_window(
            center_ms=int(args["timestamp_ms"]),
            window_minutes=int(args.get("minutes", 15)),
        )

    def _h_ask(self, args: Dict[str, Any]) -> Any:
        ans = ForensicAnalyst(self.db).ask(
            query=str(args["query"]),
            limit=int(args.get("limit", 18)),
            use_ai=bool(args.get("use_ai", True)),
        )
        return ans.to_dict()

    def _h_attack(self, args: Dict[str, Any]) -> Any:
        return export_attack_layer(self.db, self.case_dir, domain=str(args.get("domain", "enterprise-attack")))

    def handle_request(self, message: Dict[str, Any]) -> Dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request dict; return response or None for notifications."""
        method = message.get("method", "")
        msg_id = message.get("id")
        params = message.get("params") or {}

        if msg_id is None:
            return None  # JSON-RPC notification (no reply)

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": _PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "xtractr-mcp", "version": "1.0.0"},
                },
            }

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": _TOOL_DEFS}}

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            handler = self._handlers.get(name)
            if handler is None:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            try:
                result = handler(args)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self) -> None:
        """Run blocking line-delimited JSON-RPC stdio loop."""
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue
            resp = self.handle_request(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
