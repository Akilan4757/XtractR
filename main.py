#!/usr/bin/env python3
import argparse
import sys
import os
import logging
from core.database import CaseDatabase
from core.crypto import IdentityManager
from core.ingest import get_vfs
from core.baseline import create_baseline
from core.plugin_engine import PluginEngine
from core.timeline import TimelineEngine
from core.correlation import CorrelationEngine
from core.reporting import generate_report
from core.ioc_exporter import export_iocs
from core.redactor import ReportRedactor
from core.local_ai import ForensicAnalyst, OllamaLocalClient
from core.attack_navigator import export_attack_layer
from core.asset_manager import inspect_environment
from core.job_queue import JobQueueManager
from core.mcp_server import XtractRMCPServer

from core.export import ExportManager
from core.environment import log_environment
from core.integrity import canonical_json

# Setup Logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("xtractr")

def main():
    parser = argparse.ArgumentParser(description="XtractR Forensic Core")
    subparsers = parser.add_subparsers(dest="command")

    # init
    cmd_init = subparsers.add_parser("init", help="Initialize a new case")
    cmd_init.add_argument("--case-id", required=True)
    cmd_init.add_argument("--output", required=True, help="Case Directory")
    cmd_init.add_argument("--investigator-name", required=True, help="Name of the investigating officer (mandatory)")

    # ingest
    cmd_ingest = subparsers.add_parser("ingest", help="Ingest evidence source")
    cmd_ingest.add_argument("--case-dir", required=True)
    cmd_ingest.add_argument("--source", required=True, help="Input file/dir")

    # scan (baseline)
    cmd_scan = subparsers.add_parser("scan", help="Create integrity baseline")
    cmd_scan.add_argument("--case-dir", required=True)

    # plugins
    cmd_plugins = subparsers.add_parser("run-plugins", help="Execute plugins")
    cmd_plugins.add_argument("--case-dir", required=True)

    # processing
    cmd_proc = subparsers.add_parser("process", help="Run Timeline & Correlation")
    cmd_proc.add_argument("--case-dir", required=True)
    
    # report
    cmd_report = subparsers.add_parser("report", help="Generate Report & Certs")
    cmd_report.add_argument("--case-dir", required=True)
    cmd_report.add_argument("--redact", action="store_true", help="Redact detected secrets/tokens from generated HTML report")

    # search (FTS5 full-text search)
    cmd_search = subparsers.add_parser("search", help="Full-text search across derived artifacts")
    cmd_search.add_argument("--case-dir", required=True)
    cmd_search.add_argument("--query", default="", help="Search terms")
    cmd_search.add_argument("--type", dest="artifact_type", default=None, help="Filter by artifact_type")
    cmd_search.add_argument("--actor", default=None, help="Filter by actor")
    cmd_search.add_argument("--limit", type=int, default=50)

    # export-iocs (STIX 2.1 + CSV)
    cmd_iocs = subparsers.add_parser("export-iocs", help="Export STIX 2.1 JSON and CSV IOCs")
    cmd_iocs.add_argument("--case-dir", required=True)

    # correlate-window (Cross-source time-range pivot)
    cmd_cw = subparsers.add_parser("correlate-window", help="Correlate artifacts around a timestamp")
    cmd_cw.add_argument("--case-dir", required=True)
    cmd_cw.add_argument("--timestamp-ms", type=int, required=True, help="Center Unix epoch timestamp (ms)")
    cmd_cw.add_argument("--minutes", type=int, default=15, help="Window radius in minutes")

    # ai-status (Check local Ollama readiness — no case or passphrase needed)
    subparsers.add_parser("ai-status", help="Check local air-gapped Ollama AI availability")

    # index-vectors (Optional semantic embeddings stored in case.db)
    cmd_idx = subparsers.add_parser("index-vectors", help="Build semantic embeddings using local Ollama")
    cmd_idx.add_argument("--case-dir", required=True)
    cmd_idx.add_argument("--limit", type=int, default=2000)

    # ask (Hybrid FTS5 + semantic + citation-verified local AI Q&A)
    cmd_ask = subparsers.add_parser("ask", help="Query case evidence with citation-locked local AI (or --no-ai)")
    cmd_ask.add_argument("--case-dir", required=True)
    cmd_ask.add_argument("--query", required=True)
    cmd_ask.add_argument("--limit", type=int, default=18)
    cmd_ask.add_argument("--no-ai", action="store_true", help="Force deterministic offline retrieval without LLM")

    # summarize (Executive forensic triage summary — works with or without Ollama)
    cmd_sum = subparsers.add_parser("summarize", help="Generate executive forensic triage summary")
    cmd_sum.add_argument("--case-dir", required=True)
    cmd_sum.add_argument("--no-ai", action="store_true", help="Force deterministic summary without LLM")

    # export-attack (MITRE ATT&CK Navigator v4.5 layer)
    cmd_atk = subparsers.add_parser("export-attack", help="Export MITRE ATT&CK Navigator JSON layer")
    cmd_atk.add_argument("--case-dir", required=True)
    cmd_atk.add_argument("--domain", default="enterprise-attack", choices=["enterprise-attack", "mobile-attack"])

    # assets-status (Inspect optional binaries/packages — no case or passphrase needed)
    subparsers.add_parser("assets-status", help="Inspect optional forensic binaries, packages, and rules")

    # jobs-status (Cross-platform SQLite job queue status)
    cmd_jobs = subparsers.add_parser("jobs-status", help="Show background job queue status for a case")
    cmd_jobs.add_argument("--case-dir", required=True)
    cmd_jobs.add_argument("--batch-id", default=None)

    # mcp-serve (Stdio JSON-RPC 2.0 MCP server)
    cmd_mcp = subparsers.add_parser("mcp-serve", help="Run read-only XtractR MCP server over stdio")
    cmd_mcp.add_argument("--case-dir", required=True)
    
    # export
    cmd_export = subparsers.add_parser("export", help="Create Export Bundle")
    cmd_export.add_argument("--case-dir", required=True)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == "ai-status":
        import json as _json
        print(_json.dumps(OllamaLocalClient().status(), indent=2, sort_keys=True))
        return

    if args.command == "assets-status":
        import json as _json
        print(_json.dumps(inspect_environment(), indent=2, sort_keys=True))
        return

    # Resolve passphrase safely
    import getpass
    passphrase = os.environ.get("XTRACTR_PASSPHRASE")
    if not passphrase:
        try:
            passphrase = getpass.getpass("Enter Case Passphrase: ")
        except Exception:
            logger.error("Passphrase not provided in non-interactive environment (set XTRACTR_PASSPHRASE)")
            sys.exit(1)
    passphrase_bytes = passphrase.encode("utf-8") if passphrase else None

    # Common Init
    if args.command == "init":
        if os.path.exists(args.output):
            logger.error("Output directory already exists")
            sys.exit(1)
        os.makedirs(args.output)
        
        # Identity
        id_mgr = IdentityManager(os.path.join(args.output, "keys"))
        id_mgr.load_or_generate_keys(passphrase_bytes)
        
        # DB
        db = CaseDatabase(os.path.join(args.output, "case.db"))
        db.set_metadata("case_id", args.case_id)
        db.set_metadata("investigator_name", args.investigator_name)
        db.log_event("CASE_INIT", f"Initialized Case {args.case_id} by {args.investigator_name}", actor="USER")

        # Measured Boot: Log tool environment hash
        log_environment(db)

        db.close()
        logger.info(f"Case {args.case_id} initialized at {args.output} (Investigator: {args.investigator_name})")
        return

    # Load Context for other commands
    if not os.path.exists(args.case_dir):
        logger.error("Case directory not found")
        sys.exit(1)
        
    db_path = os.path.join(args.case_dir, "case.db")
    db = CaseDatabase(db_path)
    id_mgr = IdentityManager(os.path.join(args.case_dir, "keys"))
    if not id_mgr.load_or_generate_keys(passphrase_bytes):
        logger.error("Identity keys missing/corrupt or wrong passphrase")
        sys.exit(1)

    try:
        if args.command == "ingest":
            # Just verify source exists and log it
            if not os.path.exists(args.source):
                logger.error("Source not found")
                sys.exit(1)
            
            db.set_metadata("source_path", os.path.abspath(args.source))
            db.log_event("EVIDENCE_ACQUIRED", f"Source: {args.source}")
            logger.info("Evidence Linked.")

        elif args.command == "scan":
            src = db.get_metadata("source_path")
            if not src:
                logger.error("No evidence linked. Run ingest first.")
                sys.exit(1)
                
            vfs = get_vfs(src)
            create_baseline(vfs, db)

        elif args.command == "run-plugins":
            src = db.get_metadata("source_path")
            if not src: sys.exit(1)
            vfs = get_vfs(src)
            
            plugin_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")
            engine = PluginEngine(plugin_dir, db)
            engine.run_all(vfs)

        elif args.command == "process":
            # Timeline
            tl_engine = TimelineEngine(db, args.case_dir)
            tl_engine.build_timeline()
            
            # Correlation
            corr_engine = CorrelationEngine(db)
            results = corr_engine.run_correlations()
            
            # Persist correlation results
            corr_path = os.path.join(args.case_dir, "correlation.json")
            with open(corr_path, "wb") as f:
                f.write(canonical_json(results))
            
            db.log_event("PROCESSING_COMPLETE", "Timeline and Correlation finished")

        elif args.command == "report":
            # HTML Report
            report_path = generate_report(db, args.case_dir)
            if args.redact and report_path and os.path.isfile(report_path):
                with open(report_path, "r", encoding="utf-8", errors="replace") as rf:
                    raw_html = rf.read()
                redactor = ReportRedactor()
                safe_html, count = redactor.redact_text(raw_html)
                if count > 0:
                    with open(report_path, "w", encoding="utf-8") as rf:
                        rf.write(safe_html)
                    logger.info(f"Redacted {count} secret pattern(s) from report.")
            db.record_report_generated()
            db.log_event("REPORT_GENERATED", "HTML Report created")

        elif args.command == "search":
            import json as _json
            matches = db.search_artifacts(
                query=args.query,
                artifact_type=args.artifact_type,
                actor=args.actor,
                limit=args.limit,
            )
            print(_json.dumps(matches, indent=2, sort_keys=True))

        elif args.command == "export-iocs":
            summary = export_iocs(db, args.case_dir)
            db.log_event("IOCS_EXPORTED", f"Exported {summary['total_iocs']} IOC(s) to STIX 2.1 and CSV")
            logger.info(f"IOCs exported: {summary}")

        elif args.command == "correlate-window":
            import json as _json
            corr_engine = CorrelationEngine(db)
            window_res = corr_engine.correlate_time_window(
                center_ms=args.timestamp_ms,
                window_minutes=args.minutes,
            )
            print(_json.dumps(window_res, indent=2, sort_keys=True))

        elif args.command == "index-vectors":
            import json as _json
            analyst = ForensicAnalyst(db)
            res = analyst.index_embeddings(limit=args.limit)
            print(_json.dumps(res, indent=2, sort_keys=True))

        elif args.command == "ask":
            import json as _json
            analyst = ForensicAnalyst(db)
            ans = analyst.ask(query=args.query, limit=args.limit, use_ai=not args.no_ai)
            print(_json.dumps(ans.to_dict(), indent=2, sort_keys=True))

        elif args.command == "summarize":
            import json as _json
            analyst = ForensicAnalyst(db)
            summary = analyst.summarize_case(args.case_dir, use_ai=not args.no_ai)
            print(_json.dumps(summary, indent=2, sort_keys=True))

        elif args.command == "export-attack":
            import json as _json
            res = export_attack_layer(db, args.case_dir, domain=args.domain)
            db.log_event("ATTACK_LAYER_EXPORTED", f"Exported {res['techniques_mapped']} techniques ({args.domain})")
            print(_json.dumps(res, indent=2, sort_keys=True))

        elif args.command == "jobs-status":
            import json as _json
            jq = JobQueueManager(db_path)
            print(_json.dumps(jq.get_batch_summary(batch_id=args.batch_id), indent=2, sort_keys=True))

        elif args.command == "mcp-serve":
            XtractRMCPServer(db, args.case_dir).serve_stdio()

        elif args.command == "export":
            exporter = ExportManager(db, id_mgr, args.case_dir)
            path = exporter.create_bundle()
            # NOTE: Do NOT call db.log_event() after create_bundle() — any custody
            # event written after the seal is computed corrupts the sealed log_root.
            logger.info(f"Export Bundle Ready: {path}")

    except Exception as e:
        import traceback
        traceback.print_exc()
        from core.failure_taxonomy import classify_exception, fail_hard
        code = classify_exception(e)
        fail_hard(code, str(e))
    finally:
        db.close()

if __name__ == "__main__":
    main()
