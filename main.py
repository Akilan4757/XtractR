#!/usr/bin/env python3
import argparse
import sys
import os
import logging
from core.database import CaseDatabase
from core.crypto import IdentityManager
from core.ingest import get_vfs
from core.baseline import create_baseline
from core.plugin_engine import PluginEngine, PLUGIN_PROFILES, load_profile_file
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

    # list-plugins (Instant discovery — no case or passphrase needed)
    cmd_lp = subparsers.add_parser("list-plugins", help="List available forensic plugins by platform/category/tag")
    cmd_lp.add_argument("--platform", action="append", default=None, help="Filter by platform (e.g., mobile, windows, cloud)")
    cmd_lp.add_argument("--category", action="append", default=None, help="Filter by category (e.g., messaging, browser)")
    cmd_lp.add_argument("--tag", action="append", default=None, help="Filter by tag (e.g., sqlite, evtx, comms)")
    cmd_lp.add_argument("--fast-only", action="store_true", help="Show only fast plugins")
    cmd_lp.add_argument("--json", dest="as_json", action="store_true", help="Output as JSON")

    # list-profiles (Curated extraction presets — no case or passphrase needed)
    cmd_lprof = subparsers.add_parser("list-profiles", help="List built-in plugin execution profiles")
    cmd_lprof.add_argument("--json", dest="as_json", action="store_true", help="Output as JSON")

    # plugins
    cmd_plugins = subparsers.add_parser("run-plugins", help="Execute all or selected forensic plugins")
    cmd_plugins.add_argument("--case-dir", required=True)
    cmd_plugins.add_argument("--platform", action="append", default=None, help="Platform filter (comma-separated or repeatable)")
    cmd_plugins.add_argument("--category", action="append", default=None, help="Category filter (comma-separated or repeatable)")
    cmd_plugins.add_argument("--tag", action="append", default=None, help="Tag filter (comma-separated or repeatable)")
    cmd_plugins.add_argument("--plugin", "--only", dest="plugins", action="append", default=None, help="Run only specific plugin ID(s)/name(s), e.g. sms,chrome")
    cmd_plugins.add_argument("--exclude", "--skip", dest="exclude", action="append", default=None, help="Exclude specific plugin ID(s)/name(s), e.g. yara,mvt")
    cmd_plugins.add_argument("--exclude-category", dest="exclude_categories", action="append", default=None, help="Exclude plugin category(s)")
    cmd_plugins.add_argument("--profile", default=None, help="Use a built-in profile (see list-profiles)")
    cmd_plugins.add_argument("--profile-file", default=None, help="Path to a custom JSON profile file")
    cmd_plugins.add_argument("--fast-only", action="store_true", help="Run only fast plugins")
    cmd_plugins.add_argument("--auto", action="store_true", help="Auto-select only plugins matching files in the evidence")
    cmd_plugins.add_argument("--dry-run", action="store_true", help="Show execution plan without running plugins")
    cmd_plugins.add_argument("--interactive", action="store_true", help="Interactively choose platforms/plugins from a terminal menu")
    cmd_plugins.add_argument("--non-strict", action="store_true", help="Warn instead of failing on unknown plugin names")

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

    # CASE/UCO interoperability adapter from the active core DB.
    cmd_uco = subparsers.add_parser("export-case-uco", help="Export core case artifacts as CASE/UCO JSON-LD")
    cmd_uco.add_argument("--case-dir", required=True)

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

    if args.command == "list-plugins":
        import json as _json
        plugin_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")
        engine = PluginEngine(plugin_dir, db=None)
        rows = engine.list_plugins(
            platforms=args.platform,
            categories=args.category,
            tags=args.tag,
            fast_only=args.fast_only,
        )
        if args.as_json:
            print(_json.dumps(rows, indent=2, sort_keys=True))
        else:
            if not rows:
                print("No plugins match the selected filters.")
            else:
                print(f"{'ID':<17} {'PLATFORM(S)':<28} {'CATEGORY':<12} {'COST':<7} NAME")
                print("-" * 92)
                for r in rows:
                    plats = ",".join(r["platforms"])
                    if len(plats) > 26:
                        plats = plats[:23] + "..."
                    print(f"{r['id']:<17} {plats:<28} {r['category']:<12} {r['cost']:<7} {r['name']} (v{r['version']})")
                print(f"\nTotal: {len(rows)} plugin(s). Tip: run 'python main.py run-plugins --case-dir <dir> --plugin sms,chrome'")
        return

    if args.command == "list-profiles":
        import json as _json
        if args.as_json:
            print(_json.dumps(PLUGIN_PROFILES, indent=2, sort_keys=True))
        else:
            print(f"{'PROFILE':<18} DESCRIPTION")
            print("-" * 86)
            for pname in sorted(PLUGIN_PROFILES.keys()):
                desc = PLUGIN_PROFILES[pname].get("description", "")
                print(f"{pname:<18} {desc}")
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

            profile_data = load_profile_file(args.profile_file) if args.profile_file else None
            sel_platforms = args.platform
            sel_plugins = args.plugins

            if args.interactive:
                tax = engine.get_available_taxonomy()
                print("\n=== XtractR Interactive Plugin Selector ===")
                print("Platforms:")
                for idx, pl in enumerate(tax["platforms"], start=1):
                    print(f"  [{idx}] {pl}")
                print("  [0] Choose individual plugins instead")
                print("  [Enter] Run all plugins")
                choice = input("\nSelect platform number(s) comma-separated: ").strip()
                if choice == "0":
                    items = engine.list_plugins()
                    print("\nAvailable Plugins:")
                    for idx, item in enumerate(items, start=1):
                        print(f"  [{idx:>2}] {item['id']:<16} {item['name']} ({','.join(item['platforms'])})")
                    p_choice = input("\nSelect plugin number(s) or IDs comma-separated: ").strip()
                    if p_choice:
                        chosen = []
                        for tok in p_choice.split(","):
                            tok = tok.strip()
                            if tok.isdigit() and 1 <= int(tok) <= len(items):
                                chosen.append(items[int(tok) - 1]["id"])
                            elif tok:
                                chosen.append(tok)
                        sel_plugins = chosen
                elif choice:
                    chosen_plats = []
                    for tok in choice.split(","):
                        tok = tok.strip()
                        if tok.isdigit() and 1 <= int(tok) <= len(tax["platforms"]):
                            chosen_plats.append(tax["platforms"][int(tok) - 1])
                        elif tok:
                            chosen_plats.append(tok)
                    sel_platforms = chosen_plats

            auto_ids = engine.recommend_plugins(vfs) if args.auto else None
            plan = engine.resolve_plugins(
                platforms=sel_platforms,
                categories=args.category,
                tags=args.tag,
                include=sel_plugins,
                exclude=args.exclude,
                exclude_categories=args.exclude_categories,
                profile=args.profile,
                profile_data=profile_data,
                fast_only=args.fast_only,
                auto_ids=auto_ids,
                strict=not args.non_strict,
            )

            if args.dry_run:
                print(f"[DRY-RUN] {len(plan)} plugin(s) selected:")
                for p in plan:
                    print(f"  - [{p.ID:<15}] {p.NAME} ({','.join(p.PLATFORMS)} | {p.CATEGORY} | {p.COST})")
                return

            engine.run_filtered(
                vfs,
                platforms=sel_platforms,
                categories=args.category,
                tags=args.tag,
                include=sel_plugins,
                exclude=args.exclude,
                exclude_categories=args.exclude_categories,
                profile=args.profile,
                profile_data=profile_data,
                fast_only=args.fast_only,
                auto_detect=args.auto,
                strict=not args.non_strict,
            )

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

        elif args.command == "export-case-uco":
            from core.case_uco import export_case_uco
            path = export_case_uco(db, args.case_dir)
            db.log_event("CASE_UCO_EXPORTED", f"CASE/UCO JSON-LD written: {os.path.basename(path)}")
            print(path)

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
