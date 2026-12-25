"""
XtractR GUI — Entry Point
Launch: python run_gui.py
"""
import os
import sys

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gui.app import create_app

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="XtractR Forensic Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Port (default: 5000)")
    parser.add_argument("--cases-root", default=None,
                        help="Root directory for cases (default: ~/XtractR-Cases)")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    parser.add_argument("--require-auth", action="store_true",
                        help="Require XTRACTR_GUI_TOKEN even behind a loopback TLS reverse proxy")
    parser.add_argument("--certfile", default=None, help="TLS certificate PEM (required for direct remote bind)")
    parser.add_argument("--keyfile", default=None, help="TLS private key PEM (required for direct remote bind)")

    args = parser.parse_args()

    # Do not accidentally publish an unauthenticated forensic workstation.
    from ipaddress import ip_address
    try:
        remote_bind = not ip_address(args.host).is_loopback
    except ValueError:
        remote_bind = args.host not in ("localhost",)
    if remote_bind and not (args.certfile and args.keyfile):
        parser.error("non-loopback binds require --certfile and --keyfile; use a TLS reverse proxy otherwise")
    if (remote_bind or args.require_auth) and len(os.environ.get("XTRACTR_GUI_TOKEN", "")) < 32:
        parser.error("remote/proxy access requires XTRACTR_GUI_TOKEN (at least 32 random characters)")
    if args.debug and remote_bind:
        parser.error("--debug is forbidden on non-loopback binds")

    app = create_app(cases_root=args.cases_root, require_auth=args.require_auth or remote_bind)

    print(f"""
    ================================================
    |        XtractR Forensic Dashboard            |
    |                                              |
    |   http://{args.host}:{args.port}                   |
    |                                              |
    ================================================
    """)

    ssl_context = (args.certfile, args.keyfile) if remote_bind else None
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True, ssl_context=ssl_context)
