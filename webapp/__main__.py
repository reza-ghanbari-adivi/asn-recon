"""Run the local ASN Recon dashboard: ``python -m webapp``."""

from __future__ import annotations

import argparse
import os

from . import ROOT, create_app


def _load_dotenv() -> None:
    """Load .env from the project root if python-dotenv is installed."""
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return
    try:
        from dotenv import load_dotenv
    except ImportError:  # pragma: no cover - optional convenience
        return
    load_dotenv(env_file, override=False)


def main(argv=None) -> None:
    _load_dotenv()
    parser = argparse.ArgumentParser(
        description="Run the ASN Recon local web dashboard (127.0.0.1 by default).",
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind address (default: 127.0.0.1, local machine only)")
    parser.add_argument("--port", type=int,
                        default=int(os.getenv("ASN_RECON_WEB_PORT", "5000")),
                        help="TCP port (default: 5000, or ASN_RECON_WEB_PORT)")
    parser.add_argument("--debug", action="store_true", help="Enable Flask debug mode")
    args = parser.parse_args(argv)

    app = create_app()
    print(f"[+] ASN Recon dashboard: http://{args.host}:{args.port}/")
    if args.host in ("0.0.0.0", "::"):
        print(f"[+] Bound to all interfaces: open http://localhost:{args.port}/ from Windows,")
        print(f"    or http://<WSL-IP>:{args.port}/ (for example http://172.19.12.249:{args.port}/).")
        print("[+] Anyone who can reach this port can open the login page; use only on a trusted network.")
    print("[+] The first account registered becomes the administrator.")
    print("[+] Press Ctrl+C to stop.")
    app.run(host=args.host, port=args.port, debug=args.debug, use_reloader=False)


if __name__ == "__main__":
    main()
