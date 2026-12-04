"""Run the registry: python -m innernet2.registry_service [--host 0.0.0.0] [--port 8080]"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

import uvicorn

from .app import create_app
from .config import Settings


def main() -> None:
    parser = argparse.ArgumentParser(description="INNERNET provider registry (IRM-1 draft)")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = Settings.from_env()
    app = create_app(settings)
    if os.getenv("AGENT_EMBEDDED_ENABLED", "false").lower() in ("1", "true", "yes"):
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy"))
        # The installed package may resolve under site-packages; deployment path is explicit.
        sys.path.insert(0, "/app/deploy")
        from agent_route import AgentRoute
        app = AgentRoute(app, settings.origin)
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=settings.trust_proxy,
                forwarded_allow_ips="*" if settings.trust_proxy else None, server_header=False)


if __name__ == "__main__":
    main()
