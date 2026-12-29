"""python -m cloudshield: starts the server."""

from __future__ import annotations

import logging
import sys

import uvicorn

from .api.app import create_app
from .settings import Settings


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    settings = Settings()
    app = create_app(settings)
    password = app.state.core.new_password
    if password:
        print(f"\n  First start. Sign in as {settings.admin_username} with password {password}\n  It is shown only once. Change it under Settings.\n", flush=True)
    print(f"  CloudShield: http://{settings.host}:{settings.port}", flush=True)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="warning", server_header=False, timeout_graceful_shutdown=25)


if __name__ == "__main__":
    main()
