from __future__ import annotations

import os
from pathlib import Path

from config.settings import load_dotenv_file

_env = {**load_dotenv_file(Path(".env")), **os.environ}

bind = f"{_env.get('BIND_HOST', '0.0.0.0')}:{_env.get('PORT', '8443')}"
workers = 1
worker_class = "gthread"
threads = 4
timeout = 60
graceful_timeout = 20

_cert = _env.get("TLS_CERT_FILE", "").strip()
_key = _env.get("TLS_KEY_FILE", "").strip()
if _cert and _key and Path(_cert).is_file() and Path(_key).is_file():
    certfile = _cert
    keyfile = _key


def post_worker_init(worker):
    app = worker.wsgi
    sup = app.extensions["stackwatch"]["supervisor"]
    sup.start()


def worker_exit(server, worker):
    app = worker.wsgi
    if app is None:
        return
    sup = app.extensions["stackwatch"]["supervisor"]
    sup.stop()
