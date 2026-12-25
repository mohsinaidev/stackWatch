from __future__ import annotations

import os
import signal
import threading
import time
from pathlib import Path

from config.settings import load_dotenv_file
from src.accounts.services.enrollment import listener_bind
from src.monitoring.supervisor import LockAcquisitionError

_env = {**load_dotenv_file(Path(".env")), **os.environ}

bind = listener_bind(_env)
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
    # A graceful rebind starts the replacement before the old worker releases its lock.
    deadline = time.monotonic() + graceful_timeout + 5
    while True:
        try:
            sup.start()
            break
        except LockAcquisitionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def when_ready(server):
    if _env.get("ENROLLMENT_AUTO_CLOSE", "false").strip().lower() not in {"true", "1", "yes", "on"}:
        return

    def watch_listener():
        previous = server.cfg.bind[0]
        while True:
            time.sleep(1)
            desired = listener_bind(_env)
            if desired != previous:
                previous = desired
                server.log.info("Enrollment policy changed; reloading the local listener.")
                os.kill(os.getpid(), signal.SIGHUP)

    threading.Thread(target=watch_listener, name="stackwatch-listener", daemon=True).start()


def worker_exit(server, worker):
    app = worker.wsgi
    if app is None:
        return
    sup = app.extensions["stackwatch"]["supervisor"]
    sup.stop()
