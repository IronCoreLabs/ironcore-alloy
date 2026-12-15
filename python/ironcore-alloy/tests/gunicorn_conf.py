import os
from pathlib import Path

WORKER_READY_DIR_VAR = "ALLOY_TEST_WORKER_READY_DIR"


def post_worker_init(worker):
    """By now the worker has replaced the handlers inherited from the arbiter, which keep a SIGTERM from stopping it."""
    Path(os.environ[WORKER_READY_DIR_VAR], str(worker.pid)).touch()
