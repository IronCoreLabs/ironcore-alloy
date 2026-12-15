import asyncio
import dataclasses
import os
import signal
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

import pytest

from ironcore_alloy import AlloyError, Standalone

from .gunicorn_conf import WORKER_READY_DIR_VAR
from .subscription_helpers import (
    AccessKey,
    Credentials,
    KeyActivity,
    SecretKey,
    encrypt_vector,
    http_get,
    key_activity,
    standalone_configuration,
    wait_for_activity,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PATIENCE_SECONDS = 10
GUNICORN_WORKERS = 2
FORK_WITH_THREADS_WARNING = "ignore:This process .* is multi-threaded:DeprecationWarning"


def leases(count: int) -> Callable[[KeyActivity], bool]:
    return lambda activity: activity.lease_requests == count


def wait_until(condition: Callable[[], bool], awaited: str) -> None:
    deadline = time.monotonic() + PATIENCE_SECONDS
    while not condition():
        assert time.monotonic() < deadline, (
            f"{awaited} took over {PATIENCE_SECONDS} seconds"
        )
        time.sleep(0.05)


def fork_child(run: Callable[[], None]) -> int:
    """Forks a child that exits 0 once `run` returns and 1 if it raises."""
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            run()
            status = 0
        finally:
            os._exit(status)
    return pid


def kill_and_reap(pid: int) -> None:
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)


def exit_code(pid: int) -> int:
    """Reaps `pid`, killing it first if it is still running after `PATIENCE_SECONDS`."""
    deadline = time.monotonic() + PATIENCE_SECONDS
    while True:
        reaped, status = os.waitpid(pid, os.WNOHANG)
        if reaped == pid:
            return os.waitstatus_to_exitcode(status)
        if time.monotonic() >= deadline:
            kill_and_reap(pid)
            raise AssertionError(
                f"child {pid} was still running after {PATIENCE_SECONDS} seconds"
            )
        time.sleep(0.05)


@dataclasses.dataclass(frozen=True)
class Gunicorn:
    process: subprocess.Popen
    port: int

    def worker_pids(self) -> set[int]:
        """Requests until every worker has answered."""
        url = f"http://127.0.0.1:{self.port}/"
        pids: set[int] = set()
        deadline = time.monotonic() + PATIENCE_SECONDS
        # Concurrent requests leave one for each worker while the other is busy.
        with ThreadPoolExecutor(max_workers=2 * GUNICORN_WORKERS) as pool:
            while len(pids) < GUNICORN_WORKERS:
                assert time.monotonic() < deadline, f"only workers {pids} answered"
                pids.update(
                    pool.map(
                        lambda _: int(http_get(url)), range(2 * GUNICORN_WORKERS)
                    )
                )
        return pids

    def terminate(self) -> int:
        self.process.send_signal(signal.SIGTERM)
        return self.process.wait(timeout=PATIENCE_SECONDS)


@contextmanager
def gunicorn(credentials: Credentials, worker_ready_dir: Path) -> Iterator[Gunicorn]:
    """Serves `tests.wsgi_app` from a preloading arbiter whose workers have all initialized."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "gunicorn",
                "--preload",
                "--workers",
                str(GUNICORN_WORKERS),
                "--worker-class",
                "sync",
                # By default gunicorn creates a control socket in the user's home directory.
                "--no-control-socket",
                # Past this the arbiter kills its workers. Below the wait in `terminate`, that
                # would hide a worker stuck in `close()`.
                "--graceful-timeout",
                str(6 * PATIENCE_SECONDS),
                "--bind",
                f"fd://{listener.fileno()}",
                "--config",
                "tests/gunicorn_conf.py",
                "tests.wsgi_app:app",
            ],
            cwd=PROJECT_ROOT,
            env={
                **os.environ,
                **credentials.environment(),
                WORKER_READY_DIR_VAR: str(worker_ready_dir),
            },
            pass_fds=[listener.fileno()],
            start_new_session=True,
        )
    try:
        wait_until(
            lambda: len(list(worker_ready_dir.iterdir())) == GUNICORN_WORKERS,
            "gunicorn's workers initializing",
        )
        yield Gunicorn(process, port)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        # macOS answers EPERM for a group whose only members are zombies.
        except (ProcessLookupError, PermissionError):
            pass
        process.wait()


@pytest.fixture
def credentials(new_credentials) -> Credentials:
    return new_credentials()


@pytest.fixture
def sdk(credentials) -> Iterator[Standalone]:
    sdk = Standalone(standalone_configuration(), credentials.configuration())
    yield sdk
    sdk.close()


def test_vector_operation_then_close_without_event_loop(sdk, credentials):
    encrypted = asyncio.run(encrypt_vector(sdk.vector()))
    wait_for_activity(credentials.access_key, leases(1))
    sdk.close()
    assert len(encrypted.encrypted_vector) == 2
    assert key_activity(credentials.access_key).lease_requests == 1


@pytest.mark.asyncio
async def test_flush_usage_completes(sdk):
    await asyncio.wait_for(sdk.flush_usage(), PATIENCE_SECONDS)


def test_vector_operation_after_with_block_raises(sdk, credentials):
    with sdk as entered:
        vector_client = entered.vector()
        wait_for_activity(credentials.access_key, leases(1))
    with pytest.raises(AlloyError.SubscriptionError):
        asyncio.run(encrypt_vector(vector_client))


def test_client_of_a_collected_standalone_raises(credentials):
    vector_client = Standalone(
        standalone_configuration(), credentials.configuration()
    ).vector()
    with pytest.raises(AlloyError.SubscriptionError):
        asyncio.run(encrypt_vector(vector_client))


def test_with_block_propagates_exceptions(sdk):
    with pytest.raises(ZeroDivisionError):
        with sdk:
            1 / 0


@pytest.mark.parametrize("access_key", ["missing-prefix", "ak_"])
def test_malformed_access_key_is_invalid_configuration(access_key, credentials):
    malformed = dataclasses.replace(credentials, access_key=AccessKey(access_key))
    with pytest.raises(AlloyError.InvalidConfiguration):
        malformed.configuration()


@pytest.mark.parametrize("secret_key", ["missing-prefix", "sk_c2hvcnQ"])
def test_malformed_secret_key_is_invalid_configuration(secret_key, credentials):
    malformed = dataclasses.replace(credentials, secret_key=SecretKey(secret_key))
    with pytest.raises(AlloyError.InvalidConfiguration):
        malformed.configuration()


@pytest.mark.filterwarnings(FORK_WITH_THREADS_WARNING)
def test_forked_child_checks_in_on_first_vector_operation(sdk, credentials):
    wait_for_activity(credentials.access_key, leases(1))

    def encrypt_then_linger():
        asyncio.run(encrypt_vector(sdk.vector()))
        time.sleep(6 * PATIENCE_SECONDS)

    child = fork_child(encrypt_then_linger)
    try:
        wait_for_activity(credentials.access_key, leases(2))
    finally:
        kill_and_reap(child)


@pytest.mark.filterwarnings(FORK_WITH_THREADS_WARNING)
def test_close_in_forked_child_without_vector_operation_sends_nothing(
    sdk, credentials
):
    wait_for_activity(credentials.access_key, leases(1))
    child = fork_child(sdk.close)
    assert exit_code(child) == 0
    assert key_activity(credentials.access_key).lease_requests == 1


def test_close_registered_with_atexit(credentials):
    exited = subprocess.run(
        [sys.executable, "-m", "tests.close_at_exit"],
        cwd=PROJECT_ROOT,
        env={**os.environ, **credentials.environment()},
        timeout=3 * PATIENCE_SECONDS,
    )
    assert exited.returncode == 0
    assert key_activity(credentials.access_key).lease_requests == 1


def test_gunicorn_preload_workers_each_check_in(credentials, tmp_path):
    with gunicorn(credentials, tmp_path) as server:
        wait_for_activity(credentials.access_key, leases(1))
        assert len(server.worker_pids()) == GUNICORN_WORKERS
        wait_for_activity(credentials.access_key, leases(1 + GUNICORN_WORKERS))
        assert server.terminate() == 0


def test_gunicorn_preload_idle_workers_exit_on_sigterm(credentials, tmp_path):
    with gunicorn(credentials, tmp_path) as server:
        wait_for_activity(credentials.access_key, leases(1))
        assert server.terminate() == 0
    assert key_activity(credentials.access_key).lease_requests == 1
