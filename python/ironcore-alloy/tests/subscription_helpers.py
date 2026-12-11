import json
import os
import secrets
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, NewType

from ironcore_alloy import (
    AlloyMetadata,
    EncryptedVector,
    PlaintextVector,
    RotatableSecret,
    Secret,
    StandaloneConfiguration,
    StandaloneSecret,
    StandaloneVectorClient,
    StandardSecrets,
    SubscriptionConfiguration,
    VectorSecret,
)

AccessKey = NewType("AccessKey", str)
SecretKey = NewType("SecretKey", str)

ACCESS_KEY_VAR = "ALLOY_TEST_ACCESS_KEY"
SECRET_KEY_VAR = "ALLOY_TEST_SECRET_KEY"
CACHE_DIR_VAR = "ALLOY_TEST_CACHE_DIR"


@dataclass(frozen=True)
class Credentials:
    access_key: AccessKey
    secret_key: SecretKey = field(repr=False)
    cache_dir: Path

    @classmethod
    def random(cls, cache_dir: Path) -> "Credentials":
        return cls(
            AccessKey("ak_" + secrets.token_urlsafe(12)),
            SecretKey("sk_" + secrets.token_urlsafe(32)),
            cache_dir,
        )

    @classmethod
    def from_environment(cls) -> "Credentials":
        return cls(
            AccessKey(os.environ[ACCESS_KEY_VAR]),
            SecretKey(os.environ[SECRET_KEY_VAR]),
            Path(os.environ[CACHE_DIR_VAR]),
        )

    def environment(self) -> dict[str, str]:
        """What `from_environment` reads in a subprocess."""
        variables = {}
        variables[ACCESS_KEY_VAR] = str(self.access_key)
        variables[SECRET_KEY_VAR] = str(self.secret_key)
        variables[CACHE_DIR_VAR] = str(self.cache_dir)
        return variables

    def configuration(self) -> SubscriptionConfiguration:
        return SubscriptionConfiguration(
            self.access_key, self.secret_key, str(self.cache_dir)
        )


@dataclass(frozen=True)
class KeyActivity:
    """What the mock console has received from one access key."""

    lease_requests: int
    usage_reports: int


# Loopback servers are unreachable through a proxy taken from the environment.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(url: str) -> bytes:
    with _opener.open(url, timeout=5) as response:
        return response.read()


def key_activity(access_key: AccessKey) -> KeyActivity:
    activity = json.loads(
        http_get(
            f"{os.environ['IRONCORE_ALLOY_DEV_CONSOLE_URL']}/mock/access-keys/{access_key}"
        )
    )
    return KeyActivity(
        lease_requests=activity["lease_requests"],
        usage_reports=activity["usage_reports"],
    )


def wait_for_activity(
    access_key: AccessKey,
    predicate: Callable[[KeyActivity], bool],
    timeout: float = 10,
) -> KeyActivity:
    """Raises `AssertionError` if `predicate` does not hold within `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while True:
        activity = key_activity(access_key)
        if predicate(activity):
            return activity
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{access_key} was still at {activity} after {timeout} seconds"
            )
        time.sleep(0.05)


def standalone_configuration() -> StandaloneConfiguration:
    secret = StandaloneSecret(1, Secret(secrets.token_bytes(32)))
    return StandaloneConfiguration(
        StandardSecrets(1, [secret]),
        {"": RotatableSecret(secret, None)},
        {"": VectorSecret(1.1, RotatableSecret(secret, None))},
    )


async def encrypt_vector(vector_client: StandaloneVectorClient) -> EncryptedVector:
    return await vector_client.encrypt(
        PlaintextVector(
            plaintext_vector=[0.1, -0.2], secret_path="", derivation_path=""
        ),
        AlloyMetadata.new_simple("tenant"),
    )
