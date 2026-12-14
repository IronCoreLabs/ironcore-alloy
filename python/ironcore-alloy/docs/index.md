# Home

This is documentation for the Python API surface. For higher level documentation visit [docs.ironcorelabs.com](https://docs.ironcorelabs.com).

## Installation

```toml title="pyproject.toml"
# PEP 621 dependencies declaration
# adapt to your dependencies manager
[project]
dependencies = [
    "ironcore-alloy"
]
```

## Standalone

`Standalone` takes a `SubscriptionConfiguration` holding your access key, your secret key and a writable cache directory. See [Subscription](https://github.com/IronCoreLabs/ironcore-alloy/blob/main/README.md#subscription) to see where to get the keys. `SaasShield` takes no subscription configuration.

```python
import asyncio
import os
from ironcore_alloy import Standalone, StandaloneConfiguration, SubscriptionConfiguration

config = StandaloneConfiguration(standard_secrets, deterministic_secrets, vector_secrets)
subscription = SubscriptionConfiguration(
    os.environ["ICL_ACCESS_KEY"], os.environ["ICL_SECRET_KEY"], "/var/cache/my-app"
)
with Standalone(config, subscription) as sdk:
    encrypted = asyncio.run(sdk.vector().encrypt(plaintext_vector, metadata))
```

Leaving the `with` block calls `sdk.close()`, which reports usage not yet reported and stops the background check-in. It raises `AlloyError.SubscriptionError` if the usage could not be delivered. A process that keeps one `Standalone` for its whole life registers the call instead:

```python
import atexit

sdk = Standalone(config, subscription)
atexit.register(sdk.close)
```

`await sdk.flush_usage()` reports usage and keeps the check-in running.

Closing is final: vector operations on the SDK's clients raise `AlloyError.SubscriptionError` afterwards. A `Standalone` nothing references is closed when it is collected, so keep it referenced for as long as its clients are in use.

Vector encryption, decryption and query generation raise `AlloyError.SubscriptionRefused` when the subscription does not allow them. [Subscription](https://github.com/IronCoreLabs/ironcore-alloy/blob/main/README.md#subscription) says when, and what counts as usage.
