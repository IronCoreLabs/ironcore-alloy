# ironcore_alloy

[![PyPI - Version](https://img.shields.io/pypi/v/ironcore-alloy.svg)](https://pypi.org/project/ironcore-alloy)
[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/ironcore-alloy.svg)](https://pypi.org/project/ironcore-alloy)

Python bindings to the IronCore Labs Alloy SDK. Python API documentation is available [here](https://ironcore-alloy.readthedocs.io). General documentation of the various products and broader information about how to use the SDK is available [here](https://docs.ironcorelabs.com).

- [Installation](#installation)
- [Usage](#usage)
- [License](#license)

## Installation

```console
pip install ironcore-alloy
```

## Usage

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

## Local

Run `cargo run --example mock-console -- hatch test --all` to run the full test matrix against `mock-console`, a stand-in for the IronCore subscription console. If there have been changes to `pyproject.toml` since you were last running things, run `hatch env prune` from within `python/ironcore-alloy` to make sure any future commands fetch the correct environment.

## License

`ironcore-alloy` is licensed under the [GNU Affero General Public License](https://github.com/IronCoreLabs/ironcore-alloy/blob/main/LICENSE). We also offer commercial licenses - [email](mailto:info@ironcorelabs.com) for more information or check pricing on our [website](https://ironcorelabs.com/).
