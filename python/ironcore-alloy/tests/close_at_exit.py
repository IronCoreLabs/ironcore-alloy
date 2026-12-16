import asyncio
import atexit

from ironcore_alloy import Standalone

from .subscription_helpers import (
    Credentials,
    encrypt_vectors,
    standalone_configuration,
)

VECTOR_OPERATIONS = 3


def main():
    sdk = Standalone(
        standalone_configuration(), Credentials.from_environment().configuration()
    )
    atexit.register(sdk.close)
    asyncio.run(encrypt_vectors(sdk.vector(), VECTOR_OPERATIONS))


if __name__ == "__main__":
    main()
