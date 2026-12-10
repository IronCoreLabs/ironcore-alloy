import asyncio
import atexit

from ironcore_alloy import Standalone

from .subscription_helpers import (
    Credentials,
    encrypt_vector,
    standalone_configuration,
    wait_for_activity,
)


def main():
    credentials = Credentials.from_environment()
    sdk = Standalone(standalone_configuration(), credentials.configuration())
    asyncio.run(encrypt_vector(sdk.vector()))
    atexit.register(sdk.close)
    wait_for_activity(
        credentials.access_key, lambda activity: activity.lease_requests == 1
    )


if __name__ == "__main__":
    main()
