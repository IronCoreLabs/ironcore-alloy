"""Runs one vector operation when imported and one for each request."""

import asyncio
import atexit
import os

from ironcore_alloy import Standalone

from .subscription_helpers import (
    Credentials,
    encrypt_vector,
    standalone_configuration,
)

sdk = Standalone(
    standalone_configuration(), Credentials.from_environment().configuration()
)
atexit.register(sdk.close)
asyncio.run(encrypt_vector(sdk.vector()))


def app(environ, start_response):
    asyncio.run(encrypt_vector(sdk.vector()))
    body = str(os.getpid()).encode()
    start_response(
        "200 OK",
        [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))],
    )
    return [body]
