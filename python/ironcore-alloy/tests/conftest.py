from typing import Callable

import pytest

from .subscription_helpers import Credentials


@pytest.fixture
def new_credentials(tmp_path_factory) -> Callable[[], Credentials]:
    """Each call returns credentials no other call returned, with a cache directory of their own."""

    def create() -> Credentials:
        return Credentials.random(tmp_path_factory.mktemp("subscription-cache"))

    return create
