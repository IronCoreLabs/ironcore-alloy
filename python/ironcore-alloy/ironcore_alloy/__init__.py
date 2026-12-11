# SPDX-FileCopyrightText: 2023 IronCore Labs <info@ironcorelabs.com>
#
# SPDX-License-Identifier: AGPL-3.0-only

from .ironcore_alloy import *
from .ironcore_alloy import Standalone


def _enter(self: Standalone) -> Standalone:
    return self


def _exit(self: Standalone, exc_type, exc_value, traceback) -> None:
    self.close()


Standalone.__enter__ = _enter  # type: ignore[attr-defined]
Standalone.__exit__ = _exit  # type: ignore[attr-defined]