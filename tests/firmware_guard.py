"""Skip guards for tests that read the proprietary fw 4.32 streams under firmware/unpacked/.

The streams are never distributed with this repository, so public CI runs without them. A test
module that needs them calls require_firmware() after its imports and before it loads the image.
Modules that import tests.test_phase2_patch inherit its guard. Single tests and classes use the
skip_without_firmware decorator instead.

Set OPENGATE_REQUIRE_FIRMWARE=1 to turn a missing image into an error instead of a skip, so a
local run never passes silently without the firmware.
"""

from __future__ import annotations

import os
import unittest

from opengate.firmware_image import DEFAULT_UNPACKED_DIR, firmware_available

REQUIRE_FIRMWARE_ENV = "OPENGATE_REQUIRE_FIRMWARE"
MISSING_FIRMWARE_REASON = f"fw 4.32 streams not found under {DEFAULT_UNPACKED_DIR}"


def firmware_required() -> bool:
    """Return True when the environment demands the firmware instead of allowing skips."""
    return os.environ.get(REQUIRE_FIRMWARE_ENV) == "1"


def require_firmware() -> None:
    """Skip the importing test module when the firmware is missing, or fail if it is required."""
    if firmware_available():
        return
    if firmware_required():
        raise FileNotFoundError(MISSING_FIRMWARE_REASON)
    raise unittest.SkipTest(MISSING_FIRMWARE_REASON)


skip_without_firmware = unittest.skipUnless(
    firmware_available() or firmware_required(), MISSING_FIRMWARE_REASON
)
