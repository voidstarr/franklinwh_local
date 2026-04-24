"""franklinwh_local — direct-TCP client for the FranklinWH aGate gateway.

Reverse-engineered from the official Android app
``com.Franklinwh.FamilyEnergy`` (Flutter / Dart 3.11.1 AOT). Talks to
the gateway's built-in Wi-Fi access point at ``10.100.1.1:9000``, no
cloud account required.

The wire format and obfuscation transform have been verified against
a real packet capture; see ``README.md`` for status and protocol
notes.
"""

from .commands import (
    BY_NAME,
    BY_REQ_CODE,
    COMMUNICATION_CMDS,
    CmdSpec,
    CommunicationCmd,
)
from .crc import crc16_modbus, crc32, crc32_hex
from .encryption import (
    brute_force_secret,
    decrypt_payload,
    decrypt_with_secret,
    derive_secret_key_int,
    encrypt_payload,
)
from .frame import (
    DEFAULT_EQUIP_NO,
    DEFAULT_HOST,
    DEFAULT_PORT,
    HEADER_RE,
    CommunicationObject,
    build_request,
    parse_response,
)
from .client import LocalClient

__all__ = [
    "BY_NAME",
    "BY_REQ_CODE",
    "COMMUNICATION_CMDS",
    "CmdSpec",
    "CommunicationCmd",
    "CommunicationObject",
    "DEFAULT_EQUIP_NO",
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "HEADER_RE",
    "LocalClient",
    "brute_force_secret",
    "build_request",
    "crc16_modbus",
    "crc32",
    "crc32_hex",
    "decrypt_payload",
    "decrypt_with_secret",
    "derive_secret_key_int",
    "encrypt_payload",
    "parse_response",
]

__version__ = "0.2.0a0"
