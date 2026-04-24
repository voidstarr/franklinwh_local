"""CRC implementations used by the FranklinWH protocol.

Two algorithms appear in the app:

* ``crc16_modbus`` (CRC-16/MODBUS, poly 0xA001 reflected, init 0xFFFF):
  used by the BluetoothManager path
  (``communication_center/utils/crc16.dart``).

* ``crc32`` (standard IEEE 802.3, poly 0xEDB88320 reflected, init 0xFFFFFFFF,
  xorout 0xFFFFFFFF): used by ``CommunicationObject.calculateCrc`` to
  produce the wire-envelope ``crc`` field; the result is uppercase hex.
"""

from __future__ import annotations

import binascii


def crc16_modbus(data: bytes) -> int:
    """CRC-16/MODBUS — polynomial 0x8005 reflected (0xA001), init 0xFFFF.

    Verified against the AArch64 in
    ``communication_center/utils/crc16.dart``.
    """
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def crc32(data: bytes) -> int:
    """Standard CRC-32 (IEEE 802.3 / zlib).

    ``CommunicationObject.calculateCrc`` calls
    ``Crc32.calculate(jsonEncode(data))`` then formats as uppercase hex.
    """
    return binascii.crc32(data) & 0xFFFFFFFF


def crc32_hex(data: bytes) -> str:
    """Uppercase hex form, matching the wire-envelope ``crc`` field."""
    return f"{crc32(data):X}"
