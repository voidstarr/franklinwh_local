"""Wire-frame builder/parser for the FranklinWH local-TCP protocol.

Wire format verified against a captured session::

    {"cmdType":<int>,"equipNo":"<SN>",<obfuscated_continuation>

Where the obfuscated continuation, once decoded with the per-byte
transform from :mod:`franklinwh_local.encryption`, contains the rest
of the JSON object::

    "type":<int>,"timeStamp":<unix_seconds>,"snno":<sequence>,
    "len":<dataArea_byte_length>,"crc":"<crc32_hex_upper>",
    "dataArea":<inner_json>}

Notable conventions:

* ``cmdType`` on the wire is the integer ``req_code`` from
  :data:`franklinwh_local.commands.COMMUNICATION_CMDS` (e.g. ``1101``
  for ``queryDeviceInfo``).
* The response from the gateway uses ``cmdType = request_cmdType + 1``
  (e.g. ``1102``).
* ``len`` is the byte length of the JSON-encoded ``dataArea`` value
  *only* (not the whole envelope).
* ``crc`` is the standard CRC-32 (zlib) of those same dataArea bytes,
  formatted as 8 uppercase hex digits.
* Each TCP segment in the capture carries exactly one envelope; there
  is no length prefix and no delimiter.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from .commands import CmdSpec, CommunicationCmd, BY_NAME, BY_REQ_CODE
from .crc import crc32_hex
from .encryption import (
    brute_force_secret,
    decrypt_payload,
    decrypt_with_secret,
    encrypt_payload,
)

DEFAULT_HOST = "10.100.1.1"
DEFAULT_PORT = 9000
DEFAULT_EQUIP_NO = "00000000"

#: Matches the cleartext prefix of any wire frame.
HEADER_RE = re.compile(rb'^\{"cmdType":(\d+),"equipNo":"([^"]+)",')


@dataclass
class CommunicationObject:
    """Python mirror of the Dart ``CommunicationObject``."""

    cmd: CommunicationCmd | str | int
    equip_no: str = DEFAULT_EQUIP_NO
    type_: int = 0
    snno: int = 0
    timestamp: int = field(default_factory=lambda: int(time.time()))
    data: Any = None

    @property
    def spec(self) -> Optional[CmdSpec]:
        """Resolve a :class:`CmdSpec` from name/enum (or ``None`` if
        ``cmd`` is a bare integer that isn't in the table).
        """
        if isinstance(self.cmd, int):
            return BY_REQ_CODE.get(self.cmd)
        name = self.cmd.value if isinstance(self.cmd, CommunicationCmd) else self.cmd
        return BY_NAME.get(name)

    @property
    def cmd_type(self) -> int:
        """The integer ``cmdType`` value sent on the wire."""
        if isinstance(self.cmd, int):
            return self.cmd
        spec = self.spec
        if spec is None:
            raise ValueError(f"Unknown command name: {self.cmd!r}")
        return spec.req_code

    def _data_bytes(self) -> bytes:
        if self.data is None:
            return b"null"
        return json.dumps(self.data, separators=(",", ":")).encode("utf-8")

    def envelope(self) -> dict[str, Any]:
        """Return the fully-decoded message as a Python dict (the
        same shape :func:`parse_response` returns).
        """
        body = self._data_bytes()
        return {
            "cmdType": self.cmd_type,
            "equipNo": self.equip_no or DEFAULT_EQUIP_NO,
            "type": self.type_,
            "timeStamp": self.timestamp,
            "snno": self.snno,
            "len": len(body),
            "crc": crc32_hex(body),
            "dataArea": self.data,
        }

    def to_wire(self) -> bytes:
        """Serialise to the obfuscated byte form sent over TCP."""
        equip = self.equip_no or DEFAULT_EQUIP_NO
        data_json = self._data_bytes()
        # Header: cleartext, exact byte-for-byte form.
        header = f'{{"cmdType":{self.cmd_type},"equipNo":"{equip}",'.encode("ascii")
        # Continuation: rest of the JSON object, obfuscated.
        cont = (
            f'"type":{self.type_},'
            f'"timeStamp":{self.timestamp},'
            f'"snno":{self.snno},'
            f'"len":{len(data_json)},'
            f'"crc":"{crc32_hex(data_json)}",'
            f'"dataArea":'
        ).encode("ascii") + data_json + b"}"
        return header + encrypt_payload(cont, equip)


def build_request(
    cmd: CommunicationCmd | str | int,
    equip_no: str,
    payload: Any = None,
    *,
    type_: int = 0,
    snno: int = 0,
    timestamp: Optional[int] = None,
) -> bytes:
    """Convenience: build a full obfuscated request frame."""
    obj = CommunicationObject(
        cmd=cmd,
        equip_no=equip_no,
        type_=type_,
        snno=snno,
        timestamp=timestamp if timestamp is not None else int(time.time()),
        data=payload,
    )
    return obj.to_wire()


def parse_response(buf: bytes) -> dict[str, Any]:
    """Decode a single wire frame back into a Python dict.

    Returns the full envelope including ``cmdType``, ``equipNo``,
    ``type``, ``timeStamp``, ``snno``, ``len``, ``crc`` and
    ``dataArea`` keys. Raises :class:`ValueError` if the frame is
    malformed or the obfuscated portion can't be decrypted.
    """
    m = HEADER_RE.match(buf)
    if not m:
        raise ValueError("frame missing cleartext cmdType/equipNo header")
    cmd_type = int(m.group(1))
    equip_no = m.group(2).decode("utf-8")
    obf = buf[m.end():]

    # Try the formula-derived secret first; fall back to brute force.
    plain = decrypt_payload(obf, equip_no)
    if not plain.startswith(b'"type":'):
        s = brute_force_secret(obf)
        if s is None:
            raise ValueError("unable to decrypt obfuscated payload")
        plain = decrypt_with_secret(obf, s)

    # Reconstitute the full JSON object.
    full_json = b'{"cmdType":%d,"equipNo":"%s",%s' % (
        cmd_type, equip_no.encode("utf-8"), plain
    )
    try:
        obj = json.loads(full_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"decrypted payload is not valid JSON: {exc}") from exc
    return obj
