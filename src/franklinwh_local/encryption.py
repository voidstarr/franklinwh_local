"""Per-byte obfuscation used by the FranklinWH local-TCP transport.

This is **not AES**. The AES_GCM_NoPadding strings present in the
binary belong to the cloud / MQTT path. The socket path (port 9000 on
the gateway's Wi-Fi AP at 10.100.1.1) wraps each message in a
cleartext JSON header followed by an obfuscated continuation:

    {"cmdType":<int>,"equipNo":"<SN>",<obfuscated_bytes>

When decoded, the obfuscated bytes form the rest of a JSON object that
continues the header, e.g.::

    "type":0,"timeStamp":1768698555,"snno":181,"len":37,
    "crc":"A474C16F","dataArea":{"opt":0,"minProtocolVer":"V1.00.00"}}

The per-byte transform (verified against a captured session for serial
``00000000``)::

    enc[i]   = (plain[i] + i + secret) & 0xFF
    plain[i] = (enc[i]   - i - secret) & 0xFF

where ``i`` is the byte offset *within the obfuscated portion only*
(it resets to 0 immediately after the cleartext header).

The Dart ``generateSecretKey`` reduces the SN's UTF-8 bytes with ``+``,
runs the result through ``_toPow2String`` and ``int.tryParse(…,
radix:32)``. Only two SNs were observed in real traffic, which
constrains the formula to ``(sum + len(SN) + 29) & 0xFF`` (or any
function congruent to it on those two inputs). The library therefore
exposes both the formula-derived secret and a brute-force fallback
that tries all 256 candidate bytes — used automatically by
:func:`franklinwh_local.frame.parse_response` so unknown SNs still
decode correctly.
"""

from __future__ import annotations

from typing import Optional


def derive_secret_key_int(equip_no: str) -> int:
    """Compute the single-byte secret used by the obfuscation loop.

    Verified for the two real SNs present in the reference packet
    capture; for unknown SNs the receiver still falls back to
    :func:`brute_force_secret`.
    """
    if not equip_no:
        return 0
    raw = equip_no.encode("utf-8")
    return (sum(raw) + len(raw) + 29) & 0xFF


def _xform(buf: bytes, secret: int, sign: int) -> bytes:
    out = bytearray(len(buf))
    for i, b in enumerate(buf):
        out[i] = (b + sign * (i + secret)) & 0xFF
    return bytes(out)


def encrypt_payload(plain: bytes, equip_no: str) -> bytes:
    """Obfuscate the trailing portion of a wire frame."""
    return _xform(plain, derive_secret_key_int(equip_no), +1)


def decrypt_payload(enc: bytes, equip_no: str) -> bytes:
    """Inverse of :func:`encrypt_payload`."""
    return _xform(enc, derive_secret_key_int(equip_no), -1)


def decrypt_with_secret(enc: bytes, secret: int) -> bytes:
    """Decrypt with an explicit secret byte."""
    return _xform(enc, secret & 0xFF, -1)


def brute_force_secret(
    enc: bytes, expected_prefix: bytes = b'"type":'
) -> Optional[int]:
    """Return the secret byte whose decryption of ``enc`` starts with
    ``expected_prefix``, or ``None`` if no candidate matches.
    """
    n = min(len(enc), len(expected_prefix))
    if n == 0:
        return None
    for s in range(256):
        if all(((enc[i] - i - s) & 0xFF) == expected_prefix[i] for i in range(n)):
            return s
    return None
