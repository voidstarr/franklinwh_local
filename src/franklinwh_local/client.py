"""Synchronous TCP client for the FranklinWH gateway.

The Wi-Fi access point exposed by the gateway (default IP
``10.100.1.1``) listens for these obfuscated JSON frames on
**TCP/9000**. Each TCP segment in the reference packet capture
carries exactly one envelope; there is no length prefix and no
delimiter. This client therefore reads until either the socket
closes, an idle timeout elapses, or a maximum size is reached, and
returns whatever bytes were received as a single frame.
"""

from __future__ import annotations

import itertools
import socket
import time
from typing import Any, Optional

from .commands import CommunicationCmd
from .frame import (
    DEFAULT_EQUIP_NO,
    DEFAULT_HOST,
    DEFAULT_PORT,
    build_request,
    parse_response,
)


class LocalClient:
    """Minimal blocking client.

    Typical use::

        with LocalClient() as c:
            info = c.query_device_info()
            sn = info["dataArea"].get("IBG_SN") or info["equipNo"]
            c.equip_no = sn
            detail = c.query_device_detail()
    """

    def __init__(
        self,
        equip_no: str = DEFAULT_EQUIP_NO,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        *,
        timeout: float = 10.0,
        idle_timeout: float = 0.5,
        max_frame_bytes: int = 1 << 20,
    ) -> None:
        self.equip_no = equip_no
        self.host = host
        self.port = port
        self.timeout = timeout
        self.idle_timeout = idle_timeout
        self.max_frame_bytes = max_frame_bytes
        self._sock: Optional[socket.socket] = None
        self._snno = itertools.count(1)

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    def __enter__(self) -> "LocalClient":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def connect(self) -> None:
        if self._sock is not None:
            return
        s = socket.create_connection((self.host, self.port), timeout=self.timeout)
        s.settimeout(self.timeout)
        self._sock = s

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    # ------------------------------------------------------------------
    # Raw frame I/O
    # ------------------------------------------------------------------

    def send_frame(self, frame: bytes) -> None:
        assert self._sock is not None, "not connected"
        self._sock.sendall(frame)

    def recv_frame(self) -> bytes:
        """Read one response frame.

        Reads with the configured ``timeout`` until the first byte
        arrives, then switches to ``idle_timeout`` to detect the end
        of the burst. Returns the concatenated bytes.
        """
        assert self._sock is not None, "not connected"
        sock = self._sock
        sock.settimeout(self.timeout)
        chunks: list[bytes] = []
        first = sock.recv(4096)
        if not first:
            raise ConnectionError("peer closed connection")
        chunks.append(first)
        sock.settimeout(self.idle_timeout)
        deadline = time.monotonic() + self.timeout
        while sum(len(c) for c in chunks) < self.max_frame_bytes:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            if time.monotonic() > deadline:
                break
        sock.settimeout(self.timeout)
        return b"".join(chunks)

    # ------------------------------------------------------------------
    # High-level request/response
    # ------------------------------------------------------------------

    def request(
        self,
        cmd: CommunicationCmd | str | int,
        payload: Any = None,
        *,
        type_: int = 0,
    ) -> dict[str, Any]:
        if self._sock is None:
            self.connect()
        snno = next(self._snno) & 0xFFFF
        frame = build_request(
            cmd, self.equip_no, payload, type_=type_, snno=snno
        )
        self.send_frame(frame)
        return parse_response(self.recv_frame())

    # ------------------------------------------------------------------
    # Convenience helpers (one per *ByDirectConnect call site in the app)
    # ------------------------------------------------------------------

    def query_device_info(self) -> dict[str, Any]:
        return self.request(CommunicationCmd.QUERY_DEVICE_INFO, {"opt": 0})

    def query_device_detail(self) -> dict[str, Any]:
        return self.request(CommunicationCmd.DEVICE_DETAIL_INFO, {"opt": 0})

    def query_apower(self) -> dict[str, Any]:
        return self.request(CommunicationCmd.DEVICE_APOWER_INFO, {"opt": 0})

    def query_solar(self) -> dict[str, Any]:
        return self.request(CommunicationCmd.SOLAR_INFO, {"opt": 0})

    def query_ems(self) -> dict[str, Any]:
        return self.request(CommunicationCmd.EMS, {"opt": 0})

    def query_alarms(self) -> dict[str, Any]:
        return self.request(CommunicationCmd.DEVICE_ALARMS, {"opt": 0})

    def query_mode(self) -> dict[str, Any]:
        return self.request(CommunicationCmd.MODE_V2, {"opt": 0})

    def query_sunspec_modbus(self) -> dict[str, Any]:
        """Read SunSpec/Modbus + IEEE 2030.5 settings.

        ``dataArea`` contains: ``enable`` (IEEE 2030.5 on/off),
        ``sunsMdEn`` (SunSpec Modbus on/off), ``ip``, ``port``,
        ``uri``, ``dcap2030_5``, ``lfdi``, ``sfdi``, ``pin``,
        ``status2030_5``.
        """
        return self.request(CommunicationCmd.SUNSPEC_MODBUS, {"opt": 0})

    def set_sunspec_modbus(self, enable: bool) -> dict[str, Any]:
        """Enable or disable the SunSpec Modbus TCP server.

        Mirrors the ``setSunspecModbus`` call in the FranklinWH app:
        sends ``{"opt": 1, "sunsMdEn": 0|1}`` (operate=set). The
        gateway echoes the new persistent state in the response.
        """
        return self.request(
            CommunicationCmd.SUNSPEC_MODBUS,
            {"opt": 1, "sunsMdEn": 1 if enable else 0},
        )
