"""CommunicationCmd table.

Recovered from the Dart enum ``CommunicationCmd`` in
``communication_center/core/communication_cmd.dart`` (see
``blutter_out/objs.txt`` line ~81466 for the full constant pool).

Each entry encodes:
  * ``index``      — the Dart enum index (off_8)
  * ``name``       — the Dart enum name (off_10), used as ``cmdType`` on the wire
  * ``req_code``   — request opcode (off_14); ``-1`` (0xff…ff) means N/A
  * ``resp_id``    — response/param identifier (off_1c); ``-1`` means N/A
  * ``param_key``  — outer paramKey for the ``data`` map (off_24, usually ``"opt"``)
  * ``opt_kind``   — secondary key/sub-mode marker (off_28: ``"opt"``,
                     ``"optType"``, or empty)
  * ``is_list``    — bool (off_2c) — payload is a list/repeated structure
  * ``opt_type``   — optional Smi (off_30) used when ``opt_kind == 'optType'``
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional


@dataclass(frozen=True)
class CmdSpec:
    index: int
    name: str
    req_code: int
    resp_id: int
    param_key: str
    opt_kind: str
    is_list: bool
    opt_type: Optional[int] = None


COMMUNICATION_CMDS: list[CmdSpec] = [
    CmdSpec(0x2E, "overloadCutOff",         0x6A5, 0x13D, "opt", "optType", False, 0xC),
    CmdSpec(0x00, "queryDeviceInfo",        0x44D, 0x1F7, "opt", "",        False),
    CmdSpec(0x18, "deviceDetailInfo",       0x515, 0x0CB, "opt", "",        False),
    CmdSpec(0x1A, "deviceAlarms",           0x725, 0x0D8, "opt", "opt",     False),
    CmdSpec(0x0A, "solarInfo",              0x76F, 0x145, "opt", "opt",     False),
    CmdSpec(0x05, "feedingGridPower",       0x6A5, 0x13D, "opt", "optType", False, 0xC),
    CmdSpec(0x19, "deviceApowerInfo",       0x51B, 0x1FD, "opt", "opt",     False),
    CmdSpec(0x0C, "generatorInfo",          0x76D, 0x143, "opt", "opt",     False),
    CmdSpec(0x0D, "bluetoothHeartbeat",     0x7D7,  -1,   "opt", "opt",     False),
    CmdSpec(0x15, "checkBluetoothPassword", 0x7D5, 0x000, "opt", "opt",     False),
    CmdSpec(0x2D, "deviceAddressInfo",      0x4B1, 0x000, "opt", "opt",     False),
    CmdSpec(0x01, "networkInfo",            0x45D, 0x13D, "opt", "optType", False, 0x6),
    CmdSpec(0x0F, "connectWifi",            0x457, 0x151, "opt", "opt",     False),
    CmdSpec(0x17, "aPowerLedSwitch",         -1,   0x147, "opt", "opt",     False),
    CmdSpec(0x25, "smartLoad",              0x581, 0x137, "opt", "opt",     False),
    CmdSpec(0x26, "smartLoad2",             0x585, 0x183, "opt", "opt",     False),
    CmdSpec(0x27, "rebootDevice",           0x6B9, 0x13B, "opt", "opt",     False),
    CmdSpec(0x04, "networkSwitch",          0x45F, 0x155, "opt", "opt",     False),
    CmdSpec(0x28, "debugMode",              0x71D, 0x14D, "opt", "opt",     False),
    CmdSpec(0x13, "pairPower",              0x44F, 0x149, "opt", "",        False),
    CmdSpec(0x14, "processPairPower",       0x451, 0x14B, "opt", "opt",     False),
    CmdSpec(0x06, "mode",                   0x57B,  -1,   "opt", "opt",     False),
    CmdSpec(0x08, "modeSettingV2",          0x6BF,  -1,   "opt", "opt",     False),
    CmdSpec(0x0B, "energyManageInfo",       0x4B3, 0x13D, "opt", "optType", False, 0x3),
    CmdSpec(0x07, "modeV2",                 0x6BD,  -1,   "opt", "opt",     False),
    CmdSpec(0x21, "ctTestReverse",           -1,   0xC20, "opt", "opt",     False),
    CmdSpec(0x03, "sunspecModbus",          0x4B5, 0x13D, "opt", "optType", False, 0x3),
    CmdSpec(0x0E, "scanWifiList",           0x455, 0x14F, "opt", "opt",     True),
    CmdSpec(0x22, "deviceData",              -1,   0x0D3, "opt", "opt",     True),
    CmdSpec(0x1E, "ems",                    0x6AB,  -1,   "opt", "opt",     False),
    CmdSpec(0x23, "loadStatus",             0x583, 0x161, "opt", "opt",     False),
    CmdSpec(0x24, "loadStatus2",            0x587, 0x185, "opt", "opt",     False),
    CmdSpec(0x1F, "mppt",                   0x6B5, 0x0D3, "opt", "opt",     False),
    CmdSpec(0x1C, "pe",                     0x6A7,  -1,   "opt", "opt",     False),
    CmdSpec(0x2B, "clearFault",             0x6AD, 0x13B, "opt", "opt",     False),
    CmdSpec(0x11, "networkChannelStatus",   0x46D, 0x16B, "opt", "opt",     False),
    CmdSpec(0x12, "networkChannel",         0x46B, 0x169, "opt", "opt",     False),
    CmdSpec(0x10, "connectionStatus",       0x459, 0x153, "opt", "opt",     False),
    CmdSpec(0x20, "aHub",                   0x771, 0x187, "opt", "opt",     False),
    CmdSpec(0x29, "powerOn",                0x71F, 0x14D, "opt", "opt",     False),
    CmdSpec(0x2A, "chargeDevice",           0x721, 0x14D, "opt", "opt",     False),
    CmdSpec(0x1D, "bms",                    0x6A9,  -1,   "opt", "opt",     False),
    CmdSpec(0x02, "resourceAddress",        0x4B5, 0x13D, "opt", "optType", False, 0x3),
    CmdSpec(0x16, "goOffGridStatus",        0x6BB, 0x15D, "opt", "opt",     False),
]

# Convenience lookups
BY_NAME: dict[str, CmdSpec] = {c.name: c for c in COMMUNICATION_CMDS}
BY_INDEX: dict[int, CmdSpec] = {c.index: c for c in COMMUNICATION_CMDS}
# Multiple specs may share a req_code (e.g. mode-related opcodes); keep
# the first one encountered, which matches the order of the Dart enum.
BY_REQ_CODE: dict[int, CmdSpec] = {}
for _c in COMMUNICATION_CMDS:
    if _c.req_code != -1:
        BY_REQ_CODE.setdefault(_c.req_code, _c)


class CommunicationCmd(str, Enum):
    """Enum of available command names (matches the Dart enum).

    Use ``CommunicationCmd.QUERY_DEVICE_INFO.spec`` to get the full
    :class:`CmdSpec`.
    """

    QUERY_DEVICE_INFO        = "queryDeviceInfo"
    NETWORK_INFO             = "networkInfo"
    RESOURCE_ADDRESS         = "resourceAddress"
    SUNSPEC_MODBUS           = "sunspecModbus"
    NETWORK_SWITCH           = "networkSwitch"
    FEEDING_GRID_POWER       = "feedingGridPower"
    MODE                     = "mode"
    MODE_V2                  = "modeV2"
    MODE_SETTING_V2          = "modeSettingV2"
    SOLAR_INFO               = "solarInfo"
    ENERGY_MANAGE_INFO       = "energyManageInfo"
    GENERATOR_INFO           = "generatorInfo"
    BLUETOOTH_HEARTBEAT      = "bluetoothHeartbeat"
    SCAN_WIFI_LIST           = "scanWifiList"
    CONNECT_WIFI             = "connectWifi"
    CONNECTION_STATUS        = "connectionStatus"
    NETWORK_CHANNEL_STATUS   = "networkChannelStatus"
    NETWORK_CHANNEL          = "networkChannel"
    PAIR_POWER               = "pairPower"
    PROCESS_PAIR_POWER       = "processPairPower"
    CHECK_BLUETOOTH_PASSWORD = "checkBluetoothPassword"
    GO_OFF_GRID_STATUS       = "goOffGridStatus"
    APOWER_LED_SWITCH        = "aPowerLedSwitch"
    DEVICE_DETAIL_INFO       = "deviceDetailInfo"
    DEVICE_APOWER_INFO       = "deviceApowerInfo"
    DEVICE_ALARMS            = "deviceAlarms"
    PE                       = "pe"
    BMS                      = "bms"
    EMS                      = "ems"
    MPPT                     = "mppt"
    AHUB                     = "aHub"
    CT_TEST_REVERSE          = "ctTestReverse"
    DEVICE_DATA              = "deviceData"
    LOAD_STATUS              = "loadStatus"
    LOAD_STATUS2             = "loadStatus2"
    SMART_LOAD               = "smartLoad"
    SMART_LOAD2              = "smartLoad2"
    REBOOT_DEVICE            = "rebootDevice"
    DEBUG_MODE               = "debugMode"
    POWER_ON                 = "powerOn"
    CHARGE_DEVICE            = "chargeDevice"
    CLEAR_FAULT              = "clearFault"
    OVERLOAD_CUT_OFF         = "overloadCutOff"
    DEVICE_ADDRESS_INFO      = "deviceAddressInfo"

    @property
    def spec(self) -> CmdSpec:
        return BY_NAME[self.value]
