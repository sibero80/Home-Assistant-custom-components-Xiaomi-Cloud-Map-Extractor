import base64
import hashlib
import json
import logging
import socket
import struct
from dataclasses import dataclass
from typing import Self, Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from miio.exceptions import DeviceException
from miio.miot_device import MiotDevice
from vacuum_map_parser_base.map_data import MapData
from vacuum_map_parser_xiaomi.aes_decryptor import gen_md5_key
from vacuum_map_parser_xiaomi.map_data_parser import XiaomiMapDataParser
from vacuum_map_parser_xiaomi.status_mapping import (
    XiaomiVacuumStatusMapping,
    get_status_mapping,
)

from .base.model import VacuumConfig, VacuumApi
from .base.vacuum_v2 import BaseXiaomiCloudVacuumV2
from ..utils.exceptions import FailedConnectionException

_LOGGER = logging.getLogger(__name__)
OFF_UPDATES = 3
OT_PORT = 54321
OT_MAGIC = 0x2131

_NON_STANDARD_STATUS_PROP: dict[str, XiaomiVacuumStatusMapping] = {
    "xiaomi.vacuum.ov42gl": XiaomiVacuumStatusMapping(
        siid=2, piid=2, idle_at=(1, 2, 5, 9, 11, 14, 15, 23)
    ),
    "xiaomi.vacuum.ov42cn": XiaomiVacuumStatusMapping(
        siid=2, piid=2, idle_at=(1, 2, 5, 9, 11, 14, 15, 23)
    ),
}
_OT_PROTOCOL_MODELS: set[str] = {
    "xiaomi.vacuum.ov42gl",
    "xiaomi.vacuum.ov42cn",
}


def _ot_get_property(
    host: str,
    token: str,
    device_id: str,
    siid: int,
    piid: int,
    timeout: float = 2.0,
) -> Any:
    """Read a single MIoT property over Xiaomi's MIoT-OT UDP/54321 framing."""
    try:
        tok = bytes.fromhex(token)
        if len(tok) != 16:
            raise ValueError("token must be 16 bytes")
    except ValueError as err:
        raise DeviceException(f"invalid token: {err}") from err
    try:
        did_int = int(device_id)
    except (TypeError, ValueError) as err:
        raise DeviceException(f"invalid device_id {device_id!r}: {err}") from err

    probe = bytearray(32)
    probe[:20] = b"!1\x00\x20" + b"\xff" * 12 + b"MDID"
    probe[20:28] = struct.pack(">Q", did_int)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(bytes(probe), (host, OT_PORT))
        ka, _ = sock.recvfrom(4096)
        if len(ka) < 32 or ka[:2] != b"!1":
            raise DeviceException("invalid OT keepalive reply")
        dev_ts = struct.unpack(">I", ka[12:16])[0]

        key = hashlib.md5(tok).digest()
        iv = hashlib.md5(key + tok).digest()
        payload = json.dumps(
            {
                "id": 1,
                "method": "get_properties",
                "params": [{"did": str(did_int), "siid": siid, "piid": piid}],
            },
            ensure_ascii=False,
        ).encode("utf-8")
        enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, AES.block_size))
        total = 32 + len(enc)
        buf = bytearray(total)
        buf[:32] = struct.pack(">HHQI16s", OT_MAGIC, total, did_int, dev_ts, tok)
        buf[32:total] = enc
        buf[16:32] = hashlib.md5(bytes(buf)).digest()

        sock.sendto(bytes(buf), (host, OT_PORT))
        data, _ = sock.recvfrom(4096)
    except (TimeoutError, OSError) as err:
        raise DeviceException("No response from the device") from err
    finally:
        sock.close()

    if len(data) < 32:
        raise DeviceException("OT reply too short")
    total_len = struct.unpack(">H", data[2:4])[0]
    if total_len > len(data) or total_len <= 32:
        raise DeviceException(f"invalid OT reply length {total_len}")
    md5_orig = data[16:32]
    fixed = bytearray(data[:total_len])
    fixed[16:32] = tok
    if hashlib.md5(bytes(fixed)).digest() != md5_orig:
        raise DeviceException("invalid token / md5 mismatch")

    try:
        plain = unpad(
            AES.new(key, AES.MODE_CBC, iv).decrypt(data[32:total_len]),
            AES.block_size,
            "pkcs7",
        )
        msg = json.loads(plain.rstrip(b"\x00").decode("utf-8"))
    except Exception as err:
        raise DeviceException(f"failed to decode OT reply: {err}") from err

    result = msg.get("result")
    if not isinstance(result, list) or not result or result[0].get("code") != 0:
        raise DeviceException(f"OT get_properties failed: {msg}")
    return result[0].get("value")

@dataclass
class XiaomiVacuumPropertyMapping:
    """Dataclass containing mapping for map property"""

    # vacuum map service id
    siid: int = 10

    # current map property id in vacuum map service
    piid: int = 1

_NON_STANDARD_MAP_PROP = [
    (
        [
            "xiaomi.vacuum.b108gl",
        ],
        XiaomiVacuumPropertyMapping(siid=7),
    ),
    (
        [
            "xiaomi.vacuum.b108gp",
            "xiaomi.vacuum.ov32gl",
            "xiaomi.vacuum.ov43gl",
            "xiaomi.vacuum.ov51",
            "xiaomi.vacuum.ov81",
        ],
        XiaomiVacuumPropertyMapping(siid=9),
    ),
    (
        [
            "xiaomi.vacuum.b106bk",
            "xiaomi.vacuum.b106tr",
            "xiaomi.vacuum.b112",
            "xiaomi.vacuum.b112bk",
            "xiaomi.vacuum.b112gl",
            "xiaomi.vacuum.b112tr",
            "xiaomi.vacuum.c101",
            "xiaomi.vacuum.c101eu",
            "xiaomi.vacuum.c102",
            "xiaomi.vacuum.c104",
            "xiaomi.vacuum.e101gl",
        ],
        XiaomiVacuumPropertyMapping(piid=2),
    ),
]

class XiaomiCloudVacuum(BaseXiaomiCloudVacuumV2):
    def __init__(self, vacuum_config: VacuumConfig):
        super().__init__(vacuum_config)
        self._token = vacuum_config.token
        self._host = vacuum_config.host

        self._miot_device = MiotDevice(self._host, self._token, timeout=2)

        self._xiaomi_map_data_parser = XiaomiMapDataParser(
            vacuum_config.palette,
            vacuum_config.sizes,
            vacuum_config.drawables,
            vacuum_config.image_config,
            vacuum_config.texts
        )

        self._status_mapping = _NON_STANDARD_STATUS_PROP.get(
            self.model, get_status_mapping(self.model)
        )
        self._use_ot: bool = self.model in _OT_PROTOCOL_MODELS
        self._off_counter = 0

        self._vacuum_map = next((mapping for models, mapping in _NON_STANDARD_MAP_PROP if self.model in models), XiaomiVacuumPropertyMapping())

    def _get_property(self: Self, siid: int, piid: int) -> Any:
        if self._use_ot:
            return _ot_get_property(
                self._host, self._token, self._device_id, siid, piid
            )
        try:
            return self._miot_device.get_property_by(siid, piid)[0].get("value")
        except DeviceException as de:
            if "token" in repr(de):
                raise
            try:
                value = _ot_get_property(
                    self._host, self._token, self._device_id, siid, piid
                )
            except DeviceException:
                raise de
            self._use_ot = True
            return value

    @property
    def should_update_map(self: Self) -> bool:
        try:
            status_value = self._get_property(
                self._status_mapping.siid, self._status_mapping.piid
            )

            if status_value in self._status_mapping.idle_at:
                self._off_counter += 1
                _LOGGER.debug(
                    "Vacuum is not moving. Off counter: %d", self._off_counter)
                return self._off_counter <= OFF_UPDATES
            else:
                self._off_counter = 0
                return True
        except DeviceException as de:
            if "token" not in repr(de):
                return False
            raise FailedConnectionException(de)

    @staticmethod
    def vacuum_platform() -> VacuumApi:
        return VacuumApi.XIAOMI

    @property
    def map_archive_extension(self) -> str:
        return "zlib.enc"

    @property
    def map_data_parser(self) -> XiaomiMapDataParser:
        return self._xiaomi_map_data_parser
    
    async def get_map_name(self: Self) -> str:
        try:
            response = self._get_property(
                self._vacuum_map.siid, self._vacuum_map.piid
            )
        except DeviceException as de:
            _LOGGER.debug("Failed to read map name from device: %s", de)
            return await super().get_map_name()

        if response is None:
            return await super().get_map_name()

        if isinstance(response, int):
            return str(response)
        else:
            map_name = None
            try:
                map_name = json.loads(response).get("obj_name", None)
            except json.JSONDecodeError:
                if isinstance(response, str) and "/" in response:
                    map_name = response
            if map_name is None:
                return await super().get_map_name()
            return map_name.split("/")[-1]

    async def get_map_url(self, map_name: str) -> str | None:
        return await self.get_fallback_map_url(map_name)

    def decode_and_parse(self, raw_map: bytes) -> MapData:
        # Try parsing as JSON first (old format), otherwise use raw data directly (new format)
        try:
            raw_map = base64.decodebytes(json.loads(raw_map)["data"].encode("latin1"))
        except (json.JSONDecodeError, KeyError, UnicodeDecodeError):
            # Data may not be JSON-wrapped
            pass
        
        raw_map = raw_map.hex()
        decoded_map = self.map_data_parser.unpack_map(
            raw_map,
            model=self.model.replace("xiaomi", "mi"),
            device_id=str(self._device_id),
        )
        return self.map_data_parser.parse(decoded_map)
    
    def additional_data(self: Self) -> dict[str, Any]:
        super_data = super().additional_data()
        enc_key = gen_md5_key(
            self.model.replace("xiaomi", "mi"),
            str(self._device_id),
        )

        return {**super_data, "enc_key": enc_key}
