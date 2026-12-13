from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from typing import Any

# 單一 CoT 事件大小上限（防止異常巨大封包耗盡解析資源）
MAX_EVENT_BYTES = 64 * 1024

# 軍標代碼前綴對應表（MIL-STD-2525 Affiliation）
COT_TYPE_LABELS: dict[str, str] = {
    "a-h": "Hostile_Target",     # 敵軍 (Hostile)
    "a-f": "Friendly_Unit",      # 友軍 (Friendly)
    "a-n": "Neutral_Entity",     # 中立 (Neutral)
    "a-u": "Unknown_Contact",    # 不明 (Unknown)
    "b-m-p-w": "Waypoint_Mark",  # 航點/標記點
}

# TAK 終端自身識別碼前綴（WinTAK：Windows SID；ATAK：ANDROID-）
DEVICE_UID_PREFIXES = ("S-1-5-21-", "ANDROID-")

_PLATOON_RE = re.compile(r"platoon[\s_\-]*(\d+)", re.IGNORECASE)


def map_cot_type(raw_type: str, callsign: str = "") -> str:
    """將標準 CoT type（如 a-h-G-U-C-A）轉為戰情大屏易讀標籤並保留原始軍標碼。"""
    label = "Tactical_Marker"
    for prefix, name in COT_TYPE_LABELS.items():
        if raw_type.startswith(prefix):
            label = name
            break
    tag = f"{label}[{raw_type}]"
    return f"{tag}({callsign})" if callsign else tag


def callsign_to_unit(callsign: str, available_units: list[str]) -> str | None:
    """
    僅依「發報終端本身的呼號」（例如 Platoon-1）對應許可制 AID 單位。
    注意：不可用目標標記名稱（如 Enemy2）判定身分——
    舊版以呼號中是否含有字元 "2" 判定，會把 Platoon-1 標繪的 Enemy2 誤歸為 Platoon-2。
    """
    m = _PLATOON_RE.search(callsign or "")
    if not m:
        return None
    unit = f"Platoon-{int(m.group(1))}"
    return unit if unit in available_units else None


def is_device_self_report(raw_uid: str, detail: ET.Element | None) -> bool:
    """判斷是否為終端自身定位（SA 心跳），而非終端標繪的目標點位。"""
    if raw_uid.startswith(DEVICE_UID_PREFIXES):
        return True
    return detail is not None and detail.find("takv") is not None


def extract_cot_events(buffer: str) -> tuple[list[str], str]:
    """從連續 TCP 串流緩衝區切出所有完整的 <event ...>...</event> XML 封包。"""
    events: list[str] = []
    pattern = re.compile(r"<event\b.*?</event>", re.DOTALL)
    last_end = 0
    for match in pattern.finditer(buffer):
        events.append(match.group(0))
        last_end = match.end()
    rest = buffer[last_end:]
    # 緩衝區若累積過大仍無完整事件，捨棄以避免記憶體膨脹
    if len(rest) > MAX_EVENT_BYTES:
        rest = ""
    return events, rest


def parse_cot_xml(xml_str: str) -> dict[str, Any] | None:
    """
    解析單筆標準 CoT XML 封包，回傳目標資訊與「發報來源」資訊。
    身分判定（哪個 AID 簽章）由呼叫端依 device binding 決定，本函式不做猜測。
    """
    raw_bytes = xml_str.strip().encode("utf-8")
    if len(raw_bytes) > MAX_EVENT_BYTES:
        return None
    if b"<!DOCTYPE" in raw_bytes or b"<!ENTITY" in raw_bytes:
        return None  # CoT 不需要 DTD；直接拒絕以避免實體展開類攻擊

    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError:
        return None

    if root.tag != "event":
        return None

    cot_type = root.attrib.get("type", "")
    # 忽略純刪除控制指令
    if cot_type.startswith("t-x-d"):
        return None

    point = root.find("point")
    if point is None:
        return None

    try:
        lat = round(float(point.attrib["lat"]), 6)
        lon = round(float(point.attrib["lon"]), 6)
    except (KeyError, ValueError):
        return None

    # 過濾 (0, 0) 無效預設座標與超出範圍座標
    if (lat == 0.0 and lon == 0.0) or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None

    raw_uid = root.attrib.get("uid", "")
    callsign = ""
    parent_uid = ""
    parent_callsign = ""
    detail = root.find("detail")
    if detail is not None:
        contact = detail.find("contact")
        if contact is not None:
            callsign = contact.attrib.get("callsign", "")
        for link in detail.findall("link"):
            if link.attrib.get("relation") == "p-p":
                parent_uid = link.attrib.get("uid", "")
                parent_callsign = link.attrib.get("parent_callsign", "")
                break

    self_report = is_device_self_report(raw_uid, detail)

    return {
        "raw_uid": raw_uid,
        "cot_type": cot_type,
        "cot_time": root.attrib.get("time", ""),
        "target_type": map_cot_type(cot_type, callsign),
        "lat": lat,
        "lon": lon,
        "callsign": callsign,
        "is_self_report": self_report,
        # 發報終端：自身定位即為本身；標繪點位取 <link relation="p-p"> 之父節點
        "src_device_uid": raw_uid if self_report else parent_uid,
        "src_callsign": callsign if self_report else parent_callsign,
        "raw_xml_sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }
