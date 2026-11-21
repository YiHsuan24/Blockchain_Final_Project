from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

# 軍標代碼前綴對應表（MIL-STD-2525 Affiliation）
COT_TYPE_LABELS: dict[str, str] = {
    "a-h": "Hostile_Target",     # 敵軍 (Hostile)
    "a-f": "Friendly_Unit",      # 友軍 (Friendly)
    "a-n": "Neutral_Entity",     # 中立 (Neutral)
    "a-u": "Unknown_Contact",    # 不明 (Unknown)
    "b-m-p-w": "Waypoint_Mark",  # 航點/標記點
}


def map_cot_type(raw_type: str, callsign: str = "") -> str:
    """將標準 CoT type（如 a-h-G-U-C-A）轉為戰情大屏易讀標籤並保留原始軍標碼。"""
    label = "Tactical_Marker"
    for prefix, name in COT_TYPE_LABELS.items():
        if raw_type.startswith(prefix):
            label = name
            break
    tag = f"{label}[{raw_type}]"
    return f"{tag}({callsign})" if callsign else tag


def map_callsign_to_aid(callsign: str, available_units: list[str]) -> str:
    """依 WinTAK 呼號對應至許可制 AID 單位；未指定時預設掛載於 Platoon-1 邊緣簽章閘道。"""
    cs = callsign.lower()
    if "2" in cs or "bravo" in cs:
        return "Platoon-2" if "Platoon-2" in available_units else available_units[0]
    if "3" in cs or "charlie" in cs:
        return "Platoon-3" if "Platoon-3" in available_units else available_units[0]
    return available_units[0]


def extract_cot_events(buffer: str) -> tuple[list[str], str]:
    """從連續 TCP 串流緩衝區切出所有完整的 <event ...>...</event> XML 封包。"""
    events: list[str] = []
    pattern = re.compile(r"<event\b.*?</event>", re.DOTALL)
    last_end = 0
    for match in pattern.finditer(buffer):
        events.append(match.group(0))
        last_end = match.end()
    return events, buffer[last_end:]


def parse_cot_xml(xml_str: str, available_units: list[str]) -> dict[str, Any] | None:
    """
    解析單筆標準 CoT XML 封包。
    過濾掉 WinTAK 自身的純心跳定位（t-x-d-d 刪除指令等），保留戰術標記與單位動態。
    """
    try:
        root = ET.fromstring(xml_str.strip())
    except ET.ParseError:
        return None

    if root.tag != "event":
        return None

    cot_type = root.attrib.get("type", "")
    # raw_uid = root.attrib.get("uid", "")
    # if raw_uid.startswith("S-1-5-21-"):
    # return None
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

    # 過濾 (0, 0) 無效預設座標
    if lat == 0.0 and lon == 0.0:
        return None

    callsign = ""
    detail = root.find("detail")
    if detail is not None:
        contact = detail.find("contact")
        if contact is not None:
            callsign = contact.attrib.get("callsign", "")

    unit_id = map_callsign_to_aid(callsign, available_units)
    target_type = map_cot_type(cot_type, callsign)

    return {
        "raw_uid": root.attrib.get("uid", ""),
        "unit_id": unit_id,
        "target_type": target_type,
        "lat": lat,
        "lon": lon,
        "cot_type": cot_type,
        "callsign": callsign,
    }
