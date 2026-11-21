from __future__ import annotations
from contextlib import contextmanager
import json
import sqlite3
import time
import socket
import struct
import asyncio
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.crypto_core import (
    MerkleTree,
    TacticalAID,
    compute_cot_hash,
    create_cot_payload,
)
from core.ledger import TrustLedger
from core.cot_xml import extract_cot_events, parse_cot_xml

# ==============================================================================
# 路徑與系統初始化
# ==============================================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"
DB_PATH = DATA_DIR / "cop_intel.db"
CHAIN_PATH = DATA_DIR / "trust_chain.json"

DATA_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Zero-Trust Tactical COP System", version="1.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# 模擬硬體安全晶片（TEE）內的不可導出 AID 金鑰（每次啟動重新配發工作階段金鑰）
PLATOON_IDS = ["Platoon-1", "Platoon-2", "Platoon-3"]
PLATOON_AIDS: dict[str, TacticalAID] = {
    uid: TacticalAID(uid) for uid in PLATOON_IDS}
BATTALION_AID = TacticalAID("Battalion-HQ")

IDENTITY_REGISTRY: dict[str, str] = {
    uid: aid.public_key_pem for uid, aid in PLATOON_AIDS.items()
}
IDENTITY_REGISTRY[BATTALION_AID.unit_id] = BATTALION_AID.public_key_pem

LEDGER = TrustLedger(CHAIN_PATH, BATTALION_AID)
LEDGER_MODE = "SINGLE_AGGREGATOR_AUDIT_LEDGER"  # 非跨節點共識網路

# 模擬執行期狀態：序號、旁路 Gossip 指紋池、友軍誠實備份、斷網孤島佇列
UNIT_SEQ: dict[str, int] = {uid: 0 for uid in PLATOON_IDS}
GOSSIP_POOL: dict[str, dict[str, Any]] = {}
PEER_REPLICAS: dict[str, dict[str, Any]] = {}
PARTITIONED_UNITS: set[str] = set()
OFFLINE_QUEUES: dict[str, list[dict[str, Any]]] = {
    uid: [] for uid in PLATOON_IDS}
LATEST_METRICS: dict[str, float] = {
    "last_sign_ms": 0.0,
    "last_data_plane_ms": 0.0,
    "last_merkle_commit_ms": 0.0,
}


# ==============================================================================
# SQLite 明文資料庫（模擬可遭特權 DBA 竄改的營部／戰情資料庫）
# ==============================================================================

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cop_intel (
                uid TEXT PRIMARY KEY,
                unit_id TEXT NOT NULL,
                seq_no INTEGER NOT NULL,
                target_type TEXT NOT NULL,
                lat REAL NOT NULL,
                lon REAL NOT NULL,
                time TEXT NOT NULL,
                start TEXT NOT NULL,
                stale TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                block_height INTEGER,
                merkle_proof TEXT
            )
            """
        )
        conn.execute("DELETE FROM cop_intel")


init_db()


def _insert_signed_cot(
    signed_cot: dict[str, Any],
    block_height: int,
    proof: list[dict[str, str]],
) -> None:
    p = signed_cot["payload"]
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO cop_intel (
                uid, unit_id, seq_no, target_type, lat, lon,
                time, start, stale, payload_hash, signature,
                block_height, merkle_proof
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                p["uid"],
                p["unit_id"],
                p["seq_no"],
                p["target_type"],
                p["lat"],
                p["lon"],
                p["time"],
                p["start"],
                p["stale"],
                signed_cot["payload_hash"],
                signed_cot["signature"],
                block_height,
                json.dumps(proof),
            ),
        )
        conn.commit()


# ==============================================================================
# API 請求模型
# ==============================================================================

class ReportRequest(BaseModel):
    unit_id: str = Field(default="Platoon-1")
    target_type: str = Field(default="Enemy_Tank")
    lat: float = Field(default=25.017300)
    lon: float = Field(default=121.539800)
    simulate_omission: bool = Field(
        default=False,
        description="若為 True，模擬營部蓄意扣押此筆回報不寫入 COP 與區塊鏈，但排部已透過旁路 Gossip 廣播指紋。",
    )


class TamperRequest(BaseModel):
    uid: str | None = Field(
        default=None,
        description="指定要竄改的情資 UID；未提供時預設竄改最新一筆。",
    )
    new_target_type: str = Field(default="Civilian_Ambulance")
    lat_offset: float = Field(default=0.0045)
    forge_hash: bool = Field(
        default=True,
        description="True 代表連同資料庫內的 payload_hash 一併偽造覆寫（模擬進階內鬼 DBA）。",
    )


# ==============================================================================
# 核心 API 端點
# ==============================================================================

@app.get("/")
def root() -> Any:
    cop_html = STATIC_DIR / "cop.html"
    if cop_html.exists():
        return FileResponse(cop_html)
    return JSONResponse(
        {
            "service": "Zero-Trust Tactical COP Backend",
            "status": "RUNNING",
            "docs": "/docs",
            "audit_api": "/api/audit",
        }
    )


@app.post("/api/platoon/report")
def submit_platoon_report(req: ReportRequest) -> dict[str, Any]:
    """前線排部產出 CoT、透過 AID 簽章，並依連線與攻防狀態分流至雙軌架構。"""
    if req.unit_id not in PLATOON_AIDS:
        raise HTTPException(status_code=400, detail=f"未知單位：{req.unit_id}")

    aid = PLATOON_AIDS[req.unit_id]
    UNIT_SEQ[req.unit_id] += 1
    seq_no = UNIT_SEQ[req.unit_id]

    cot = create_cot_payload(
        unit_id=req.unit_id,
        target_type=req.target_type,
        lat=req.lat,
        lon=req.lon,
        seq_no=seq_no,
    )

    # 1. 終端安全晶片簽章（AID）
    t0 = time.perf_counter()
    signed_cot = aid.sign_cot(cot)
    sign_ms = (time.perf_counter() - t0) * 1000
    LATEST_METRICS["last_sign_ms"] = round(sign_ms, 4)

    # 2. 若該單位處於斷網分區（Network Partition），暫存至本地孤島微鏈
    if req.unit_id in PARTITIONED_UNITS:
        OFFLINE_QUEUES[req.unit_id].append(signed_cot)
        return {
            "status": "LOCAL_OFFLINE_QUEUED",
            "uid": cot["uid"],
            "unit_id": req.unit_id,
            "offline_queue_size": len(OFFLINE_QUEUES[req.unit_id]),
            "sign_ms": round(sign_ms, 4),
        }

    # 3. 旁路指紋廣播（Side-Channel Gossip）：排部透過 MANET 廣播 32-byte 指紋給周邊友軍
    GOSSIP_POOL[signed_cot["payload_hash"]] = {
        "uid": cot["uid"],
        "unit_id": req.unit_id,
        "seq_no": seq_no,
        "payload_hash": signed_cot["payload_hash"],
        "signature": signed_cot["signature"],
        "time": cot["time"],
    }
    PEER_REPLICAS[cot["uid"]] = json.loads(json.dumps(signed_cot))

    # 4. 攻防劇本：模擬中間層級（營部）蓄意隱匿／扣押下級回報
    if req.simulate_omission:
        return {
            "status": "OMITTED_BY_BATTALION",
            "uid": cot["uid"],
            "payload_hash": signed_cot["payload_hash"],
            "note": "營部已蓄意丟棄此情資，但 32-byte 指紋已透過旁路 Gossip 進入審計池。",
        }

    # 5. 軌道一（高速數據面）與軌道二（梅克爾樹狀態鏈上鏈）
    t_dp = time.perf_counter()
    ok, reason = TacticalAID.verify_cot(
        signed_cot, IDENTITY_REGISTRY[req.unit_id])
    if not ok:
        raise HTTPException(status_code=400, detail=f"簽章驗證失敗：{reason}")

    t_mk = time.perf_counter()
    block, tree = LEDGER.append_block(
        [signed_cot["payload_hash"]], block_type="MICRO_BATCH")
    merkle_ms = (time.perf_counter() - t_mk) * 1000
    proof = tree.get_proof(0)

    _insert_signed_cot(signed_cot, block["height"], proof)
    dp_ms = (time.perf_counter() - t_dp) * 1000

    LATEST_METRICS["last_data_plane_ms"] = round(dp_ms, 4)
    LATEST_METRICS["last_merkle_commit_ms"] = round(merkle_ms, 4)

    return {
        "status": "COMMITTED",
        "uid": cot["uid"],
        "block_height": block["height"],
        "merkle_root": block["merkle_root"],
        "payload_hash": signed_cot["payload_hash"],
        "metrics_ms": {
            "aid_sign_ms": round(sign_ms, 4),
            "merkle_commit_ms": round(merkle_ms, 4),
            "total_data_plane_ms": round(dp_ms, 4),
        },
    }


@app.get("/api/audit")
def run_continuous_audit() -> dict[str, Any]:
    """
    中央指揮所背景連續審計引擎：
    1. 驗證整條狀態鏈完整性（prev_hash、Merkle Root、營部簽章）。
    2. 逐筆對 SQLite 明文資料庫重算 SHA-256、驗證基層 AID 簽章與 Merkle Proof。
    3. 比對旁路 Gossip 指紋池與狀態鏈，揪出中間層級惡意隱匿的回報。
    """
    chain_ok, chain_errors = LEDGER.verify_chain(IDENTITY_REGISTRY)
    committed_hashes = LEDGER.get_all_committed_hashes()

    records: list[dict[str, Any]] = []
    tampered_count = 0

    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM cop_intel ORDER BY rowid ASC").fetchall()

    for row in rows:
        reconstructed_payload = {
            "uid": row["uid"],
            "unit_id": row["unit_id"],
            "seq_no": row["seq_no"],
            "target_type": row["target_type"],
            "lat": row["lat"],
            "lon": row["lon"],
            "time": row["time"],
            "start": row["start"],
            "stale": row["stale"],
        }
        signed_obj = {
            "signer_id": row["unit_id"],
            "payload": reconstructed_payload,
            "payload_hash": row["payload_hash"],
            "signature": row["signature"],
        }

        pub_pem = IDENTITY_REGISTRY.get(row["unit_id"], "")
        sig_ok, sig_reason = TacticalAID.verify_cot(signed_obj, pub_pem)

        recomputed_hash = compute_cot_hash(reconstructed_payload)
        blk = LEDGER.get_block(row["block_height"])
        proof = json.loads(row["merkle_proof"]) if row["merkle_proof"] else []
        merkle_ok = (
            blk is not None
            and MerkleTree.verify_proof(recomputed_hash, proof, blk["merkle_root"])
        )

        if sig_ok and merkle_ok:
            audit_status = "VERIFIED"
            alert_reason = None
        else:
            audit_status = "TAMPERED"
            tampered_count += 1
            reasons = []
            if not sig_ok:
                reasons.append(sig_reason)
            if not merkle_ok:
                reasons.append("MERKLE_PROOF_MISMATCH")
            alert_reason = " | ".join(reasons)

        records.append(
            {
                **reconstructed_payload,
                "db_payload_hash": row["payload_hash"],
                "recomputed_hash": recomputed_hash,
                "block_height": row["block_height"],
                "audit_status": audit_status,
                "alert_reason": alert_reason,
            }
        )

    # 旁路隱匿偵測：存在於 Gossip 指紋池，卻未被營部收錄進任何區塊
    omissions: list[dict[str, Any]] = []
    for h, info in GOSSIP_POOL.items():
        if h not in committed_hashes:
            pub_pem = IDENTITY_REGISTRY.get(info["unit_id"], "")
            if TacticalAID.verify_digest(h, info["signature"], pub_pem):
                omissions.append(
                    {
                        **info,
                        "alert_type": "OMISSION_DETECTED",
                        "detail": "偵測到有效基層指紋存在於旁路網路，但未納入營部梅克爾匯總。",
                    }
                )

    return {
        "chain_integrity": {"valid": chain_ok, "errors": chain_errors},
        "block_height": LEDGER.latest_block["height"],
        "latest_merkle_root": LEDGER.latest_block["merkle_root"],
        "summary": {
            "total_records": len(records),
            "verified_count": len(records) - tampered_count,
            "tampered_count": tampered_count,
            "omission_count": len(omissions),
        },
        "partitioned_units": sorted(PARTITIONED_UNITS),
        "offline_queues": {uid: len(q) for uid, q in OFFLINE_QUEUES.items()},
        "metrics_ms": LATEST_METRICS,
        "records": records,
        "omissions": omissions,
    }


@app.post("/api/demo/tamper_dba")
def simulate_dba_tamper(req: TamperRequest) -> dict[str, Any]:
    """模擬受滲透之特權資料庫管理者（Rogue DBA）直接對 SQLite 執行 UPDATE 竄改。"""
    with get_db() as conn:
        if req.uid:
            row = conn.execute(
                "SELECT * FROM cop_intel WHERE uid = ?", (req.uid,)
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM cop_intel ORDER BY rowid DESC LIMIT 1"
            ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="資料庫內無可供竄改的情資。")

        new_lat = round(float(row["lat"]) + req.lat_offset, 6)
        forged_payload = {
            "uid": row["uid"],
            "unit_id": row["unit_id"],
            "seq_no": row["seq_no"],
            "target_type": req.new_target_type,
            "lat": new_lat,
            "lon": row["lon"],
            "time": row["time"],
            "start": row["start"],
            "stale": row["stale"],
        }
        new_hash = compute_cot_hash(
            forged_payload) if req.forge_hash else row["payload_hash"]

        conn.execute(
            """
            UPDATE cop_intel
            SET target_type = ?, lat = ?, payload_hash = ?
            WHERE uid = ?
            """,
            (req.new_target_type, new_lat, new_hash, row["uid"]),
        )
        conn.commit()

    return {
        "status": "DBA_SQL_EXECUTED",
        "tampered_uid": row["uid"],
        "old_target_type": row["target_type"],
        "new_target_type": req.new_target_type,
        "old_lat": row["lat"],
        "new_lat": new_lat,
        "forged_hash_column": req.forge_hash,
    }


@app.post("/api/demo/restore/{uid}")
def restore_from_honest_peer(uid: str) -> dict[str, Any]:
    """偵測竄改後，向誠實友軍節點拉取原始簽章副本，驗證通過後覆寫還原 SQLite。"""
    replica = PEER_REPLICAS.get(uid)
    if not replica:
        raise HTTPException(status_code=404, detail=f"找不到 {uid} 的友軍副本。")

    pub_pem = IDENTITY_REGISTRY[replica["signer_id"]]
    ok, reason = TacticalAID.verify_cot(replica, pub_pem)
    if not ok:
        raise HTTPException(status_code=500, detail=f"副本驗證失敗：{reason}")

    p = replica["payload"]
    with get_db() as conn:
        conn.execute(
            """
            UPDATE cop_intel
            SET target_type = ?, lat = ?, lon = ?, payload_hash = ?, signature = ?
            WHERE uid = ?
            """,
            (
                p["target_type"],
                p["lat"],
                p["lon"],
                replica["payload_hash"],
                replica["signature"],
                uid,
            ),
        )
        conn.commit()

    return {"status": "RESTORED_FROM_HONEST_PEER", "uid": uid}


@app.post("/api/demo/partition/{unit_id}")
def trigger_network_partition(unit_id: str) -> dict[str, Any]:
    """模擬特定前線單位遭電磁干擾進入斷網孤島狀態。"""
    if unit_id not in PLATOON_AIDS:
        raise HTTPException(status_code=400, detail=f"未知單位：{unit_id}")
    PARTITIONED_UNITS.add(unit_id)
    return {
        "status": "PARTITIONED",
        "unit_id": unit_id,
        "partitioned_units": sorted(PARTITIONED_UNITS),
    }


@app.post("/api/demo/rejoin/{unit_id}")
def trigger_network_rejoin(unit_id: str) -> dict[str, Any]:
    """模擬通訊復原，將孤島單位本地累積之簽章情資以單一 Rejoin 梅克爾區塊合併上鏈。"""
    if unit_id not in PLATOON_AIDS:
        raise HTTPException(status_code=400, detail=f"未知單位：{unit_id}")

    PARTITIONED_UNITS.discard(unit_id)
    queued = OFFLINE_QUEUES[unit_id]
    if not queued:
        return {"status": "REJOINED_EMPTY", "unit_id": unit_id, "merged_count": 0}

    pub_pem = IDENTITY_REGISTRY[unit_id]
    valid_items: list[dict[str, Any]] = []
    for item in queued:
        ok, _ = TacticalAID.verify_cot(item, pub_pem)
        if ok:
            valid_items.append(item)

    leaf_hashes = [item["payload_hash"] for item in valid_items]
    block, tree = LEDGER.append_block(leaf_hashes, block_type="REJOIN_MERGE")

    for idx, item in enumerate(valid_items):
        p = item["payload"]
        GOSSIP_POOL[item["payload_hash"]] = {
            "uid": p["uid"],
            "unit_id": unit_id,
            "seq_no": p["seq_no"],
            "payload_hash": item["payload_hash"],
            "signature": item["signature"],
            "time": p["time"],
        }
        PEER_REPLICAS[p["uid"]] = json.loads(json.dumps(item))
        _insert_signed_cot(item, block["height"], tree.get_proof(idx))

    OFFLINE_QUEUES[unit_id] = []
    return {
        "status": "REJOIN_MERGED",
        "unit_id": unit_id,
        "merged_count": len(valid_items),
        "block_height": block["height"],
        "merkle_root": block["merkle_root"],
    }


@app.get("/api/blocks")
def get_blockchain() -> dict[str, Any]:
    return {"height": LEDGER.latest_block["height"], "blocks": LEDGER.blocks}


@app.post("/api/demo/reset")
def reset_demo() -> dict[str, Any]:
    """一鍵重置資料庫、狀態鏈、旁路池與斷網狀態，方便現場重複展示。"""
    init_db()
    LEDGER.reset()
    for uid in PLATOON_IDS:
        UNIT_SEQ[uid] = 0
        OFFLINE_QUEUES[uid] = []
    GOSSIP_POOL.clear()
    PEER_REPLICAS.clear()
    PARTITIONED_UNITS.clear()
    return {"status": "RESET_COMPLETE", "block_height": 0}

# ==============================================================================
# 真實 WinTAK / ATAK 標準 CoT XML 接收器（TCP 8087 & UDP 6969）
# ==============================================================================


TAK_TCP_PORT = 8087
TAK_UDP_PORT = 6970
TAK_CHAT_MCAST_GROUP = "224.10.10.1"
TAK_CHAT_MCAST_PORT = 17015
RECENT_TAK_UIDS: dict[str, float] = {}


def _ingest_cot_xml_packet(xml_str: str, source_addr: str) -> None:
    parsed = parse_cot_xml(xml_str, PLATOON_IDS)
    if not parsed:
        return

    raw_uid = parsed["raw_uid"] or f"{parsed['lat']},{parsed['lon']}"
    now = time.time()
    # 自身位置心跳每 15 秒收一筆即可；手動標記不節流直接上鏈
    cooldown = 15.0 if raw_uid.startswith("S-1-5-21-") else 1.0
    if now - RECENT_TAK_UIDS.get(raw_uid, 0.0) < cooldown:
        return
    RECENT_TAK_UIDS[raw_uid] = now

    req = ReportRequest(
        unit_id=parsed["unit_id"],
        target_type=f"TAK:{parsed['target_type']}",
        lat=parsed["lat"],
        lon=parsed["lon"],
        simulate_omission=False,
    )
    res = submit_platoon_report(req)
    print(
        f"[TAK-INGEST] 來源={source_addr} | UID={raw_uid} | "
        f"目標={parsed['target_type']} | 座標=({parsed['lat']}, {parsed['lon']}) | "
        f"Block #{res.get('block_height', '-')}"
    )


async def _handle_tak_tcp_client(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    peer = str(writer.get_extra_info("peername"))
    buffer = ""
    try:
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                break
            buffer += chunk.decode("utf-8", errors="ignore")
            events, buffer = extract_cot_events(buffer)
            for ev in events:
                _ingest_cot_xml_packet(ev, f"TCP:{peer}")
    except Exception:
        pass
    finally:
        writer.close()
        await writer.wait_closed()


class _TakUdpProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        text = data.decode("utf-8", errors="ignore")
        events, _ = extract_cot_events(text)
        for ev in events:
            _ingest_cot_xml_packet(ev, f"UDP:{addr[0]}:{addr[1]}")


@app.on_event("startup")
async def start_tak_listeners() -> None:
    loop = asyncio.get_running_loop()
    tcp_server = await asyncio.start_server(
        _handle_tak_tcp_client, "127.0.0.1", TAK_TCP_PORT
    )
    # 1. 收本機位置心跳 (6970)
    udp_transport, _ = await loop.create_datagram_endpoint(
        _TakUdpProtocol, local_addr=("127.0.0.1", TAK_UDP_PORT)
    )
    # 2. 收 WinTAK Send To -> Teams (Cyan) 群播標記 (224.10.10.1:17012)
    mcast_sock = socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    mcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mcast_sock.bind(("", TAK_CHAT_MCAST_PORT))
    mreq = struct.pack("4sl", socket.inet_aton(
        TAK_CHAT_MCAST_GROUP), socket.INADDR_ANY)
    mcast_sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    mcast_sock.setblocking(False)
    mcast_transport, _ = await loop.create_datagram_endpoint(
        _TakUdpProtocol, sock=mcast_sock
    )

    app.state.tak_tcp_server = tcp_server
    app.state.tak_udp_transport = udp_transport
    app.state.tak_mcast_transport = mcast_transport
    print(
        f"[TAK-LISTENER] 就緒 -> UDP:{TAK_UDP_PORT} + Teams群播 {TAK_CHAT_MCAST_GROUP}:{TAK_CHAT_MCAST_PORT}")
