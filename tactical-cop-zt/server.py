from __future__ import annotations

import asyncio
import json
import os
import socket
import sqlite3
import struct
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.cot_xml import callsign_to_unit, extract_cot_events, parse_cot_xml
from core.crypto_core import (
    MerkleTree,
    TacticalAID,
    compute_cot_hash,
    create_cot_payload,
)
from core.ledger import TrustLedger

# ==============================================================================
# 路徑、設定與系統初始化
# ==============================================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("TCOP_DATA_DIR", BASE_DIR / "data"))
STATIC_DIR = BASE_DIR / "static"
DB_PATH = DATA_DIR / "cop_intel.db"
CHAIN_PATH = DATA_DIR / "trust_chain.jsonl"
KEY_DIR = DATA_DIR / "keys"
REPLICA_PATH = DATA_DIR / "peer_replicas.jsonl"

# 信任面微批次聚合參數：每 BATCH_INTERVAL_S 秒或累積 BATCH_MAX_LEAVES 筆即建樹上鏈
BATCH_INTERVAL_S = float(os.environ.get("TCOP_BATCH_INTERVAL_S", "0.5"))
BATCH_MAX_LEAVES = int(os.environ.get("TCOP_BATCH_MAX_LEAVES", "256"))
# 超過此時間仍未錨定之資料視為異常（3 個批次週期，下限 2 秒）
COMMIT_TIMEOUT_S = max(2.0, BATCH_INTERVAL_S * 3)
# 嚴格身分模式：無法判定發報終端時拒收（預設關閉，改以 fallback 標記）
STRICT_IDENTITY = os.environ.get("TCOP_STRICT_IDENTITY", "0") == "1"
# 測試時可停用 TAK 埠監聽
DISABLE_TAK = os.environ.get("TCOP_DISABLE_TAK", "0") == "1"
# 印出被過濾／去重的 TAK 封包（排查用）
TAK_DEBUG = os.environ.get("TCOP_TAK_DEBUG", "0") == "1"
# 終端自身定位：位置未變時，最少每隔此秒數記錄一次存活心跳
HEARTBEAT_KEEPALIVE_S = float(os.environ.get("TCOP_HEARTBEAT_KEEPALIVE_S", "60"))

DATA_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Zero-Trust Tactical COP System", version="1.1.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# 原型以後端軟體金鑰代簽（模擬終端 AID）；金鑰持久化以便重啟後仍可驗證歷史
PLATOON_IDS = ["Platoon-1", "Platoon-2", "Platoon-3"]
PLATOON_AIDS: dict[str, TacticalAID] = {
    uid: TacticalAID.load_or_create(uid, KEY_DIR) for uid in PLATOON_IDS
}
BATTALION_AID = TacticalAID.load_or_create("Battalion-HQ", KEY_DIR)

IDENTITY_REGISTRY: dict[str, str] = {
    uid: aid.public_key_pem for uid, aid in PLATOON_AIDS.items()
}
IDENTITY_REGISTRY[BATTALION_AID.unit_id] = BATTALION_AID.public_key_pem

FRESH_CHAIN = not CHAIN_PATH.exists() or CHAIN_PATH.stat().st_size == 0
LEDGER = TrustLedger(CHAIN_PATH, BATTALION_AID)

# 全域狀態鎖：保護帳本、待錨定佇列與資料庫寫入順序
STATE_LOCK = threading.RLock()

# 模擬執行期狀態
UNIT_SEQ: dict[str, int] = {uid: 0 for uid in PLATOON_IDS}
GOSSIP_POOL: dict[str, dict[str, Any]] = {}
PEER_REPLICAS: dict[str, dict[str, Any]] = {}
PARTITIONED_UNITS: set[str] = set()
OFFLINE_QUEUES: dict[str, list[dict[str, Any]]] = {uid: [] for uid in PLATOON_IDS}
PENDING: dict[str, dict[str, Any]] = {}  # uid -> {"signed_cot", "enqueued_at"}
DEVICE_BINDINGS: dict[str, str] = {}      # TAK 終端 uid -> AID 單位
LATEST_METRICS: dict[str, float] = {
    "last_sign_ms": 0.0,
    "last_data_plane_ms": 0.0,
    "last_merkle_commit_ms": 0.0,
    "last_batch_size": 0,
}


# ==============================================================================
# 模擬「誠實友軍副本」儲存（與 SQLite 分離的追加式檔案）
# 注意：仍位於同一主機與程序管理域，僅模擬獨立副本，不代表真正跨節點。
# ==============================================================================

def _append_replica(signed_cot: dict[str, Any]) -> None:
    uid = signed_cot["payload"]["uid"]
    PEER_REPLICAS[uid] = json.loads(json.dumps(signed_cot))
    with REPLICA_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(signed_cot, ensure_ascii=False, separators=(",", ":")) + "\n")


def _load_replicas() -> None:
    PEER_REPLICAS.clear()
    if not REPLICA_PATH.exists():
        return
    with REPLICA_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                PEER_REPLICAS[item["payload"]["uid"]] = item
            except (json.JSONDecodeError, KeyError, TypeError):
                continue


# ==============================================================================
# SQLite 明文資料庫（模擬可遭特權 DBA 竄改的營部／戰情資料庫）
# ==============================================================================

DB_COLUMNS = (
    "uid", "unit_id", "seq_no", "target_type", "lat", "lon", "time", "start",
    "stale", "ext", "payload_hash", "signature", "block_height", "leaf_index",
    "merkle_proof",
)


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


def init_db(clear: bool = False) -> None:
    with get_db() as conn:
        existing = {r["name"] for r in conn.execute("PRAGMA table_info(cop_intel)")}
        if existing and not set(DB_COLUMNS).issubset(existing):
            # 舊版 schema（無 ext / leaf_index）且舊金鑰已不存在，舊資料無法驗證：重建
            conn.execute("DROP TABLE cop_intel")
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
                ext TEXT NOT NULL DEFAULT '{}',
                payload_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                block_height INTEGER,
                leaf_index INTEGER,
                merkle_proof TEXT
            )
            """
        )
        if clear:
            conn.execute("DELETE FROM cop_intel")


def _row_values(
    signed_cot: dict[str, Any],
    block_height: int | None,
    leaf_index: int | None,
    proof: list[dict[str, str]] | None,
) -> tuple[Any, ...]:
    p = signed_cot["payload"]
    return (
        p["uid"], p["unit_id"], p["seq_no"], p["target_type"], p["lat"], p["lon"],
        p["time"], p["start"], p["stale"],
        json.dumps(p.get("ext", {}), sort_keys=True, ensure_ascii=False),
        signed_cot["payload_hash"], signed_cot["signature"],
        block_height, leaf_index,
        json.dumps(proof) if proof is not None else None,
    )


def _upsert_signed_cot(
    conn: sqlite3.Connection,
    signed_cot: dict[str, Any],
    block_height: int | None = None,
    leaf_index: int | None = None,
    proof: list[dict[str, str]] | None = None,
) -> None:
    conn.execute(
        f"INSERT OR REPLACE INTO cop_intel ({', '.join(DB_COLUMNS)}) "
        f"VALUES ({', '.join('?' * len(DB_COLUMNS))})",
        _row_values(signed_cot, block_height, leaf_index, proof),
    )


def _restore_sequence_numbers() -> None:
    """依帳本與友軍副本（而非可遭竄改的資料庫）回復各單位序號，避免重啟後 uid 衝突。"""
    uids = set(LEDGER.get_committed_uid_map()) | set(PEER_REPLICAS)
    for uid in uids:
        unit, _, seq = uid.rpartition("-")
        if unit in UNIT_SEQ and seq.isdigit():
            UNIT_SEQ[unit] = max(UNIT_SEQ[unit], int(seq))


# 啟動：新帳本則清空舊資料（舊資料無對應承諾）；既有帳本則延續
init_db(clear=FRESH_CHAIN)
if FRESH_CHAIN and REPLICA_PATH.exists():
    REPLICA_PATH.write_text("", encoding="utf-8")
_load_replicas()
_restore_sequence_numbers()

_startup_ok, _startup_errors = LEDGER.verify_chain(IDENTITY_REGISTRY)
if not _startup_ok:
    print(f"[LEDGER] ⚠ 啟動時帳本驗證失敗（保留證據，不自動重置）：{_startup_errors[:5]}")
else:
    print(f"[LEDGER] 已載入帳本，高度 {LEDGER.latest_block['height']}，驗證通過。")


# ==============================================================================
# 信任面：微批次梅克爾聚合（與數據面解耦）
# ==============================================================================

def flush_pending(block_type: str = "MICRO_BATCH") -> dict[str, Any] | None:
    """將待錨定佇列打包為單一梅克爾區塊上鏈，並回填資料庫錨定資訊。"""
    with STATE_LOCK:
        if not PENDING:
            return None
        items = list(PENDING.items())
        uids = [uid for uid, _ in items]
        hashes = [v["signed_cot"]["payload_hash"] for _, v in items]

        t0 = time.perf_counter()
        block, tree = LEDGER.append_block(hashes, block_type=block_type, leaf_uids=uids)
        with get_db() as conn:
            for idx, uid in enumerate(uids):
                conn.execute(
                    "UPDATE cop_intel SET block_height = ?, leaf_index = ?, merkle_proof = ? WHERE uid = ?",
                    (block["height"], idx, json.dumps(tree.get_proof(idx)), uid),
                )
        commit_ms = (time.perf_counter() - t0) * 1000
        PENDING.clear()

        LATEST_METRICS["last_merkle_commit_ms"] = round(commit_ms, 4)
        LATEST_METRICS["last_batch_size"] = len(uids)
        return block


async def _batch_loop() -> None:
    while True:
        await asyncio.sleep(BATCH_INTERVAL_S)
        try:
            await asyncio.to_thread(flush_pending)
        except Exception as exc:  # 背景任務不可中斷
            print(f"[TRUST-PLANE] 批次提交失敗：{exc!r}")


# ==============================================================================
# API 請求模型
# ==============================================================================

class ReportRequest(BaseModel):
    unit_id: str = Field(default="Platoon-1")
    target_type: str = Field(default="Enemy_Tank")
    lat: float = Field(default=25.017300, ge=-90, le=90)
    lon: float = Field(default=121.539800, ge=-180, le=180)
    simulate_omission: bool = Field(
        default=False,
        description="若為 True，模擬營部蓄意扣押此筆回報不寫入 COP 與帳本，但排部已透過旁路 Gossip 廣播指紋。",
    )
    commit_now: bool = Field(
        default=False,
        description="若為 True，立即觸發一次微批次提交並回傳區塊高度（測試／展示用）。",
    )


class TamperRequest(BaseModel):
    uid: str | None = Field(default=None, description="指定要竄改的情資 UID；未提供時預設竄改最新一筆。")
    new_target_type: str = Field(default="Civilian_Ambulance")
    lat_offset: float = Field(default=0.0045)
    forge_hash: bool = Field(
        default=True,
        description="True 代表連同資料庫內的 payload_hash 一併偽造覆寫（模擬進階內鬼 DBA）。",
    )


class DeleteRequest(BaseModel):
    uid: str | None = Field(default=None, description="指定要刪除的情資 UID；未提供時預設刪除最新一筆。")


# ==============================================================================
# 核心處理流程
# ==============================================================================

def process_report(
    unit_id: str,
    target_type: str,
    lat: float,
    lon: float,
    simulate_omission: bool = False,
    commit_now: bool = False,
    ext: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if unit_id not in PLATOON_AIDS:
        raise HTTPException(status_code=400, detail=f"未知單位：{unit_id}")

    with STATE_LOCK:
        aid = PLATOON_AIDS[unit_id]
        UNIT_SEQ[unit_id] += 1
        seq_no = UNIT_SEQ[unit_id]

        cot = create_cot_payload(
            unit_id=unit_id, target_type=target_type, lat=lat, lon=lon,
            seq_no=seq_no, ext=ext,
        )

        # 1. AID 簽章（原型：後端軟體金鑰代簽）
        t0 = time.perf_counter()
        signed_cot = aid.sign_cot(cot)
        sign_ms = (time.perf_counter() - t0) * 1000
        LATEST_METRICS["last_sign_ms"] = round(sign_ms, 4)

        # 2. 斷網分區：暫存本地離線佇列
        if unit_id in PARTITIONED_UNITS:
            OFFLINE_QUEUES[unit_id].append(signed_cot)
            return {
                "status": "LOCAL_OFFLINE_QUEUED",
                "uid": cot["uid"],
                "unit_id": unit_id,
                "offline_queue_size": len(OFFLINE_QUEUES[unit_id]),
                "sign_ms": round(sign_ms, 4),
            }

        # 3. 旁路指紋廣播（模擬）：指紋 + 簽章 + 序號，約 150 Bytes（非僅 32 Bytes）
        GOSSIP_POOL[signed_cot["payload_hash"]] = {
            "uid": cot["uid"],
            "unit_id": unit_id,
            "seq_no": seq_no,
            "payload_hash": signed_cot["payload_hash"],
            "signature": signed_cot["signature"],
            "time": cot["time"],
        }
        _append_replica(signed_cot)

        # 4. 攻防劇本：模擬中間層級蓄意扣押
        if simulate_omission:
            return {
                "status": "OMITTED_BY_BATTALION",
                "uid": cot["uid"],
                "payload_hash": signed_cot["payload_hash"],
                "note": "營部已扣押此情資，但其指紋與簽章已透過旁路 Gossip 進入審計池。",
            }

        # 5. 數據面：驗章後立即寫入 COP 資料庫（不等待上鏈）
        t_dp = time.perf_counter()
        ok, reason = TacticalAID.verify_cot(signed_cot, IDENTITY_REGISTRY[unit_id])
        if not ok:
            raise HTTPException(status_code=400, detail=f"簽章驗證失敗：{reason}")
        with get_db() as conn:
            _upsert_signed_cot(conn, signed_cot)
        dp_ms = (time.perf_counter() - t_dp) * 1000
        LATEST_METRICS["last_data_plane_ms"] = round(dp_ms, 4)

        # 6. 信任面：進入微批次待錨定佇列
        PENDING[cot["uid"]] = {"signed_cot": signed_cot, "enqueued_at": time.time()}
        block = None
        if commit_now or len(PENDING) >= BATCH_MAX_LEAVES:
            block = flush_pending()

    resp: dict[str, Any] = {
        "status": "COMMITTED" if block else "ACCEPTED_PENDING_COMMIT",
        "uid": cot["uid"],
        "payload_hash": signed_cot["payload_hash"],
        "block_height": block["height"] if block else None,
        "merkle_root": block["merkle_root"] if block else None,
        "metrics_ms": {
            "aid_sign_ms": round(sign_ms, 4),
            "total_data_plane_ms": round(dp_ms, 4),
            "batch_interval_s": BATCH_INTERVAL_S,
        },
    }
    return resp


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
    return process_report(
        unit_id=req.unit_id,
        target_type=req.target_type,
        lat=req.lat,
        lon=req.lon,
        simulate_omission=req.simulate_omission,
        commit_now=req.commit_now,
        ext={"identity_source": "api"},
    )


@app.post("/api/ledger/flush")
def force_flush() -> dict[str, Any]:
    """立即將待錨定佇列提交為一個區塊（測試／展示用）。"""
    block = flush_pending()
    if not block:
        return {"status": "NOTHING_PENDING", "block_height": LEDGER.latest_block["height"]}
    return {"status": "COMMITTED", "block_height": block["height"], "leaf_count": block["leaf_count"]}


@app.get("/api/audit")
def run_continuous_audit() -> dict[str, Any]:
    """
    中央指揮所連續審計：
    1. 驗證狀態鏈完整性（高度、prev_hash、leaf_count、Merkle Root、聚合者簽章）。
    2. 逐筆對 SQLite 重算 SHA-256、驗證 AID 簽章與 Merkle Proof。
    3. 比對帳本承諾與資料庫：已上鏈卻從資料庫消失者 → MISSING_RECORD。
    4. 比對旁路 Gossip 指紋池與帳本：有指紋卻未上鏈者 → OMISSION_DETECTED。
    """
    with STATE_LOCK:
        chain_ok, chain_errors = LEDGER.verify_chain(IDENTITY_REGISTRY)
        committed_hashes = LEDGER.get_all_committed_hashes()
        committed_uids = LEDGER.get_committed_uid_map()
        pending_snapshot = {uid: v["enqueued_at"] for uid, v in PENDING.items()}
        pending_hashes = {v["signed_cot"]["payload_hash"] for v in PENDING.values()}
        gossip_snapshot = list(GOSSIP_POOL.items())
        with get_db() as conn:
            rows = conn.execute("SELECT * FROM cop_intel ORDER BY rowid ASC").fetchall()

    now = time.time()
    records: list[dict[str, Any]] = []
    db_uids: set[str] = set()
    counts = {"VERIFIED": 0, "PENDING_COMMIT": 0, "TAMPERED": 0, "MISSING_RECORD": 0}

    for row in rows:
        db_uids.add(row["uid"])
        reasons: list[str] = []
        try:
            ext = json.loads(row["ext"] or "{}")
            if not isinstance(ext, dict):
                raise ValueError
        except (json.JSONDecodeError, ValueError):
            ext = {}
            reasons.append("INVALID_EXT_FIELD")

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
            "ext": ext,
        }
        signed_obj = {
            "signer_id": row["unit_id"],
            "payload": reconstructed_payload,
            "payload_hash": row["payload_hash"],
            "signature": row["signature"],
        }

        pub_pem = IDENTITY_REGISTRY.get(row["unit_id"], "")
        sig_ok, sig_reason = TacticalAID.verify_cot(signed_obj, pub_pem)
        if not sig_ok:
            reasons.append(sig_reason)
        recomputed_hash = compute_cot_hash(reconstructed_payload)

        if row["block_height"] is None:
            enq = pending_snapshot.get(row["uid"])
            if enq is not None and now - enq <= COMMIT_TIMEOUT_S:
                status_hint = "PENDING_COMMIT"
            elif row["uid"] in committed_uids:
                reasons.append("COMMITMENT_REFERENCE_REMOVED")   # 錨定欄位遭清除
                status_hint = "TAMPERED"
            else:
                reasons.append("NO_LEDGER_COMMITMENT")           # 無任何鏈上承諾之資料
                status_hint = "TAMPERED"
        else:
            blk = LEDGER.get_block(row["block_height"])
            try:
                proof = json.loads(row["merkle_proof"]) if row["merkle_proof"] else []
            except json.JSONDecodeError:
                proof = []
            merkle_ok = blk is not None and MerkleTree.verify_proof(
                recomputed_hash, proof, blk["merkle_root"]
            )
            if not merkle_ok:
                reasons.append("MERKLE_PROOF_MISMATCH")
            status_hint = "VERIFIED"

        if reasons:
            audit_status = "TAMPERED"
        else:
            audit_status = status_hint
        counts[audit_status] += 1

        records.append(
            {
                **reconstructed_payload,
                "db_payload_hash": row["payload_hash"],
                "recomputed_hash": recomputed_hash,
                "block_height": row["block_height"],
                "audit_status": audit_status,
                "alert_reason": " | ".join(reasons) if reasons else None,
            }
        )

    # 刪除偵測：帳本已承諾，但資料庫中已不存在
    for uid, committed_hash in committed_uids.items():
        if uid in db_uids:
            continue
        counts["MISSING_RECORD"] += 1
        replica = PEER_REPLICAS.get(uid)
        rp = replica["payload"] if replica and replica.get("payload_hash") == committed_hash else None
        loc = LEDGER.locate_uid(uid)
        records.append(
            {
                "uid": uid,
                "unit_id": rp["unit_id"] if rp else uid.rpartition("-")[0],
                "target_type": rp["target_type"] if rp else "(已刪除)",
                "lat": rp["lat"] if rp else None,
                "lon": rp["lon"] if rp else None,
                "db_payload_hash": None,
                "recomputed_hash": committed_hash,
                "block_height": loc[0]["height"] if loc else None,
                "audit_status": "MISSING_RECORD",
                "alert_reason": "COMMITTED_BUT_DELETED_FROM_DB",
            }
        )

    # 旁路隱匿偵測：存在於 Gossip 指紋池，卻未被收錄進任何區塊（且不在待錨定佇列）
    omissions: list[dict[str, Any]] = []
    for h, info in gossip_snapshot:
        if h in committed_hashes or h in pending_hashes:
            continue
        pub_pem = IDENTITY_REGISTRY.get(info["unit_id"], "")
        if TacticalAID.verify_digest(h, info["signature"], pub_pem):
            omissions.append(
                {
                    **info,
                    "alert_type": "OMISSION_DETECTED",
                    "detail": "有效基層指紋存在於旁路池，但未納入營部梅克爾匯總（模擬情境，不等於可判定蓄意）。",
                }
            )

    integrity_alerts = counts["TAMPERED"] + counts["MISSING_RECORD"]
    return {
        "chain_integrity": {"valid": chain_ok, "errors": chain_errors},
        "block_height": LEDGER.latest_block["height"],
        "latest_merkle_root": LEDGER.latest_block["merkle_root"],
        "summary": {
            "total_records": len(records),
            "verified_count": counts["VERIFIED"],
            "pending_count": counts["PENDING_COMMIT"],
            # 前端「Tampered」指標涵蓋所有完整性告警（竄改＋刪除）
            "tampered_count": integrity_alerts,
            "modified_count": counts["TAMPERED"],
            "missing_count": counts["MISSING_RECORD"],
            "omission_count": len(omissions),
        },
        "partitioned_units": sorted(PARTITIONED_UNITS),
        "offline_queues": {uid: len(q) for uid, q in OFFLINE_QUEUES.items()},
        "metrics_ms": LATEST_METRICS,
        "records": records,
        "omissions": omissions,
    }


@app.get("/api/ledger/verify_disk")
def verify_ledger_on_disk() -> dict[str, Any]:
    """重新從磁碟讀取 trust_chain.jsonl 驗證，偵測帳本檔案遭直接修改（未持有聚合者私鑰時）。"""
    with STATE_LOCK:
        disk = TrustLedger.__new__(TrustLedger)
        disk.chain_path = CHAIN_PATH
        disk.aggregator_aid = BATTALION_AID
        disk._load()
        ok, errors = disk.verify_chain(IDENTITY_REGISTRY)
        same_head = (
            bool(disk.blocks)
            and disk.blocks[-1]["block_hash"] == LEDGER.latest_block["block_hash"]
        )
    return {
        "disk_valid": ok,
        "errors": errors,
        "disk_height": disk.blocks[-1]["height"] if disk.blocks else None,
        "memory_height": LEDGER.latest_block["height"],
        "head_matches_memory": same_head,
    }


@app.post("/api/demo/tamper_dba")
def simulate_dba_tamper(req: TamperRequest) -> dict[str, Any]:
    """模擬受滲透之特權資料庫管理者（Rogue DBA）直接對 SQLite 執行 UPDATE 竄改。"""
    with get_db() as conn:
        if req.uid:
            row = conn.execute("SELECT * FROM cop_intel WHERE uid = ?", (req.uid,)).fetchone()
        else:
            row = conn.execute("SELECT * FROM cop_intel ORDER BY rowid DESC LIMIT 1").fetchone()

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
            "ext": json.loads(row["ext"] or "{}"),
        }
        new_hash = compute_cot_hash(forged_payload) if req.forge_hash else row["payload_hash"]

        conn.execute(
            "UPDATE cop_intel SET target_type = ?, lat = ?, payload_hash = ? WHERE uid = ?",
            (req.new_target_type, new_lat, new_hash, row["uid"]),
        )

    return {
        "status": "DBA_SQL_EXECUTED",
        "tampered_uid": row["uid"],
        "old_target_type": row["target_type"],
        "new_target_type": req.new_target_type,
        "old_lat": row["lat"],
        "new_lat": new_lat,
        "forged_hash_column": req.forge_hash,
    }


@app.post("/api/demo/delete_dba")
def simulate_dba_delete(req: DeleteRequest) -> dict[str, Any]:
    """模擬內鬼 DBA 直接 DELETE 一筆已上鏈情資（檢驗 MISSING_RECORD 偵測）。"""
    with get_db() as conn:
        if req.uid:
            row = conn.execute("SELECT uid FROM cop_intel WHERE uid = ?", (req.uid,)).fetchone()
        else:
            row = conn.execute("SELECT uid FROM cop_intel ORDER BY rowid DESC LIMIT 1").fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="資料庫內無可供刪除的情資。")
        conn.execute("DELETE FROM cop_intel WHERE uid = ?", (row["uid"],))
    return {"status": "DBA_SQL_DELETE_EXECUTED", "deleted_uid": row["uid"]}


@app.post("/api/demo/restore/{uid}")
def restore_from_honest_peer(uid: str) -> dict[str, Any]:
    """
    偵測竄改或刪除後，取用友軍副本並：
    1. 以 AID 公鑰驗證副本簽章；
    2. 確認副本指紋與「帳本」中該 uid 的已承諾指紋一致；
    3. 由帳本重建 block_height / leaf_index / merkle_proof 後覆寫資料庫（支援已刪除列）。
    """
    replica = PEER_REPLICAS.get(uid)
    if not replica:
        raise HTTPException(status_code=404, detail=f"找不到 {uid} 的友軍副本。")

    pub_pem = IDENTITY_REGISTRY.get(replica["signer_id"], "")
    ok, reason = TacticalAID.verify_cot(replica, pub_pem)
    if not ok:
        raise HTTPException(status_code=500, detail=f"副本驗證失敗：{reason}")

    with STATE_LOCK:
        loc = LEDGER.locate_uid(uid)
        if loc is not None:
            blk, idx, committed_hash, proof = loc
            if replica["payload_hash"] != committed_hash:
                raise HTTPException(status_code=409, detail="副本指紋與帳本承諾不一致，拒絕還原。")
            with get_db() as conn:
                _upsert_signed_cot(conn, replica, blk["height"], idx, proof)
            return {"status": "RESTORED_FROM_HONEST_PEER", "uid": uid, "block_height": blk["height"]}

        if uid in PENDING:
            with get_db() as conn:
                _upsert_signed_cot(conn, replica)
            return {"status": "RESTORED_PENDING_COMMIT", "uid": uid}

    raise HTTPException(status_code=409, detail=f"{uid} 尚未上鏈（可能遭扣押），無鏈上承諾可供比對。")


@app.post("/api/demo/partition/{unit_id}")
def trigger_network_partition(unit_id: str) -> dict[str, Any]:
    """模擬特定前線單位遭電磁干擾進入斷網孤島狀態。"""
    if unit_id not in PLATOON_AIDS:
        raise HTTPException(status_code=400, detail=f"未知單位：{unit_id}")
    PARTITIONED_UNITS.add(unit_id)
    return {"status": "PARTITIONED", "unit_id": unit_id, "partitioned_units": sorted(PARTITIONED_UNITS)}


@app.post("/api/demo/rejoin/{unit_id}")
def trigger_network_rejoin(unit_id: str) -> dict[str, Any]:
    """模擬通訊復原，將孤島單位本地累積之簽章情資以單一 REJOIN_MERGE 梅克爾區塊合併上鏈。"""
    if unit_id not in PLATOON_AIDS:
        raise HTTPException(status_code=400, detail=f"未知單位：{unit_id}")

    with STATE_LOCK:
        PARTITIONED_UNITS.discard(unit_id)
        queued = OFFLINE_QUEUES[unit_id]
        if not queued:
            return {"status": "REJOINED_EMPTY", "unit_id": unit_id, "merged_count": 0}

        pub_pem = IDENTITY_REGISTRY[unit_id]
        valid_items = [item for item in queued if TacticalAID.verify_cot(item, pub_pem)[0]]
        rejected = len(queued) - len(valid_items)
        OFFLINE_QUEUES[unit_id] = []
        if not valid_items:
            return {"status": "REJOINED_NO_VALID_ITEMS", "unit_id": unit_id, "merged_count": 0, "rejected": rejected}

        # 先提交線上待錨定資料，維持區塊順序
        flush_pending()

        leaf_hashes = [item["payload_hash"] for item in valid_items]
        leaf_uids = [item["payload"]["uid"] for item in valid_items]
        block, tree = LEDGER.append_block(leaf_hashes, block_type="REJOIN_MERGE", leaf_uids=leaf_uids)

        with get_db() as conn:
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
                _append_replica(item)
                _upsert_signed_cot(conn, item, block["height"], idx, tree.get_proof(idx))

    return {
        "status": "REJOIN_MERGED",
        "unit_id": unit_id,
        "merged_count": len(valid_items),
        "rejected": rejected,
        "block_height": block["height"],
        "merkle_root": block["merkle_root"],
    }


@app.get("/api/blocks")
def get_blockchain(limit: int = 100) -> dict[str, Any]:
    """回傳最新 limit 個區塊（依高度遞增），避免帳本變長後前端負載過重。"""
    limit = max(1, min(limit, 1000))
    with STATE_LOCK:
        blocks = LEDGER.blocks[-limit:]
        height = LEDGER.latest_block["height"]
    return {"height": height, "blocks": blocks}


@app.post("/api/demo/reset")
def reset_demo() -> dict[str, Any]:
    """一鍵重置資料庫、狀態鏈、旁路池與斷網狀態，方便現場重複展示（金鑰保留）。"""
    with STATE_LOCK:
        init_db(clear=True)
        LEDGER.reset()
        REPLICA_PATH.write_text("", encoding="utf-8")
        for uid in PLATOON_IDS:
            UNIT_SEQ[uid] = 0
            OFFLINE_QUEUES[uid] = []
        GOSSIP_POOL.clear()
        PEER_REPLICAS.clear()
        PARTITIONED_UNITS.clear()
        PENDING.clear()
        DEVICE_BINDINGS.clear()
        LAST_TAK_STATE.clear()  # 重置後，WinTAK 下一次重播可重新填入 COP
    return {"status": "RESET_COMPLETE", "block_height": 0}


# ==============================================================================
# 真實 WinTAK / ATAK 標準 CoT XML 接收器（TCP 8087 / UDP 6970 / 群播 17015）
# ==============================================================================

TAK_TCP_PORT = 8087
TAK_UDP_PORT = 6970
TAK_CHAT_MCAST_GROUP = "224.10.10.1"
TAK_CHAT_MCAST_PORT = 17015
# 去重狀態：TAK 事件 uid -> (內容指紋, 最後記錄時間)
LAST_TAK_STATE: dict[str, tuple[tuple[Any, ...], float]] = {}


def _tak_should_record(parsed: dict[str, Any], now: float) -> tuple[bool, str]:
    """
    WinTAK 會定期重播已分享的標記與自身定位；內容未改變的重播不應再產生新情資。
    - 標繪點位：同一 uid 且（類型、座標、呼號）未變 → 略過；有變動 → 視為更新並記錄。
    - 自身定位：位置變動即記錄；未變動則每 HEARTBEAT_KEEPALIVE_S 秒記錄一次存活心跳，
      且任何情況下最短間隔 15 秒。
    """
    key = parsed["raw_uid"] or f"{parsed['lat']},{parsed['lon']}"
    fingerprint = (parsed["cot_type"], parsed["lat"], parsed["lon"], parsed["callsign"])
    prev = LAST_TAK_STATE.get(key)

    if prev is not None:
        prev_fp, prev_t = prev
        elapsed = now - prev_t
        if parsed["is_self_report"]:
            if elapsed < 15.0:
                return False, "heartbeat_throttled"
            if prev_fp == fingerprint and elapsed < HEARTBEAT_KEEPALIVE_S:
                return False, "heartbeat_unchanged"
        else:
            if prev_fp == fingerprint:
                return False, "duplicate_rebroadcast"
            if elapsed < 1.0:
                return False, "marker_throttled"

    LAST_TAK_STATE[key] = (fingerprint, now)
    return True, "changed" if prev is not None else "new"


def resolve_signer(parsed: dict[str, Any]) -> tuple[str | None, str]:
    """
    依「發報終端」決定以哪一個 AID 簽章，回傳 (unit_id, identity_source)：
    1. 終端自身定位：以終端呼號（如 Platoon-1）對應，並建立 終端uid → 單位 綁定；
    2. 標繪點位：以 <link relation="p-p"> 父終端 uid 查綁定；
    3. 其次以 parent_callsign 對應；
    4. 皆無法判定：嚴格模式拒收，否則以 Platoon-1 代簽並標記為 fallback。
    """
    src_uid = parsed.get("src_device_uid") or ""
    if parsed.get("is_self_report"):
        unit = callsign_to_unit(parsed.get("callsign", ""), PLATOON_IDS)
        if unit and src_uid:
            DEVICE_BINDINGS[src_uid] = unit
            return unit, "device_binding"
        if src_uid in DEVICE_BINDINGS:
            return DEVICE_BINDINGS[src_uid], "device_binding"
    else:
        if src_uid in DEVICE_BINDINGS:
            return DEVICE_BINDINGS[src_uid], "device_binding"
        unit = callsign_to_unit(parsed.get("src_callsign", ""), PLATOON_IDS)
        if unit:
            if src_uid:
                DEVICE_BINDINGS[src_uid] = unit
            return unit, "parent_callsign"

    if STRICT_IDENTITY:
        return None, "rejected"
    return PLATOON_IDS[0], "fallback"


def _ingest_cot_xml_packet(xml_str: str, source_addr: str) -> None:
    parsed = parse_cot_xml(xml_str)
    if not parsed:
        if TAK_DEBUG:
            print(f"[TAK-DROP] 解析失敗或被過濾（來源={source_addr}）：{xml_str[:300]!r}")
        return

    raw_uid = parsed["raw_uid"] or f"{parsed['lat']},{parsed['lon']}"
    record, why = _tak_should_record(parsed, time.time())
    if not record:
        if TAK_DEBUG:
            print(f"[TAK-SKIP] {why} | UID={raw_uid} | {parsed['target_type']}")
        return

    unit_id, identity_source = resolve_signer(parsed)
    if unit_id is None:
        print(f"[TAK-REJECT] 無法判定發報終端身分：UID={raw_uid} 來源={source_addr}")
        return

    res = process_report(
        unit_id=unit_id,
        target_type=f"TAK:{parsed['target_type']}",
        lat=parsed["lat"],
        lon=parsed["lon"],
        ext={
            "cot_uid": parsed["raw_uid"],
            "cot_type": parsed["cot_type"],
            "cot_time": parsed["cot_time"],
            "raw_xml_sha256": parsed["raw_xml_sha256"],
            "src_device_uid": parsed["src_device_uid"],
            "identity_source": identity_source,
        },
    )
    print(
        f"[TAK-INGEST] 來源={source_addr} | UID={raw_uid} | 簽章身分={unit_id}({identity_source}) | "
        f"目標={parsed['target_type']} | 座標=({parsed['lat']}, {parsed['lon']}) | "
        f"{res.get('status')} -> {res.get('uid')}"
        f"{'（目標更新）' if why == 'changed' and not parsed['is_self_report'] else ''}"
    )


async def _handle_tak_tcp_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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
                await asyncio.to_thread(_ingest_cot_xml_packet, ev, f"TCP:{peer}")
    except Exception as exc:
        print(f"[TAK-TCP] 連線處理錯誤：{exc!r}")
    finally:
        writer.close()
        await writer.wait_closed()


class _TakUdpProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        text = data.decode("utf-8", errors="ignore")
        events, _ = extract_cot_events(text)
        for ev in events:
            try:
                _ingest_cot_xml_packet(ev, f"UDP:{addr[0]}:{addr[1]}")
            except Exception as exc:
                print(f"[TAK-UDP] 封包處理錯誤：{exc!r}")


@app.on_event("startup")
async def start_background_services() -> None:
    app.state.batch_task = asyncio.create_task(_batch_loop())
    print(f"[TRUST-PLANE] 微批次聚合啟動：每 {BATCH_INTERVAL_S}s 或滿 {BATCH_MAX_LEAVES} 筆建樹上鏈")

    if DISABLE_TAK:
        return

    loop = asyncio.get_running_loop()
    try:
        app.state.tak_tcp_server = await asyncio.start_server(
            _handle_tak_tcp_client, "127.0.0.1", TAK_TCP_PORT
        )
        # 1. 本機位置心跳 (6970)
        app.state.tak_udp_transport, _ = await loop.create_datagram_endpoint(
            _TakUdpProtocol, local_addr=("127.0.0.1", TAK_UDP_PORT)
        )
        # 2. WinTAK Send To -> Teams 群播標記
        mcast_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        mcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        mcast_sock.bind(("", TAK_CHAT_MCAST_PORT))
        mreq = struct.pack("4sl", socket.inet_aton(TAK_CHAT_MCAST_GROUP), socket.INADDR_ANY)
        mcast_sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        mcast_sock.setblocking(False)
        app.state.tak_mcast_transport, _ = await loop.create_datagram_endpoint(
            _TakUdpProtocol, sock=mcast_sock
        )
        print(
            f"[TAK-LISTENER] 就緒 -> TCP:{TAK_TCP_PORT} + UDP:{TAK_UDP_PORT} + "
            f"Teams群播 {TAK_CHAT_MCAST_GROUP}:{TAK_CHAT_MCAST_PORT}"
            f"{'（嚴格身分模式）' if STRICT_IDENTITY else ''}"
        )
    except OSError as exc:
        print(f"[TAK-LISTENER] ⚠ 監聽啟動失敗（API 仍可使用）：{exc!r}")
