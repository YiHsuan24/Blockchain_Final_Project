from __future__ import annotations

import asyncio
import json
import os
import socket
import sqlite3
import struct
import sys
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
from core.ledger import LedgerReadOnlyError, TrustLedger, leaf_input_for

# Windows 主控台或管線若非 UTF-8，遇到無法編碼的符號時以跳脫字元輸出，避免日誌導致程式中斷
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="backslashreplace")
    except Exception:
        pass

APP_VERSION = "1.2.0"  # v9：UID-Bound Merkle、持久化 Outbox、故障恢復、Demo 隔離、背景審計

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
# 待錨定超過此秒數仍未提交，於審計摘要中列為 stale_pending（非竄改）
COMMIT_TIMEOUT_S = max(2.0, BATCH_INTERVAL_S * 3)
# 後端背景審計週期（秒）
AUDIT_INTERVAL_S = float(os.environ.get("TCOP_AUDIT_INTERVAL_S", "1.0"))
# 背景審計中「重新讀取磁碟帳本完整驗證」的週期（秒）；偵測執行期間帳本檔遭直接修改
DISK_VERIFY_INTERVAL_S = float(os.environ.get("TCOP_DISK_VERIFY_INTERVAL_S", "30"))
# 嚴格身分模式：無法判定發報終端時拒收（預設關閉，改以 fallback 標記）
STRICT_IDENTITY = os.environ.get("TCOP_STRICT_IDENTITY", "0") == "1"
# 示範模式：允許重置、模擬 DBA 攻擊、扣押、斷網、還原等高權限操作（預設關閉）
DEMO_MODE = os.environ.get("TCOP_DEMO_MODE", "0") == "1"
# 測試時可停用 TAK 埠監聽
DISABLE_TAK = os.environ.get("TCOP_DISABLE_TAK", "0") == "1"
# 印出被過濾／去重的 TAK 封包（排查用）
TAK_DEBUG = os.environ.get("TCOP_TAK_DEBUG", "0") == "1"
# 終端自身定位：位置未變時，最少每隔此秒數記錄一次存活心跳
HEARTBEAT_KEEPALIVE_S = float(os.environ.get("TCOP_HEARTBEAT_KEEPALIVE_S", "60"))
# 故障注入點（僅供 tests/ 故障恢復實驗使用；正常執行請勿設定）
FAULT_POINT = os.environ.get("TCOP_FAULT_INJECT", "")

DATA_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Zero-Trust Tactical COP System", version=APP_VERSION)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _fault(point: str) -> None:
    """故障注入：在指定點立即終止程序（模擬斷電／當機），不執行任何清理。"""
    if FAULT_POINT == point:
        print(f"[FAULT-INJECT] 於 {point} 模擬程序中斷", flush=True)
        os._exit(77)


def require_demo_mode() -> None:
    """示範用高權限操作的隔離開關。注意：這是操作隔離，不是身分認證或 RBAC。"""
    if not DEMO_MODE:
        raise HTTPException(
            status_code=403,
            detail="Demo operations are disabled（請以 TCOP_DEMO_MODE=1 啟動服務）",
        )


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

# 全域狀態鎖：保護帳本、Outbox 提交流程與資料庫寫入順序
STATE_LOCK = threading.RLock()

# 模擬執行期狀態（仍在記憶體：Gossip 池、斷網佇列、終端綁定）
UNIT_SEQ: dict[str, int] = {uid: 0 for uid in PLATOON_IDS}
GOSSIP_POOL: dict[str, dict[str, Any]] = {}
PEER_REPLICAS: dict[str, dict[str, Any]] = {}
PARTITIONED_UNITS: set[str] = set()
OFFLINE_QUEUES: dict[str, list[dict[str, Any]]] = {uid: [] for uid in PLATOON_IDS}
DEVICE_BINDINGS: dict[str, str] = {}      # TAK 終端 uid -> AID 單位
LATEST_METRICS: dict[str, float] = {
    "last_sign_ms": 0.0,
    "last_data_plane_ms": 0.0,
    "last_merkle_commit_ms": 0.0,
    "last_batch_size": 0,
    "last_recovered": 0,
}
BACKGROUND_AUDIT: dict[str, Any] = {
    "last_run_at": None, "alerts": {}, "last_summary": None,
    "disk_checked_at": None, "disk_valid": None, "disk_errors": [],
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
        f.flush()
        os.fsync(f.fileno())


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
# SQLite：明文情資表 cop_intel ＋ 待錨定 Outbox 表 commit_outbox
# ==============================================================================

DB_COLUMNS = (
    "uid", "unit_id", "seq_no", "target_type", "lat", "lon", "time", "start",
    "stale", "ext", "payload_hash", "signature", "block_height", "leaf_index",
    "merkle_proof",
)
OUTBOX_PENDING = "PENDING"
OUTBOX_COMMITTED = "COMMITTED"
OUTBOX_CONFLICT = "CONFLICT"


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
            # v7 舊 schema（無 ext / leaf_index）且舊金鑰已不存在，舊資料無法驗證：重建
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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS commit_outbox (
                uid TEXT PRIMARY KEY,
                payload_hash TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('PENDING', 'COMMITTED', 'CONFLICT')),
                batch_tag TEXT,
                block_height INTEGER,
                created_at REAL NOT NULL,
                committed_at REAL,
                note TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_state ON commit_outbox(state, created_at)")
        if clear:
            conn.execute("DELETE FROM cop_intel")
            conn.execute("DELETE FROM commit_outbox")
        else:
            # v8 遷移：尚未錨定、也沒有 Outbox 紀錄的列 → 補登為 PENDING（提交前仍會重新驗章）
            conn.execute(
                """
                INSERT OR IGNORE INTO commit_outbox (uid, payload_hash, state, created_at, note)
                SELECT uid, payload_hash, 'PENDING', ?, 'MIGRATED_FROM_V8'
                FROM cop_intel WHERE block_height IS NULL
                """,
                (time.time(),),
            )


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


def _row_to_signed(row: sqlite3.Row) -> tuple[dict[str, Any] | None, str]:
    """由資料庫列重建 Signed_CoT（payload 以資料庫明文重建，不採信雜湊欄位）。"""
    try:
        ext = json.loads(row["ext"] or "{}")
        if not isinstance(ext, dict):
            raise ValueError
    except (json.JSONDecodeError, ValueError):
        return None, "INVALID_EXT_FIELD"
    payload = {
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
    return {
        "signer_id": row["unit_id"],
        "payload": payload,
        "payload_hash": row["payload_hash"],
        "signature": row["signature"],
    }, ""


def _restore_sequence_numbers() -> None:
    """依帳本、友軍副本與 Outbox 回復各單位序號，避免重啟後 uid 衝突。"""
    uids = set(LEDGER.get_committed_uid_map()) | set(PEER_REPLICAS)
    with get_db() as conn:
        uids |= {r["uid"] for r in conn.execute("SELECT uid FROM commit_outbox")}
    for uid in uids:
        unit, _, seq = uid.rpartition("-")
        if unit in UNIT_SEQ and seq.isdigit():
            UNIT_SEQ[unit] = max(UNIT_SEQ[unit], int(seq))


# ==============================================================================
# 信任面：Outbox 對帳 → 驗證 → 建樹上鏈 → 回填（可重試、可對帳、冪等）
# ==============================================================================

def _reconcile_committed(conn: sqlite3.Connection) -> int:
    """
    處理「帳本已追加、SQLite 尚未回填」的中斷情形（FI-03）：
    Outbox 仍為 PENDING 但 uid 已在帳本 → 核對承諾指紋後回填錨定資訊，不再次上鏈。
    指紋不一致則標記 CONFLICT，不自動覆蓋，留待人工調查。
    """
    recovered = 0
    rows = conn.execute(
        "SELECT uid, payload_hash FROM commit_outbox WHERE state = ?", (OUTBOX_PENDING,)
    ).fetchall()
    for r in rows:
        loc = LEDGER.locate_uid(r["uid"])
        if loc is None:
            continue
        blk, idx, committed_hash, proof = loc
        if committed_hash != r["payload_hash"]:
            conn.execute(
                "UPDATE commit_outbox SET state = ?, note = ? WHERE uid = ?",
                (OUTBOX_CONFLICT, "LEDGER_HASH_MISMATCH", r["uid"]),
            )
            continue
        conn.execute(
            "UPDATE cop_intel SET block_height = ?, leaf_index = ?, merkle_proof = ? WHERE uid = ?",
            (blk["height"], idx, json.dumps(proof), r["uid"]),
        )
        conn.execute(
            "UPDATE commit_outbox SET state = ?, block_height = ?, committed_at = ?, note = ? WHERE uid = ?",
            (OUTBOX_COMMITTED, blk["height"], time.time(), "RECOVERED_FROM_LEDGER", r["uid"]),
        )
        recovered += 1
    return recovered


def flush_pending(block_type: str = "MICRO_BATCH", only_tag: str | None = None) -> dict[str, Any] | None:
    """
    將 Outbox 中待錨定的情資打包為單一梅克爾區塊上鏈：
    1. 先對帳（已在帳本者回填，不重複承諾）；
    2. 逐筆以資料庫明文重算雜湊並驗章，須與 Outbox 登記之指紋一致（待錨定期間遭竄改或刪除 → CONFLICT）；
    3. 追加帳本（fsync）→ 在單一 SQLite 交易中回填錨定資訊並標記 COMMITTED。
    """
    with STATE_LOCK:
        if LEDGER.read_only:
            return None
        t0 = time.perf_counter()
        with get_db() as conn:
            recovered = _reconcile_committed(conn)
            if recovered:
                LATEST_METRICS["last_recovered"] = recovered
            sql = (
                "SELECT o.uid AS o_uid, o.payload_hash AS o_hash, c.* "
                "FROM commit_outbox o LEFT JOIN cop_intel c ON c.uid = o.uid "
                "WHERE o.state = ?"
            )
            params: list[Any] = [OUTBOX_PENDING]
            if only_tag is not None:
                sql += " AND o.batch_tag = ?"
                params.append(only_tag)
            sql += " ORDER BY o.created_at, o.uid LIMIT ?"
            params.append(BATCH_MAX_LEAVES)
            rows = conn.execute(sql, params).fetchall()

            valid: list[tuple[str, str]] = []
            for r in rows:
                uid, expected_hash = r["o_uid"], r["o_hash"]
                if r["uid"] is None:
                    note = "ROW_DELETED_BEFORE_COMMIT"
                else:
                    signed, err = _row_to_signed(r)
                    ok = False
                    if signed is not None:
                        recomputed = compute_cot_hash(signed["payload"])
                        ok = recomputed == expected_hash and TacticalAID.verify_cot(
                            signed, IDENTITY_REGISTRY.get(r["unit_id"], "")
                        )[0]
                    note = "" if ok else (err or "ROW_MODIFIED_BEFORE_COMMIT")
                if note:
                    conn.execute(
                        "UPDATE commit_outbox SET state = ?, note = ? WHERE uid = ?",
                        (OUTBOX_CONFLICT, note, uid),
                    )
                else:
                    valid.append((uid, expected_hash))

        if not valid:
            return None

        uids = [u for u, _ in valid]
        hashes = [h for _, h in valid]
        try:
            block, tree = LEDGER.append_block(hashes, block_type=block_type, leaf_uids=uids)
        except LedgerReadOnlyError:
            return None
        _fault("after_ledger_append")

        with get_db() as conn:
            now = time.time()
            for idx, uid in enumerate(uids):
                conn.execute(
                    "UPDATE cop_intel SET block_height = ?, leaf_index = ?, merkle_proof = ? WHERE uid = ?",
                    (block["height"], idx, json.dumps(tree.get_proof(idx)), uid),
                )
                conn.execute(
                    "UPDATE commit_outbox SET state = ?, block_height = ?, committed_at = ? WHERE uid = ?",
                    (OUTBOX_COMMITTED, block["height"], now, uid),
                )
        commit_ms = (time.perf_counter() - t0) * 1000
        LATEST_METRICS["last_merkle_commit_ms"] = round(commit_ms, 4)
        LATEST_METRICS["last_batch_size"] = len(uids)
        return block


def pending_count() -> int:
    with get_db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM commit_outbox WHERE state = ?", (OUTBOX_PENDING,)
        ).fetchone()[0]


def drain_pending(max_rounds: int = 1000) -> int:
    """正常關機時排空待錨定佇列（FI-05）。回傳仍未提交的筆數。"""
    for _ in range(max_rounds):
        if pending_count() == 0 or flush_pending() is None:
            break
    return pending_count()


# 啟動：新帳本則清空舊資料（舊資料無對應承諾）；既有帳本則延續並對帳
init_db(clear=FRESH_CHAIN)
if FRESH_CHAIN and REPLICA_PATH.exists():
    REPLICA_PATH.write_text("", encoding="utf-8")
_load_replicas()
_restore_sequence_numbers()

_startup_ok, _startup_errors = LEDGER.verify_chain(IDENTITY_REGISTRY, full=True)
for _w in LEDGER.load_warnings:
    print(f"[LEDGER] ⚠ {_w}")
if not _startup_ok:
    print(f"[LEDGER] ⚠ 啟動時帳本驗證失敗（保留證據，不自動重置）：{_startup_errors[:5]}")
else:
    print(f"[LEDGER] 已載入帳本，高度 {LEDGER.latest_block['height']}，驗證通過。")
with STATE_LOCK, get_db() as _conn:
    _recovered = _reconcile_committed(_conn)
if _recovered:
    print(f"[RECOVERY] 已依帳本承諾回填 {_recovered} 筆中斷前已上鏈之情資。")
_pending_at_start = pending_count()
if _pending_at_start:
    print(f"[RECOVERY] Outbox 中有 {_pending_at_start} 筆待錨定情資，將由背景批次重新提交。")
print(f"[CONFIG] 示範模式 TCOP_DEMO_MODE={'1（開啟）' if DEMO_MODE else '0（關閉，示範操作將回傳 403）'}")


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
        description="（示範模式限定）模擬營部扣押此筆回報，但排部已透過旁路 Gossip 廣播指紋。",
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
    if simulate_omission:
        require_demo_mode()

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

        # 2. 斷網分區：暫存本地離線佇列（記憶體模擬）
        if unit_id in PARTITIONED_UNITS:
            OFFLINE_QUEUES[unit_id].append(signed_cot)
            return {
                "status": "LOCAL_OFFLINE_QUEUED",
                "uid": cot["uid"],
                "unit_id": unit_id,
                "offline_queue_size": len(OFFLINE_QUEUES[unit_id]),
                "sign_ms": round(sign_ms, 4),
            }

        # 3. 旁路指紋廣播（模擬）：指紋 + 簽章 + 序號，約 130～150 Bytes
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

        # 5. 數據面：驗章後，情資與 Outbox 待錨定紀錄於「同一個 SQLite 交易」提交
        t_dp = time.perf_counter()
        ok, reason = TacticalAID.verify_cot(signed_cot, IDENTITY_REGISTRY[unit_id])
        if not ok:
            raise HTTPException(status_code=400, detail=f"簽章驗證失敗：{reason}")
        with get_db() as conn:
            _upsert_signed_cot(conn, signed_cot)
            conn.execute(
                "INSERT INTO commit_outbox (uid, payload_hash, state, created_at) VALUES (?, ?, ?, ?)",
                (cot["uid"], signed_cot["payload_hash"], OUTBOX_PENDING, time.time()),
            )
            _fault("before_db_commit")
        dp_ms = (time.perf_counter() - t_dp) * 1000
        LATEST_METRICS["last_data_plane_ms"] = round(dp_ms, 4)
        _fault("after_db_commit")

        # 6. 信任面：由背景批次非同步提交；滿批或 commit_now 時立即提交
        block = None
        if commit_now or pending_count() >= BATCH_MAX_LEAVES:
            block = flush_pending()

    return {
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


def run_audit() -> dict[str, Any]:
    """
    連續審計（後端背景每 AUDIT_INTERVAL_S 秒執行一次，API 呼叫時亦即時執行）：
    1. 狀態鏈：高度、prev_hash、leaf_count、跨區塊 uid 唯一性、Merkle Root（依版本）與簽章。
    2. 逐筆對 SQLite 重算 SHA-256、驗證 AID 簽章與 Merkle Proof（UID-Bound 葉節點同時綁定 uid）。
    3. 帳本承諾 ↔ 資料庫：已承諾卻消失 → MISSING_RECORD；錨定欄位遭清除 → COMMITMENT_REFERENCE_REMOVED。
    4. Outbox：待錨定 → PENDING_COMMIT；待錨定期間遭竄改或刪除 → CONFLICT／MISSING_RECORD。
    5. 旁路 Gossip 指紋池 ↔ 帳本：有指紋卻未收錄 → OMISSION_DETECTED（同程序模擬）。
    """
    with STATE_LOCK:
        chain_ok, chain_errors = LEDGER.verify_chain(IDENTITY_REGISTRY)
        committed_hashes = LEDGER.get_all_committed_hashes()
        committed_uids = LEDGER.get_committed_uid_map()
        gossip_snapshot = list(GOSSIP_POOL.items())
        with get_db() as conn:
            rows = conn.execute("SELECT * FROM cop_intel ORDER BY rowid ASC").fetchall()
            outbox = {
                r["uid"]: dict(r)
                for r in conn.execute("SELECT * FROM commit_outbox WHERE state != ?", (OUTBOX_COMMITTED,))
            }
        blocks_by_height = {h: LEDGER.get_block(h) for h in {r["block_height"] for r in rows} if h is not None}

    now = time.time()
    records: list[dict[str, Any]] = []
    db_uids: set[str] = set()
    counts = {"VERIFIED": 0, "PENDING_COMMIT": 0, "TAMPERED": 0, "MISSING_RECORD": 0}
    stale_pending = 0

    for row in rows:
        db_uids.add(row["uid"])
        reasons: list[str] = []
        signed, err = _row_to_signed(row)
        if signed is None:
            reasons.append(err)
            payload = {k: row[k] for k in ("uid", "unit_id", "seq_no", "target_type", "lat", "lon", "time", "start", "stale")}
            payload["ext"] = {}
            recomputed_hash = compute_cot_hash(payload)
        else:
            payload = signed["payload"]
            sig_ok, sig_reason = TacticalAID.verify_cot(signed, IDENTITY_REGISTRY.get(row["unit_id"], ""))
            if not sig_ok:
                reasons.append(sig_reason)
            recomputed_hash = compute_cot_hash(payload)

        if row["block_height"] is None:
            ob = outbox.get(row["uid"])
            if ob and ob["state"] == OUTBOX_PENDING:
                status_hint = "PENDING_COMMIT"
                if now - ob["created_at"] > COMMIT_TIMEOUT_S:
                    stale_pending += 1
            elif ob and ob["state"] == OUTBOX_CONFLICT:
                reasons.append(ob["note"] or "OUTBOX_CONFLICT")
                status_hint = "TAMPERED"
            elif row["uid"] in committed_uids:
                reasons.append("COMMITMENT_REFERENCE_REMOVED")
                status_hint = "TAMPERED"
            else:
                reasons.append("NO_LEDGER_COMMITMENT")
                status_hint = "TAMPERED"
        else:
            blk = blocks_by_height.get(row["block_height"])
            try:
                proof = json.loads(row["merkle_proof"]) if row["merkle_proof"] else []
            except json.JSONDecodeError:
                proof = []
            merkle_ok = blk is not None and MerkleTree.verify_proof(
                leaf_input_for(blk, row["uid"], recomputed_hash), proof, blk["merkle_root"]
            )
            if not merkle_ok:
                reasons.append("MERKLE_PROOF_MISMATCH")
            status_hint = "VERIFIED"

        audit_status = "TAMPERED" if reasons else status_hint
        counts[audit_status] += 1
        records.append(
            {
                **payload,
                "db_payload_hash": row["payload_hash"],
                "recomputed_hash": recomputed_hash,
                "block_height": row["block_height"],
                "audit_status": audit_status,
                "alert_reason": " | ".join(reasons) if reasons else None,
            }
        )

    def _missing_record(uid: str, committed_hash: str, reason: str, height: int | None) -> dict[str, Any]:
        replica = PEER_REPLICAS.get(uid)
        rp = replica["payload"] if replica and replica.get("payload_hash") == committed_hash else None
        return {
            "uid": uid,
            "unit_id": rp["unit_id"] if rp else uid.rpartition("-")[0],
            "target_type": rp["target_type"] if rp else "(已刪除)",
            "lat": rp["lat"] if rp else None,
            "lon": rp["lon"] if rp else None,
            "db_payload_hash": None,
            "recomputed_hash": committed_hash,
            "block_height": height,
            "audit_status": "MISSING_RECORD",
            "alert_reason": reason,
        }

    for uid, committed_hash in committed_uids.items():
        if uid not in db_uids:
            counts["MISSING_RECORD"] += 1
            loc = LEDGER.locate_uid(uid)
            records.append(_missing_record(uid, committed_hash, "COMMITTED_BUT_DELETED_FROM_DB",
                                           loc[0]["height"] if loc else None))
    for uid, ob in outbox.items():
        if uid not in db_uids and uid not in committed_uids:
            counts["MISSING_RECORD"] += 1
            records.append(_missing_record(uid, ob["payload_hash"], "PENDING_DELETED_FROM_DB", None))

    pending_hashes = {ob["payload_hash"] for ob in outbox.values() if ob["state"] == OUTBOX_PENDING}
    omissions: list[dict[str, Any]] = []
    for h, info in gossip_snapshot:
        if h in committed_hashes or h in pending_hashes:
            continue
        if TacticalAID.verify_digest(h, info["signature"], IDENTITY_REGISTRY.get(info["unit_id"], "")):
            omissions.append(
                {
                    **info,
                    "alert_type": "OMISSION_DETECTED",
                    "detail": "有效基層指紋存在於旁路池，但未納入營部梅克爾匯總（模擬情境，不等於可判定蓄意）。",
                }
            )

    integrity_alerts = counts["TAMPERED"] + counts["MISSING_RECORD"]
    return {
        "app_version": APP_VERSION,
        "demo_mode": DEMO_MODE,
        "chain_integrity": {
            "valid": chain_ok,
            "errors": chain_errors,
            "warnings": list(LEDGER.load_warnings),
            "read_only": LEDGER.read_only,
        },
        "block_height": LEDGER.latest_block["height"] if LEDGER.blocks else None,
        "latest_merkle_root": LEDGER.latest_block["merkle_root"] if LEDGER.blocks else "",
        "summary": {
            "total_records": len(records),
            "verified_count": counts["VERIFIED"],
            "pending_count": counts["PENDING_COMMIT"],
            "stale_pending_count": stale_pending,
            # 前端「Tampered」指標涵蓋所有完整性告警（竄改＋刪除）
            "tampered_count": integrity_alerts,
            "modified_count": counts["TAMPERED"],
            "missing_count": counts["MISSING_RECORD"],
            "omission_count": len(omissions),
        },
        "partitioned_units": sorted(PARTITIONED_UNITS),
        "offline_queues": {uid: len(q) for uid, q in OFFLINE_QUEUES.items()},
        "metrics_ms": LATEST_METRICS,
        "background_audit": {
            "interval_s": AUDIT_INTERVAL_S,
            "last_run_at": BACKGROUND_AUDIT["last_run_at"],
            "disk_verify_interval_s": DISK_VERIFY_INTERVAL_S,
            "disk_checked_at": BACKGROUND_AUDIT["disk_checked_at"],
            "disk_valid": BACKGROUND_AUDIT["disk_valid"],
            "disk_errors": BACKGROUND_AUDIT["disk_errors"][:5],
        },
        "records": records,
        "omissions": omissions,
    }


def audit_tick() -> dict[str, Any]:
    """背景審計單次執行：更新快取，並於告警出現／解除時輸出日誌。"""
    result = run_audit()
    now = time.time()
    current = {
        r["uid"]: (r["audit_status"], r["alert_reason"])
        for r in result["records"]
        if r["audit_status"] not in ("VERIFIED", "PENDING_COMMIT")
    }
    for o in result["omissions"]:
        current[f"omission:{o['uid']}"] = ("OMISSION_DETECTED", o["payload_hash"][:16])
    previous: dict[str, Any] = BACKGROUND_AUDIT["alerts"]
    for key, (status, reason) in current.items():
        if key not in previous:
            print(f"[AUDIT] ⚠ 新告警 {key}：{status}（{reason}）", flush=True)
            previous[key] = {"status": status, "reason": reason, "first_detected_at": now}
    for key in list(previous):
        if key not in current:
            print(f"[AUDIT] ✓ 告警解除 {key}", flush=True)
            del previous[key]
    if not result["chain_integrity"]["valid"] and BACKGROUND_AUDIT.get("chain_valid", True):
        print(f"[AUDIT] ⚠ 帳本驗證失敗：{result['chain_integrity']['errors'][:3]}", flush=True)
    BACKGROUND_AUDIT["chain_valid"] = result["chain_integrity"]["valid"]

    last_disk = BACKGROUND_AUDIT["disk_checked_at"]
    if last_disk is None or now - last_disk >= DISK_VERIFY_INTERVAL_S:
        disk = verify_ledger_on_disk()
        ok = disk["disk_valid"] and disk["head_matches_memory"]
        if not ok and BACKGROUND_AUDIT["disk_valid"] is not False:
            print(f"[AUDIT] ⚠ 磁碟帳本與記憶體承諾不一致或驗證失敗：{disk['errors'][:3]}", flush=True)
        BACKGROUND_AUDIT["disk_valid"] = ok
        BACKGROUND_AUDIT["disk_errors"] = disk["errors"] or ([] if disk["head_matches_memory"] else ["DISK_HEAD_DIFFERS_FROM_MEMORY"])
        BACKGROUND_AUDIT["disk_checked_at"] = now
    BACKGROUND_AUDIT["last_run_at"] = now
    BACKGROUND_AUDIT["last_summary"] = result["summary"]
    return result


async def _audit_loop() -> None:
    while True:
        await asyncio.sleep(AUDIT_INTERVAL_S)
        try:
            await asyncio.to_thread(audit_tick)
        except Exception as exc:
            print(f"[AUDIT] 背景審計失敗：{exc!r}")


# ==============================================================================
# 核心 API 端點
# ==============================================================================

@app.get("/")
def root() -> Any:
    cop_html = STATIC_DIR / "cop.html"
    if cop_html.exists():
        return FileResponse(cop_html)
    return JSONResponse({"service": "Zero-Trust Tactical COP Backend", "status": "RUNNING", "docs": "/docs"})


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
    """立即將待錨定佇列提交為一個區塊（示範／測試用）。"""
    require_demo_mode()
    block = flush_pending()
    if not block:
        return {"status": "NOTHING_PENDING", "block_height": LEDGER.latest_block["height"]}
    return {"status": "COMMITTED", "block_height": block["height"], "leaf_count": block["leaf_count"]}


@app.get("/api/audit")
def run_continuous_audit() -> dict[str, Any]:
    return run_audit()


@app.get("/api/ledger/verify_disk")
def verify_ledger_on_disk() -> dict[str, Any]:
    """重新從磁碟讀取 trust_chain.jsonl 完整驗證（唯讀、不修復），偵測帳本檔遭直接修改。"""
    with STATE_LOCK:
        disk = TrustLedger.open_readonly(CHAIN_PATH, BATTALION_AID)
        ok, errors = disk.verify_chain(IDENTITY_REGISTRY, full=True)
        same_head = bool(disk.blocks) and bool(LEDGER.blocks) and (
            disk.blocks[-1].get("block_hash") == LEDGER.latest_block["block_hash"]
        )
    return {
        "disk_valid": ok,
        "errors": errors,
        "disk_height": disk.blocks[-1].get("height") if disk.blocks else None,
        "memory_height": LEDGER.latest_block["height"] if LEDGER.blocks else None,
        "head_matches_memory": same_head,
    }


@app.post("/api/demo/tamper_dba")
def simulate_dba_tamper(req: TamperRequest) -> dict[str, Any]:
    """（示範模式）模擬特權 DBA 直接對 SQLite 執行 UPDATE 竄改。"""
    require_demo_mode()
    with get_db() as conn:
        if req.uid:
            row = conn.execute("SELECT * FROM cop_intel WHERE uid = ?", (req.uid,)).fetchone()
        else:
            row = conn.execute("SELECT * FROM cop_intel ORDER BY rowid DESC LIMIT 1").fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="資料庫內無可供竄改的情資。")

        new_lat = round(float(row["lat"]) + req.lat_offset, 6)
        forged_payload = {
            "uid": row["uid"], "unit_id": row["unit_id"], "seq_no": row["seq_no"],
            "target_type": req.new_target_type, "lat": new_lat, "lon": row["lon"],
            "time": row["time"], "start": row["start"], "stale": row["stale"],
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
    """（示範模式）模擬內鬼 DBA 直接 DELETE 一筆情資。"""
    require_demo_mode()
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
    （示範模式）以友軍副本還原：
    1. 驗證副本簽章；
    2. 已上鏈者：副本指紋須等於帳本中該 uid 的承諾（UID_BOUND_V1 區塊之配對受 Merkle Root 保護），
       並由帳本重建錨定資訊；
    3. 待錨定者：副本指紋須等於 Outbox 登記之指紋，還原後重新排入待錨定。
    """
    require_demo_mode()
    replica = PEER_REPLICAS.get(uid)
    if not replica:
        raise HTTPException(status_code=404, detail=f"找不到 {uid} 的友軍副本。")

    ok, reason = TacticalAID.verify_cot(replica, IDENTITY_REGISTRY.get(replica.get("signer_id", ""), ""))
    if not ok or replica["payload"].get("uid") != uid:
        raise HTTPException(status_code=422, detail=f"副本驗證失敗，拒絕還原：{reason if not ok else 'UID_MISMATCH'}")

    with STATE_LOCK:
        loc = LEDGER.locate_uid(uid)
        if loc is not None:
            blk, idx, committed_hash, proof = loc
            if replica["payload_hash"] != committed_hash:
                raise HTTPException(status_code=409, detail="副本指紋與帳本承諾不一致，拒絕還原。")
            with get_db() as conn:
                _upsert_signed_cot(conn, replica, blk["height"], idx, proof)
                conn.execute(
                    "UPDATE commit_outbox SET state = ?, block_height = ?, note = ? WHERE uid = ?",
                    (OUTBOX_COMMITTED, blk["height"], "RESTORED_FROM_PEER", uid),
                )
            return {"status": "RESTORED_FROM_HONEST_PEER", "uid": uid, "block_height": blk["height"]}

        with get_db() as conn:
            ob = conn.execute("SELECT * FROM commit_outbox WHERE uid = ?", (uid,)).fetchone()
            if ob is not None and ob["state"] != OUTBOX_COMMITTED:
                if replica["payload_hash"] != ob["payload_hash"]:
                    raise HTTPException(status_code=409, detail="副本指紋與 Outbox 登記不一致，拒絕還原。")
                _upsert_signed_cot(conn, replica)
                conn.execute(
                    "UPDATE commit_outbox SET state = ?, note = ? WHERE uid = ?",
                    (OUTBOX_PENDING, "RESTORED_FROM_PEER", uid),
                )
                return {"status": "RESTORED_PENDING_COMMIT", "uid": uid}

    raise HTTPException(status_code=409, detail=f"{uid} 尚未上鏈也不在待錨定佇列（可能遭扣押），無承諾可供比對。")


@app.post("/api/demo/partition/{unit_id}")
def trigger_network_partition(unit_id: str) -> dict[str, Any]:
    """（示範模式）模擬特定前線單位遭電磁干擾進入斷網孤島狀態。"""
    require_demo_mode()
    if unit_id not in PLATOON_AIDS:
        raise HTTPException(status_code=400, detail=f"未知單位：{unit_id}")
    PARTITIONED_UNITS.add(unit_id)
    return {"status": "PARTITIONED", "unit_id": unit_id, "partitioned_units": sorted(PARTITIONED_UNITS)}


@app.post("/api/demo/rejoin/{unit_id}")
def trigger_network_rejoin(unit_id: str) -> dict[str, Any]:
    """
    （示範模式）通訊復原：離線情資驗章後，與 Outbox 紀錄於同一交易寫入資料庫，
    再以單一 REJOIN_MERGE 區塊提交（中斷時由一般對帳流程補交，不遺失）。
    """
    require_demo_mode()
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
        if not valid_items:
            OFFLINE_QUEUES[unit_id] = []
            return {"status": "REJOINED_NO_VALID_ITEMS", "unit_id": unit_id, "merged_count": 0, "rejected": rejected}

        flush_pending()  # 先提交線上待錨定資料，維持區塊順序

        tag = f"REJOIN:{unit_id}:{time.time():.6f}"
        with get_db() as conn:
            for item in valid_items:
                _upsert_signed_cot(conn, item)
                conn.execute(
                    "INSERT OR IGNORE INTO commit_outbox (uid, payload_hash, state, batch_tag, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (item["payload"]["uid"], item["payload_hash"], OUTBOX_PENDING, tag, time.time()),
                )
        OFFLINE_QUEUES[unit_id] = []
        for item in valid_items:
            p = item["payload"]
            GOSSIP_POOL[item["payload_hash"]] = {
                "uid": p["uid"], "unit_id": unit_id, "seq_no": p["seq_no"],
                "payload_hash": item["payload_hash"], "signature": item["signature"], "time": p["time"],
            }
            _append_replica(item)

        block = flush_pending(block_type="REJOIN_MERGE", only_tag=tag)

    return {
        "status": "REJOIN_MERGED" if block else "REJOIN_QUEUED",
        "unit_id": unit_id,
        "merged_count": len(valid_items),
        "rejected": rejected,
        "block_height": block["height"] if block else None,
        "merkle_root": block["merkle_root"] if block else None,
    }


@app.get("/api/blocks")
def get_blockchain(limit: int = 100) -> dict[str, Any]:
    """回傳最新 limit 個區塊（依高度遞增）。"""
    limit = max(1, min(limit, 1000))
    with STATE_LOCK:
        blocks = LEDGER.blocks[-limit:]
        height = LEDGER.latest_block["height"] if LEDGER.blocks else None
    return {"height": height, "blocks": blocks}


@app.post("/api/demo/reset")
def reset_demo() -> dict[str, Any]:
    """（示範模式）一鍵重置資料庫、帳本、旁路池與斷網狀態（金鑰保留）。"""
    require_demo_mode()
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
        DEVICE_BINDINGS.clear()
        LAST_TAK_STATE.clear()  # 重置後，WinTAK 下一次重播可重新填入 COP
        BACKGROUND_AUDIT["alerts"].clear()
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
    app.state.audit_task = asyncio.create_task(_audit_loop())
    print(f"[TRUST-PLANE] 微批次聚合啟動：每 {BATCH_INTERVAL_S}s 或滿 {BATCH_MAX_LEAVES} 筆建樹上鏈")
    print(f"[AUDIT] 後端背景審計啟動：每 {AUDIT_INTERVAL_S}s 執行一次（不依賴瀏覽器）")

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


@app.on_event("shutdown")
async def drain_on_shutdown() -> None:
    """正常關機（Ctrl+C）時排空待錨定佇列；未能提交者保留於 Outbox，下次啟動補交。"""
    remaining = await asyncio.to_thread(drain_pending)
    print(f"[SHUTDOWN] 待錨定佇列排空完成，剩餘 {remaining} 筆（保留於 Outbox）。")
