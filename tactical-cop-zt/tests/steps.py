"""
單一測試步驟（於獨立子程序執行，確保每個步驟都從乾淨的程序狀態載入 server）。

用法（由 tests/scenarios.py 呼叫，一般不需手動執行）：
    python -m tests.steps <step_name> <data_dir> [json_args]

最後一行輸出 `@@RESULT@@ {json}` 供父程序解析。
"""
from __future__ import annotations

import json
import os
import random
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

STEPS: dict[str, Callable[..., dict[str, Any]]] = {}


def step(fn: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    STEPS[fn.__name__] = fn
    return fn


def _server():
    import server  # noqa: WPS433（延後匯入：環境變數須先設定）
    return server


def _summary(srv) -> dict[str, Any]:
    a = srv.run_audit()
    return {
        "chain_valid": a["chain_integrity"]["valid"],
        "chain_errors": a["chain_integrity"]["errors"][:6],
        "warnings": a["chain_integrity"]["warnings"],
        "summary": a["summary"],
        "statuses": {r["uid"]: [r["audit_status"], r["alert_reason"]] for r in a["records"]},
    }


def _ledger_stats(srv) -> dict[str, Any]:
    uids = [u for b in srv.LEDGER.blocks for u in b.get("leaf_uids", [])]
    return {
        "height": srv.LEDGER.latest_block["height"],
        "committed": len(uids),
        "duplicate_commitments": len(uids) - len(set(uids)),
    }


def _http_status(fn: Callable[[], Any]) -> tuple[int, Any]:
    from fastapi import HTTPException
    try:
        return 200, fn()
    except HTTPException as exc:
        return exc.status_code, exc.detail


def _db(srv) -> sqlite3.Connection:
    return sqlite3.connect(srv.DB_PATH)


def _first_uid(srv) -> str:
    with _db(srv) as c:
        return c.execute("SELECT uid FROM cop_intel ORDER BY rowid LIMIT 1").fetchone()[0]


def _edit_chain(srv, edit: Callable[[list[dict[str, Any]]], None]) -> None:
    path = Path(srv.CHAIN_PATH)
    blocks = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    edit(blocks)
    path.write_text("\n".join(json.dumps(b, ensure_ascii=False) for b in blocks) + "\n", encoding="utf-8")


# ----------------------------------------------------------------------
# 共用步驟
# ----------------------------------------------------------------------

@step
def submit(n: int = 3, flush: bool = True, batch: int = 0) -> dict[str, Any]:
    """送出 n 筆情資（三個排輪流）；flush=True 時提交上鏈（batch>0 則每 batch 筆提交一次）。"""
    srv = _server()
    for i in range(n):
        srv.process_report(f"Platoon-{i % 3 + 1}", "Enemy_Tank", 25.01 + i * 1e-4, 121.54 + i * 1e-4)
        if flush and batch and (i + 1) % batch == 0:
            srv.flush_pending()
    if flush:
        srv.flush_pending()
    return {**_ledger_stats(srv), "pending": srv.pending_count()}


@step
def recover_and_check() -> dict[str, Any]:
    """模擬重啟：載入 server（啟動對帳），再執行一次背景批次提交，回報帳本與審計狀態。"""
    srv = _server()
    srv.flush_pending()
    out = {**_ledger_stats(srv), **_summary(srv), "pending": srv.pending_count()}
    with _db(srv) as c:
        out["db_rows"] = c.execute("SELECT COUNT(*) FROM cop_intel").fetchone()[0]
        out["outbox_rows"] = c.execute("SELECT COUNT(*) FROM commit_outbox").fetchone()[0]
        out["recovered_notes"] = c.execute(
            "SELECT COUNT(*) FROM commit_outbox WHERE note = 'RECOVERED_FROM_LEDGER'").fetchone()[0]
    out["evidence_files"] = sorted(p.name for p in Path(srv.DATA_DIR).glob("trust_chain.jsonl.torn-*"))
    return out


@step
def audit() -> dict[str, Any]:
    srv = _server()
    return {**_ledger_stats(srv), **_summary(srv)}


@step
def verify_disk() -> dict[str, Any]:
    return _server().verify_ledger_on_disk()


# ----------------------------------------------------------------------
# SEC：資料庫攻擊
# ----------------------------------------------------------------------

@step
def dba_update_coords_only() -> dict[str, Any]:
    srv = _server()
    uid = _first_uid(srv)
    with _db(srv) as c:
        c.execute("UPDATE cop_intel SET lat = lat + 0.01 WHERE uid = ?", (uid,))
    return {"uid": uid, **_summary(srv)}


@step
def dba_update_with_forged_hash() -> dict[str, Any]:
    srv = _server()
    uid = _first_uid(srv)
    code, res = _http_status(lambda: srv.simulate_dba_tamper(srv.TamperRequest(uid=uid, forge_hash=True)))
    return {"uid": uid, "http": code, **_summary(srv)}


@step
def dba_delete() -> dict[str, Any]:
    srv = _server()
    uid = _first_uid(srv)
    srv.simulate_dba_delete(srv.DeleteRequest(uid=uid))
    return {"uid": uid, **_summary(srv)}


@step
def dba_clear_anchor() -> dict[str, Any]:
    srv = _server()
    uid = _first_uid(srv)
    with _db(srv) as c:
        c.execute("UPDATE cop_intel SET block_height = NULL WHERE uid = ?", (uid,))
    return {"uid": uid, **_summary(srv)}


@step
def tamper_pending_then_flush(mode: str = "update") -> dict[str, Any]:
    """待錨定期間 DBA 竄改（update）或刪除（delete），再觸發批次提交。"""
    srv = _server()
    srv.process_report("Platoon-1", "Enemy_Tank", 25.0, 121.5)
    uid = _first_uid(srv)
    with _db(srv) as c:
        if mode == "update":
            c.execute("UPDATE cop_intel SET lat = lat + 0.02 WHERE uid = ?", (uid,))
        else:
            c.execute("DELETE FROM cop_intel WHERE uid = ?", (uid,))
    block = srv.flush_pending()
    return {"uid": uid, "block_created": block is not None, "committed_uid": srv.LEDGER.contains_uid(uid),
            **_summary(srv)}


# ----------------------------------------------------------------------
# SEC：帳本檔攻擊（未持有聚合者私鑰者直接編輯 JSONL）
# ----------------------------------------------------------------------

@step
def ledger_edit(kind: str) -> dict[str, Any]:
    srv = _server()

    def edit(blocks: list[dict[str, Any]]) -> None:
        b = blocks[1]
        if kind == "merkle_root":
            b["merkle_root"] = "f" * 64
        elif kind == "swap_uids":
            b["leaf_uids"][0], b["leaf_uids"][1] = b["leaf_uids"][1], b["leaf_uids"][0]
        elif kind == "replace_uid":
            b["leaf_uids"][0] = b["leaf_uids"][1]
        elif kind == "duplicate_leaf":
            b["leaf_hashes"].append(b["leaf_hashes"][-1])
            b["leaf_uids"].append(b["leaf_uids"][-1])
        elif kind == "modify_leaf_hash":
            b["leaf_hashes"][0] = "0" * 64
        elif kind == "delete_leaf":
            b["leaf_hashes"].pop()
            b["leaf_uids"].pop()
        else:
            raise ValueError(kind)

    _edit_chain(srv, edit)
    return srv.verify_ledger_on_disk()


# ----------------------------------------------------------------------
# SEC：還原、示範隔離、身分、重複承諾
# ----------------------------------------------------------------------

@step
def forged_replica_restore() -> dict[str, Any]:
    srv = _server()
    uid = _first_uid(srv)
    srv.simulate_dba_delete(srv.DeleteRequest(uid=uid))
    forged = json.loads(json.dumps(srv.PEER_REPLICAS[uid]))
    forged["payload"]["lat"] = 0.123456                # 竄改內容，但沿用原簽章
    srv.PEER_REPLICAS[uid] = forged
    code, detail = _http_status(lambda: srv.restore_from_honest_peer(uid))
    return {"uid": uid, "http": code, "detail": str(detail), "row_restored": _summary(srv)["statuses"].get(uid)}


@step
def demo_ops_without_demo_mode() -> dict[str, Any]:
    srv = _server()
    results = {
        "reset": _http_status(srv.reset_demo)[0],
        "tamper": _http_status(lambda: srv.simulate_dba_tamper(srv.TamperRequest()))[0],
        "delete": _http_status(lambda: srv.simulate_dba_delete(srv.DeleteRequest()))[0],
        "partition": _http_status(lambda: srv.trigger_network_partition("Platoon-1"))[0],
        "omission": _http_status(lambda: srv.process_report("Platoon-1", "X", 25.0, 121.5, simulate_omission=True))[0],
    }
    return {"http": results, **_ledger_stats(srv)}


@step
def strict_identity_unknown_source() -> dict[str, Any]:
    srv = _server()
    xml = ('<event version="2.0" uid="m-unknown" type="a-h-G" how="h-g-i-g-o" time="t" start="t" stale="t">'
           '<point lat="25.02" lon="121.54" hae="0" ce="9" le="9"/><detail><contact callsign="Enemy9"/></detail></event>')
    before = srv.pending_count()
    srv._ingest_cot_xml_packet(xml, "test")
    return {"strict": srv.STRICT_IDENTITY, "accepted": srv.pending_count() - before}


@step
def duplicate_uid_commit() -> dict[str, Any]:
    srv = _server()
    blk = srv.LEDGER.blocks[1]
    height_before = srv.LEDGER.latest_block["height"]
    try:
        srv.LEDGER.append_block([blk["leaf_hashes"][0]], leaf_uids=[blk["leaf_uids"][0]])
        rejected = False
    except ValueError:
        rejected = True
    again = srv.flush_pending()                      # 無待錨定 → 不應產生新區塊
    return {"rejected": rejected, "height_before": height_before,
            "height_after": srv.LEDGER.latest_block["height"], "second_flush_block": again is not None,
            **_ledger_stats(srv)}


# ----------------------------------------------------------------------
# FI：故障注入輔助
# ----------------------------------------------------------------------

@step
def crash_during_submit(n: int = 1) -> dict[str, Any]:
    """搭配 TCOP_FAULT_INJECT 使用：送出情資，於注入點中斷（本步驟正常情況不會回傳）。"""
    srv = _server()
    for i in range(n):
        srv.process_report(f"Platoon-{i % 3 + 1}", "Enemy_Tank", 25.01 + i * 1e-4, 121.54)
    srv.flush_pending()
    return {"note": "未觸發故障注入"}


@step
def tear_last_ledger_line(keep_ratio: float = 0.5) -> dict[str, Any]:
    srv_path = Path(os.environ["TCOP_DATA_DIR"]) / "trust_chain.jsonl"
    raw = srv_path.read_bytes()
    body, last = raw.rstrip(b"\n").rsplit(b"\n", 1)
    torn = last[: max(1, int(len(last) * keep_ratio))]
    srv_path.write_bytes(body + b"\n" + torn)
    return {"torn_bytes": len(torn), "original_bytes": len(last)}


@step
def graceful_shutdown_with_pending(n: int = 5) -> dict[str, Any]:
    srv = _server()
    for i in range(n):
        srv.process_report("Platoon-2", "Enemy_Tank", 25.0 + i * 1e-4, 121.5)
    before = srv.pending_count()
    remaining = srv.drain_pending()
    return {"pending_before": before, "remaining": remaining, **_ledger_stats(srv)}


# ----------------------------------------------------------------------
# E3：偵測延遲與實際儲存量
# ----------------------------------------------------------------------

@step
def detection_latency(trials: int = 30, kind: str = "update") -> dict[str, Any]:
    """
    以與服務相同的 audit_tick() 與 AUDIT_INTERVAL_S，在背景執行緒週期執行審計；
    於隨機時間點注入竄改（UPDATE）或刪除（DELETE），量測「注入 → 首次偵測」延遲，偵測後還原再進行下一輪。
    """
    srv = _server()
    srv.process_report("Platoon-1", "Enemy_Tank", 25.0, 121.5, commit_now=True)
    uid = _first_uid(srv)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            time.sleep(srv.AUDIT_INTERVAL_S)
            srv.audit_tick()

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    latencies: list[float] = []
    try:
        for _ in range(trials):
            time.sleep(random.uniform(0, srv.AUDIT_INTERVAL_S))
            t0 = time.time()
            with _db(srv) as c:
                if kind == "update":
                    c.execute("UPDATE cop_intel SET lat = lat + 0.01 WHERE uid = ?", (uid,))
                else:
                    c.execute("DELETE FROM cop_intel WHERE uid = ?", (uid,))
            deadline = t0 + 10 * srv.AUDIT_INTERVAL_S
            while time.time() < deadline:
                alert = srv.BACKGROUND_AUDIT["alerts"].get(uid)
                if alert:
                    latencies.append(alert["first_detected_at"] - t0)
                    break
                time.sleep(0.005)
            srv.restore_from_honest_peer(uid)
            while uid in srv.BACKGROUND_AUDIT["alerts"]:
                time.sleep(0.01)
    finally:
        stop.set()
        th.join(timeout=5)
    return {"kind": kind, "trials": trials, "detected": len(latencies),
            "interval_s": srv.AUDIT_INTERVAL_S, "latencies_s": latencies}


@step
def storage_measurement(n: int = 1000, batch: int = 25) -> dict[str, Any]:
    srv = _server()
    t0 = time.perf_counter()
    for i in range(n):
        srv.process_report(f"Platoon-{i % 3 + 1}", "Enemy_Tank", 25.0 + i * 1e-5, 121.5 + i * 1e-5)
        if (i + 1) % batch == 0:
            srv.flush_pending()
    srv.flush_pending()
    elapsed = time.perf_counter() - t0
    d = Path(srv.DATA_DIR)
    sizes = {name: (d / name).stat().st_size for name in ("trust_chain.jsonl", "cop_intel.db", "peer_replicas.jsonl")}
    return {"n": n, "batch": batch, "blocks": srv.LEDGER.latest_block["height"], "bytes": sizes,
            "bytes_per_record": {k: round(v / n, 1) for k, v in sizes.items()},
            "elapsed_s": round(elapsed, 3), "throughput_rps": round(n / elapsed, 1)}


def main() -> None:
    name = sys.argv[1]
    data_dir = sys.argv[2]
    kwargs = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
    os.environ["TCOP_DATA_DIR"] = data_dir
    os.environ.setdefault("TCOP_DISABLE_TAK", "1")
    os.environ.setdefault("TCOP_BATCH_INTERVAL_S", "3600")
    result = STEPS[name](**kwargs)
    print("@@RESULT@@ " + json.dumps(result, ensure_ascii=True, default=str), flush=True)


if __name__ == "__main__":
    main()
