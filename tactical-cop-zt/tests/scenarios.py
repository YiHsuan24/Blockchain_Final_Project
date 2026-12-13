"""
安全正確性（SEC）與故障恢復（FI）測試矩陣，以及 E3 恢復實驗。

每個情境在獨立的暫存資料目錄中，以子程序執行 tests/steps.py 的步驟；
故障注入情境以環境變數 TCOP_FAULT_INJECT 讓子程序在指定點以 os._exit 中斷（模擬當機），
再以新的子程序載入服務，觀察重啟恢復行為。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class StepError(RuntimeError):
    pass


def run_step(name: str, data_dir: Path, env: dict[str, str] | None = None,
             expect_crash: bool = False, **kwargs: Any) -> dict[str, Any]:
    child_env = dict(os.environ)
    child_env.update({
        "TCOP_DATA_DIR": str(data_dir),
        "TCOP_DISABLE_TAK": "1",
        "TCOP_DEMO_MODE": "1",
        "TCOP_BATCH_INTERVAL_S": "3600",
        "PYTHONIOENCODING": "utf-8",
    })
    child_env.pop("TCOP_FAULT_INJECT", None)
    child_env.pop("TCOP_STRICT_IDENTITY", None)
    child_env.update(env or {})
    proc = subprocess.run(
        [sys.executable, "-m", "tests.steps", name, str(data_dir), json.dumps(kwargs)],
        cwd=PROJECT_ROOT, env=child_env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=600,
    )
    if expect_crash:
        if proc.returncode != 77:
            raise StepError(f"{name}: 預期於注入點中斷（exit 77），實際 exit={proc.returncode}\n{proc.stderr[-800:]}")
        return {"exit_code": proc.returncode}
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("@@RESULT@@ "):
            return json.loads(line[len("@@RESULT@@ "):])
    raise StepError(f"{name}: 子程序未回傳結果（exit={proc.returncode}）\n{proc.stdout[-500:]}\n{proc.stderr[-1500:]}")


@dataclass
class Scenario:
    id: str
    category: str
    threat: str
    description: str
    expected: str
    fn: Callable[[Path], tuple[bool, str, dict[str, Any]]]
    tags: list[str] = field(default_factory=list)


SCENARIOS: list[Scenario] = []


def scenario(id: str, category: str, threat: str, description: str, expected: str, tags: list[str] | None = None):
    def deco(fn):
        SCENARIOS.append(Scenario(id, category, threat, description, expected, fn, tags or []))
        return fn
    return deco


def _status_of(audit: dict[str, Any], uid: str) -> tuple[str, str]:
    s = audit["statuses"].get(uid, [None, None])
    return s[0], s[1] or ""


# ======================================================================
# SEC：安全正確性
# ======================================================================

@scenario("SEC-01", "SEC", "基準", "正常簽署並提交 3 筆情資", "全數 VERIFIED、帳本有效")
def sec01(d: Path):
    run_step("submit", d, n=3)
    a = run_step("audit", d)
    ok = a["chain_valid"] and a["summary"]["verified_count"] == 3 and a["summary"]["tampered_count"] == 0
    return ok, f"verified={a['summary']['verified_count']}, chain_valid={a['chain_valid']}", a


@scenario("SEC-02", "SEC", "TM-1a", "DBA 只修改 SQLite 座標（不改雜湊欄位）", "TAMPERED（PAYLOAD_HASH_MISMATCH）")
def sec02(d: Path):
    run_step("submit", d, n=3)
    a = run_step("dba_update_coords_only", d)
    st, why = _status_of(a, a["uid"])
    return st == "TAMPERED" and "PAYLOAD_HASH_MISMATCH" in why, f"{st} / {why}", a


@scenario("SEC-03", "SEC", "TM-1a", "DBA 修改座標與類別並偽造 payload_hash", "TAMPERED（INVALID_ECDSA_SIGNATURE＋MERKLE_PROOF_MISMATCH）")
def sec03(d: Path):
    run_step("submit", d, n=3)
    a = run_step("dba_update_with_forged_hash", d)
    st, why = _status_of(a, a["uid"])
    ok = st == "TAMPERED" and "INVALID_ECDSA_SIGNATURE" in why and "MERKLE_PROOF_MISMATCH" in why
    return ok, f"{st} / {why}", a


@scenario("SEC-04", "SEC", "TM-1b", "DBA 刪除已承諾情資", "MISSING_RECORD（COMMITTED_BUT_DELETED_FROM_DB）")
def sec04(d: Path):
    run_step("submit", d, n=3)
    a = run_step("dba_delete", d)
    st, why = _status_of(a, a["uid"])
    return st == "MISSING_RECORD" and "COMMITTED_BUT_DELETED" in why, f"{st} / {why}", a


@scenario("SEC-05", "SEC", "TM-1c", "DBA 清除已承諾情資之 block_height", "TAMPERED（COMMITMENT_REFERENCE_REMOVED）")
def sec05(d: Path):
    run_step("submit", d, n=3)
    a = run_step("dba_clear_anchor", d)
    st, why = _status_of(a, a["uid"])
    return st == "TAMPERED" and "COMMITMENT_REFERENCE_REMOVED" in why, f"{st} / {why}", a


def _ledger_attack(kind: str, must_contain: str):
    def fn(d: Path):
        run_step("submit", d, n=3)
        r = run_step("ledger_edit", d, kind=kind)
        ok = (not r["disk_valid"]) and any(must_contain in e for e in r["errors"])
        return ok, f"disk_valid={r['disk_valid']} / {', '.join(r['errors'][:3])}", r
    return fn


scenario("SEC-06", "SEC", "TM-1d", "未持鑰者修改帳本檔中的 merkle_root", "帳本驗證失敗（HEADER_HASH_MISMATCH）")(
    _ledger_attack("merkle_root", "HEADER_HASH_MISMATCH"))
scenario("SEC-07", "SEC", "TM-1d（F1）", "交換區塊內兩筆 leaf_uids（v8 無法偵測）", "帳本驗證失敗（MERKLE_ROOT_MISMATCH）")(
    _ledger_attack("swap_uids", "MERKLE_ROOT_MISMATCH"))
scenario("SEC-08a", "SEC", "TM-1d（F1）", "以另一筆 uid 取代 leaf_uid（v8 可藉此隱藏刪除）", "帳本驗證失敗（MERKLE_ROOT_MISMATCH）")(
    _ledger_attack("replace_uid", "MERKLE_ROOT_MISMATCH"))
scenario("SEC-08b", "SEC", "TM-1d", "複製葉節點（CVE-2012-2459 類）", "帳本驗證失敗（LEAF_COUNT_MISMATCH）")(
    _ledger_attack("duplicate_leaf", "LEAF_COUNT_MISMATCH"))
scenario("SEC-08c", "SEC", "TM-1d", "修改葉節點 payload_hash", "帳本驗證失敗（MERKLE_ROOT_MISMATCH）")(
    _ledger_attack("modify_leaf_hash", "MERKLE_ROOT_MISMATCH"))
scenario("SEC-08d", "SEC", "TM-1d", "刪除葉節點", "帳本驗證失敗（LEAF_COUNT_MISMATCH）")(
    _ledger_attack("delete_leaf", "LEAF_COUNT_MISMATCH"))


@scenario("SEC-09", "SEC", "TA-2", "以內容遭竄改的副本嘗試還原", "拒絕還原（HTTP 422），資料仍為 MISSING_RECORD")
def sec09(d: Path):
    run_step("submit", d, n=3)
    r = run_step("forged_replica_restore", d)
    ok = r["http"] == 422 and (r["row_restored"] or [None])[0] == "MISSING_RECORD"
    return ok, f"HTTP {r['http']} / 資料狀態 {r['row_restored']}", r


@scenario("SEC-10", "SEC", "TM-1a（F2）", "待錨定期間 DBA 竄改情資內容", "不予承諾，標記 TAMPERED（ROW_MODIFIED_BEFORE_COMMIT）")
def sec10(d: Path):
    r = run_step("tamper_pending_then_flush", d, mode="update")
    st, why = _status_of(r, r["uid"])
    ok = (not r["committed_uid"]) and st == "TAMPERED" and "ROW_MODIFIED_BEFORE_COMMIT" in why
    return ok, f"已承諾={r['committed_uid']} / {st} / {why}", r


@scenario("SEC-11", "SEC", "TM-1b（F2）", "待錨定期間 DBA 刪除情資", "不予承諾，MISSING_RECORD（PENDING_DELETED_FROM_DB）")
def sec11(d: Path):
    r = run_step("tamper_pending_then_flush", d, mode="delete")
    st, why = _status_of(r, r["uid"])
    ok = (not r["committed_uid"]) and st == "MISSING_RECORD" and "PENDING_DELETED" in why
    return ok, f"已承諾={r['committed_uid']} / {st} / {why}", r


@scenario("SEC-12", "SEC", "F4", "非示範模式呼叫重置、竄改、刪除、斷網、扣押", "全部拒絕（HTTP 403），帳本不變")
def sec12(d: Path):
    run_step("submit", d, n=3)
    r = run_step("demo_ops_without_demo_mode", d, env={"TCOP_DEMO_MODE": "0"})
    ok = all(code == 403 for code in r["http"].values()) and r["committed"] == 3
    return ok, f"{r['http']} / 已承諾 {r['committed']} 筆", r


@scenario("SEC-13", "SEC", "TM-6", "嚴格身分模式下，無法判定發報終端之 CoT", "拒收（不進入待錨定）")
def sec13(d: Path):
    r = run_step("strict_identity_unknown_source", d, env={"TCOP_STRICT_IDENTITY": "1"})
    return r["strict"] and r["accepted"] == 0, f"strict={r['strict']} / accepted={r['accepted']}", r


@scenario("SEC-14", "SEC", "冪等性", "對已承諾 uid 重複承諾；無待錨定時重複提交", "拒絕重複承諾、不產生新區塊")
def sec14(d: Path):
    run_step("submit", d, n=3)
    r = run_step("duplicate_uid_commit", d)
    ok = r["rejected"] and r["height_after"] == r["height_before"] and not r["second_flush_block"] \
        and r["duplicate_commitments"] == 0
    return ok, f"拒絕={r['rejected']} / 高度 {r['height_before']}→{r['height_after']} / 重複承諾 {r['duplicate_commitments']}", r


# ======================================================================
# FI：故障注入與恢復
# ======================================================================

@scenario("FI-01", "FI", "F2", "SQLite 交易提交前中斷", "不留下半筆情資（情資表與 Outbox 皆無該筆）")
def fi01(d: Path):
    run_step("submit", d, n=3)
    run_step("crash_during_submit", d, env={"TCOP_FAULT_INJECT": "before_db_commit"}, expect_crash=True)
    r = run_step("recover_and_check", d)
    ok = r["db_rows"] == 3 and r["outbox_rows"] == 3 and r["committed"] == 3 and r["chain_valid"] \
        and r["summary"]["tampered_count"] == 0
    return ok, f"情資表 {r['db_rows']} / Outbox {r['outbox_rows']} / 已承諾 {r['committed']}", r


def _fi_pending_crash(n: int):
    def fn(d: Path):
        run_step("crash_during_submit", d, n=n, env={"TCOP_FAULT_INJECT": "after_db_commit"}, expect_crash=True)
        r = run_step("recover_and_check", d)
        ok = r["committed"] == 1 and r["duplicate_commitments"] == 0 and r["pending"] == 0 \
            and r["summary"]["verified_count"] == 1 and r["chain_valid"]
        return ok, f"已承諾 {r['committed']} / 重複 {r['duplicate_commitments']} / 待錨定 {r['pending']}", r
    return fn


scenario("FI-02", "FI", "F2", "SQLite 提交後、帳本追加前中斷", "重啟後自動補交，無重複承諾、無誤報")(_fi_pending_crash(1))


@scenario("FI-03", "FI", "F3", "帳本已追加（fsync）、SQLite 回填前中斷", "重啟後依帳本回填錨定，不重複上鏈")
def fi03(d: Path):
    run_step("crash_during_submit", d, n=5, env={"TCOP_FAULT_INJECT": "after_ledger_append"}, expect_crash=True)
    r = run_step("recover_and_check", d)
    ok = r["committed"] == 5 and r["duplicate_commitments"] == 0 and r["height"] == 1 \
        and r["recovered_notes"] == 5 and r["summary"]["verified_count"] == 5 and r["chain_valid"]
    return ok, (f"高度 {r['height']} / 已承諾 {r['committed']} / 依帳本回填 {r['recovered_notes']} / "
                f"重複 {r['duplicate_commitments']}"), r


@scenario("FI-04", "FI", "F3", "帳本最後一行只寫入一部分（撕裂寫入）", "保留證據檔、截斷未完成紀錄，該批情資重新提交")
def fi04(d: Path):
    run_step("submit", d, n=3)
    run_step("crash_during_submit", d, n=2, env={"TCOP_FAULT_INJECT": "after_ledger_append"}, expect_crash=True)
    run_step("tear_last_ledger_line", d, keep_ratio=0.5)
    r = run_step("recover_and_check", d)
    ok = bool(r["evidence_files"]) and r["chain_valid"] and r["committed"] == 5 \
        and r["duplicate_commitments"] == 0 and r["summary"]["verified_count"] == 5
    return ok, f"證據檔 {r['evidence_files']} / 已承諾 {r['committed']} / 警告 {r['warnings']}", r


@scenario("FI-05", "FI", "F2", "正常關機時仍有待錨定情資", "關機流程排空佇列（剩餘 0）")
def fi05(d: Path):
    r = run_step("graceful_shutdown_with_pending", d, n=5)
    ok = r["pending_before"] == 5 and r["remaining"] == 0 and r["committed"] == 5
    return ok, f"關機前待錨定 {r['pending_before']} → 剩餘 {r['remaining']}", r


@scenario("FI-06", "FI", "F3", "FI-03 恢復後再重啟 3 次（重複對帳）", "冪等：區塊高度與承諾數不變")
def fi06(d: Path):
    run_step("crash_during_submit", d, n=4, env={"TCOP_FAULT_INJECT": "after_ledger_append"}, expect_crash=True)
    results = [run_step("recover_and_check", d) for _ in range(4)]
    heights = [x["height"] for x in results]
    committed = [x["committed"] for x in results]
    ok = len(set(heights)) == 1 and len(set(committed)) == 1 and committed[0] == 4 \
        and all(x["duplicate_commitments"] == 0 for x in results)
    return ok, f"高度 {heights} / 承諾數 {committed}", {"runs": results}


# ======================================================================
# E3：恢復實驗（100 筆）
# ======================================================================

def e3_recovery(n: int = 100) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    def record(name: str, r: dict[str, Any], inconsistent: int | None = None, note: str = "") -> None:
        inc = inconsistent if inconsistent is not None else (
            r["summary"]["total_records"] - r["summary"]["verified_count"])
        rows.append({
            "experiment": name, "original": n,
            "committed_after": r.get("committed"), "duplicates": r.get("duplicate_commitments"),
            "inconsistent": inc, "chain_valid": r.get("chain_valid"), "note": note,
        })

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        run_step("submit", d, n=n, batch=25)
        record("正常重啟", run_step("recover_and_check", d))
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        run_step("submit", d, n=n, flush=False)            # 全部停在待錨定
        run_step("crash_during_submit", d, n=1, env={"TCOP_FAULT_INJECT": "after_db_commit"}, expect_crash=True)
        r = run_step("recover_and_check", d)
        rows.append({"experiment": "待錨定階段中斷", "original": n + 1, "committed_after": r["committed"],
                     "duplicates": r["duplicate_commitments"],
                     "inconsistent": r["summary"]["total_records"] - r["summary"]["verified_count"],
                     "chain_valid": r["chain_valid"], "note": "含觸發中斷的第 n+1 筆"})
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        run_step("crash_during_submit", d, n=n, env={"TCOP_FAULT_INJECT": "after_ledger_append"}, expect_crash=True)
        r = run_step("recover_and_check", d)
        record("帳本追加後中斷", r, note=f"依帳本回填 {r['recovered_notes']} 筆，高度 {r['height']}")
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        run_step("submit", d, n=n, batch=25)
        v = run_step("ledger_edit", d, kind="modify_leaf_hash")
        rows.append({"experiment": "已提交區塊遭修改", "original": n, "committed_after": None, "duplicates": None,
                     "inconsistent": len(v["errors"]), "chain_valid": v["disk_valid"],
                     "note": "；".join(v["errors"][:3])})
    return rows


def e3_detection_latency(trials: int = 30) -> list[dict[str, Any]]:
    out = []
    for kind in ("update", "delete"):
        with tempfile.TemporaryDirectory() as t:
            out.append(run_step("detection_latency", Path(t), trials=trials, kind=kind,
                                env={"TCOP_AUDIT_INTERVAL_S": "1.0"}))
    return out


def e3_storage(n: int = 1000) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as t:
        return run_step("storage_measurement", Path(t), n=n, batch=25)


def run_scenario(sc: Scenario) -> dict[str, Any]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as t:
        try:
            ok, observed, raw = sc.fn(Path(t))
            error = None
        except Exception as exc:  # 測試框架錯誤也要記錄，不可吞掉
            ok, observed, raw, error = False, f"ERROR: {exc}", {}, repr(exc)
    return {
        "test_id": sc.id, "category": sc.category, "threat": sc.threat,
        "description": sc.description, "expected": sc.expected, "observed": observed,
        "pass": ok, "elapsed_s": round(time.perf_counter() - t0, 3), "error": error,
    }
