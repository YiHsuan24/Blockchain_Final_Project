"""
執行安全正確性（SEC）、故障恢復（FI）測試矩陣與 E3 實驗，輸出可重現的 JSON 與 Markdown 報告。

用法（於 tactical-cop-zt 專案根目錄）：
    python -m scripts.run_experiments            # 全部（約 2～4 分鐘）
    python -m scripts.run_experiments --quick    # 略過偵測延遲量測
    python -m scripts.run_experiments --only SEC-07 FI-03

輸出：data/experiments/results_<時間>.json 與 data/experiments/experiments_report.md
每個情境使用獨立暫存資料目錄，不會影響 data/ 中的正式帳本與資料庫。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from tests.scenarios import (  # noqa: E402
    SCENARIOS,
    e3_detection_latency,
    e3_recovery,
    e3_storage,
    run_scenario,
)

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="backslashreplace")
    except Exception:
        pass


def code_fingerprint() -> dict[str, str]:
    files = ["server.py", "core/crypto_core.py", "core/ledger.py", "core/cot_xml.py",
             "tests/steps.py", "tests/scenarios.py"]
    out = {}
    for f in files:
        p = ROOT_DIR / f
        out[f] = hashlib.sha256(p.read_bytes()).hexdigest()[:12] if p.exists() else "missing"
    return out


def app_version() -> str:
    m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', (ROOT_DIR / "server.py").read_text(encoding="utf-8"))
    return m.group(1) if m else "unknown"


def pct(values: list[float], q: float) -> float:
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(q * (len(s) - 1)))))
    return s[k]


def to_markdown(res: dict) -> str:
    env = res["environment"]
    lines = [
        "# 安全正確性與故障恢復實驗結果",
        "",
        f"- **執行時間**：{res['started_at']}（耗時 {res['elapsed_s']} 秒）",
        f"- **環境**：{env['os']}／Python {env['python']}／{env['cpu']}",
        f"- **程式版本**：APP_VERSION {res['app_version']}；檔案指紋 "
        + "、".join(f"`{k}`={v}" for k, v in res["code_fingerprint"].items()),
        "- **方法**：每個情境使用獨立暫存資料目錄，以子程序載入服務；故障注入以 `TCOP_FAULT_INJECT` 讓子程序於指定點 `os._exit(77)`，再以新子程序模擬重啟。",
        "",
    ]
    sc = res["scenarios"]
    passed = sum(1 for s in sc if s["pass"])
    lines += [f"## 測試矩陣（{passed}/{len(sc)} 通過）", "",
              "| 編號 | 對應威脅／修正 | 情境 | 預期 | 實際觀察 | 結果 | 耗時 (s) |",
              "| :--- | :--- | :--- | :--- | :--- | :---: | ---: |"]
    for s in sc:
        obs = s["observed"].replace("|", "／")
        lines.append(f"| {s['test_id']} | {s['threat']} | {s['description']} | {s['expected']} | {obs} | "
                     f"{'✅ PASS' if s['pass'] else '❌ FAIL'} | {s['elapsed_s']} |")

    if res.get("e3_recovery"):
        lines += ["", "## E3-1 故障恢復結果（100 筆）", "",
                  "| 實驗 | 原本情資筆數 | 恢復後已承諾 | 重複承諾 | 不一致筆數 | 帳本有效 | 備註 |",
                  "| :--- | ---: | ---: | ---: | ---: | :---: | :--- |"]
        for r in res["e3_recovery"]:
            fmt = lambda v: "不適用" if v is None else v  # noqa: E731
            lines.append(f"| {r['experiment']} | {r['original']} | {fmt(r['committed_after'])} | {fmt(r['duplicates'])} | "
                         f"{r['inconsistent']} | {r['chain_valid']} | {r['note']} |")
        lines.append("")
        lines.append("> 「已提交區塊遭修改」列的「不一致筆數」為帳本驗證錯誤數，帳本有效＝False 代表竄改已被偵測。")

    if res.get("e3_latency"):
        lines += ["", "## E3-2 背景審計偵測延遲（注入 → 首次偵測）", "",
                  "| 攻擊 | 審計週期 (s) | 試驗次數 | 偵測次數 | P50 (s) | P95 (s) | 最大 (s) |",
                  "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |"]
        for r in res["e3_latency"]:
            lat = r["latencies_s"]
            if lat:
                lines.append(f"| {'UPDATE 竄改' if r['kind'] == 'update' else 'DELETE 刪除'} | {r['interval_s']} | "
                             f"{r['trials']} | {r['detected']} | {pct(lat, .5):.3f} | {pct(lat, .95):.3f} | {max(lat):.3f} |")
        lines.append("")
        lines.append("> 以與服務相同的 `audit_tick()` 與審計週期，在測試執行緒中週期執行；注入時間點於週期內隨機分布。")

    if res.get("e3_storage"):
        s = res["e3_storage"]
        lines += ["", f"## E3-3 實際儲存量（{s['n']} 筆，每 {s['batch']} 筆一個區塊）", "",
                  "| 檔案 | 總位元組 | 每筆位元組 |", "| :--- | ---: | ---: |"]
        for k, v in s["bytes"].items():
            lines.append(f"| `{k}` | {v:,} | {s['bytes_per_record'][k]} |")
        lines.append("")
        lines.append(f"> 區塊數 {s['blocks']}；寫入 {s['n']} 筆共 {s['elapsed_s']} 秒（單執行緒、直接呼叫，未含 HTTP），"
                     f"約 {s['throughput_rps']} 筆/秒。SQLite 檔案大小含頁面配置，非精確逐筆成本。")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="略過偵測延遲量測")
    ap.add_argument("--only", nargs="*", help="只執行指定測試編號")
    ap.add_argument("--trials", type=int, default=30)
    args = ap.parse_args()

    started = time.perf_counter()
    res = {
        "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "app_version": app_version(),
        "code_fingerprint": code_fingerprint(),
        "environment": {"os": f"{platform.system()} {platform.release()}", "python": platform.python_version(),
                        "cpu": platform.processor() or platform.machine()},
        "scenarios": [],
    }

    selected = [s for s in SCENARIOS if not args.only or s.id in args.only]
    for sc in selected:
        r = run_scenario(sc)
        res["scenarios"].append(r)
        print(f"{'PASS' if r['pass'] else 'FAIL'}  {r['test_id']:8s} {r['observed'][:110]}", flush=True)

    if not args.only:
        print("執行 E3-1 故障恢復（100 筆）...", flush=True)
        res["e3_recovery"] = e3_recovery(100)
        print("執行 E3-3 實際儲存量（1000 筆）...", flush=True)
        res["e3_storage"] = e3_storage(1000)
        if not args.quick:
            print(f"執行 E3-2 偵測延遲（每種攻擊 {args.trials} 次，約 {args.trials * 2 * 1.5:.0f} 秒）...", flush=True)
            res["e3_latency"] = e3_detection_latency(args.trials)

    res["elapsed_s"] = round(time.perf_counter() - started, 1)
    out_dir = ROOT_DIR / "data" / "experiments"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    (out_dir / f"results_{stamp}.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    md = to_markdown(res)
    (out_dir / "experiments_report.md").write_text(md, encoding="utf-8")

    failed = [s["test_id"] for s in res["scenarios"] if not s["pass"]]
    print("\n" + "=" * 70)
    print(f"測試矩陣：{len(res['scenarios']) - len(failed)}/{len(res['scenarios'])} 通過" + (f"；失敗：{failed}" if failed else ""))
    print(f"報告：{out_dir / 'experiments_report.md'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
