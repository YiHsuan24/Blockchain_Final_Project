from __future__ import annotations

import hashlib
import json
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# 將專案根目錄加入模組搜尋路徑，支援直接執行 python scripts/benchmark.py
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import cryptography  # noqa: E402

from core.crypto_core import (  # noqa: E402
    MerkleTree,
    TacticalAID,
    canonicalize_payload,
    compute_bound_leaf_digest,
    compute_cot_hash,
    create_cot_payload,
)

BATCH_SIZES = (100, 500, 1000)
ROUNDS = 30
WARMUP = 200
SECONDS_PER_DAY = 86_400

# 緊湊二進位區塊頭固定長度（設計估算，非實作；單位：Bytes）：
# height(8) + timestamp_us(8) + prev_hash(32) + merkle_root(32)
# + leaf_count(4) + aggregator_id(16) + merkle_scheme(1) + raw_ecdsa_p256_sig_r_s(64) = 165 Bytes
COMPACT_BINARY_HEADER_BYTES = 165
# 緊湊二進位每個葉節點：32-byte 指紋 + 8-byte 情資序號索引（設計估算）
COMPACT_BINARY_LEAF_BYTES = 32 + 8


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1)))))
    return ordered[k]


def _stats(per_round_totals: list[float], n: int) -> dict[str, float]:
    """以「每輪總耗時 / n」作為該輪單筆耗時樣本，回傳統計量（單位 ms）。"""
    per_item = [t / n for t in per_round_totals]
    return {
        "total_median": statistics.median(per_round_totals),
        "item_median": statistics.median(per_item),
        "item_p95": _p95(per_item),
        "item_sd": statistics.stdev(per_item) if len(per_item) > 1 else 0.0,
    }


def run_latency_benchmark(
    batch_sizes: tuple[int, ...] = BATCH_SIZES,
    rounds: int = ROUNDS,
) -> list[dict[str, Any]]:
    """對不同批次規模執行多輪延遲壓測，回傳平均耗時與梅克爾路徑深度。"""
    platoon_aid = TacticalAID("Platoon-1")
    battalion_aid = TacticalAID("Battalion-HQ")
    platoon_pub = platoon_aid.public_key_pem

    # 預熱（Warm-up），避免首次載入加密後端造成第一筆數據偏移
    warm_cot = create_cot_payload(
        "Platoon-1", "Enemy_Tank", 25.0173, 121.5398, seq_no=0)
    for _ in range(WARMUP):
        h = compute_cot_hash(warm_cot)
        s = platoon_aid.sign_digest(h)
        assert TacticalAID.verify_digest(h, s, platoon_pub)

    results: list[dict[str, Any]] = []

    for n in batch_sizes:
        hash_totals: list[float] = []
        sign_totals: list[float] = []
        verify_totals: list[float] = []
        merkle_build_totals: list[float] = []
        spv_totals: list[float] = []
        proof_depth = 0

        for r in range(rounds):
            cots = [
                create_cot_payload(
                    unit_id="Platoon-1",
                    target_type="Enemy_Tank",
                    lat=25.0173 + i * 0.00001,
                    lon=121.5398 + i * 0.00001,
                    seq_no=r * 10000 + i + 1,
                )
                for i in range(n)
            ]

            # 1. CoT 規範化序列化 + SHA-256
            t0 = time.perf_counter()
            hashes = [compute_cot_hash(c) for c in cots]
            hash_totals.append((time.perf_counter() - t0) * 1000)

            # 2. 前線終端 AID (ECDSA P-256) 簽章
            t0 = time.perf_counter()
            sigs = [platoon_aid.sign_digest(h) for h in hashes]
            sign_totals.append((time.perf_counter() - t0) * 1000)

            # 3. 營部／指揮中心 ECDSA P-256 驗章
            t0 = time.perf_counter()
            for h, s in zip(hashes, sigs):
                if not TacticalAID.verify_digest(h, s, platoon_pub):
                    raise RuntimeError("ECDSA 驗章失敗")
            verify_totals.append((time.perf_counter() - t0) * 1000)

            # 4. 營部建構 UID-Bound 梅克爾樹（含 uid 綁定摘要）+ 區塊頭簽章
            t0 = time.perf_counter()
            bound = [compute_bound_leaf_digest(c["uid"], h) for c, h in zip(cots, hashes)]
            tree = MerkleTree(bound)
            _ = battalion_aid.sign_digest(tree.root)
            merkle_build_totals.append((time.perf_counter() - t0) * 1000)
            proof_depth = len(tree.get_proof(0))

            # 5. SPV 路徑產生與單筆抽驗（全量 n 筆取平均）
            t0 = time.perf_counter()
            for idx, h in enumerate(bound):
                proof = tree.get_proof(idx)
                if not MerkleTree.verify_proof(h, proof, tree.root):
                    raise RuntimeError("Merkle Proof 驗證失敗")
            spv_totals.append((time.perf_counter() - t0) * 1000)

        st = {
            "hash": _stats(hash_totals, n),
            "sign": _stats(sign_totals, n),
            "verify": _stats(verify_totals, n),
            "merkle": _stats(merkle_build_totals, n),
            "spv": _stats(spv_totals, n),
        }
        per_round_single = [
            (hash_totals[i] + sign_totals[i] + verify_totals[i]
             + merkle_build_totals[i] + spv_totals[i]) / n
            for i in range(rounds)
        ]

        results.append(
            {
                "n": n,
                "stats": st,
                "proof_depth": proof_depth,
                "single_median": statistics.median(per_round_single),
                "single_p95": _p95(per_round_single),
                "single_sd": statistics.stdev(per_round_single) if rounds > 1 else 0.0,
            }
        )

    return results


def measure_unit_sizes() -> dict[str, int]:
    """以實際產出之序列化封包量測單筆 Signed_CoT 與單一鏈上區塊頭位元組大小。"""
    platoon_aid = TacticalAID("Platoon-1")
    battalion_aid = TacticalAID("Battalion-HQ")

    sample_cot = create_cot_payload(
        "Platoon-1", "Enemy_Tank", 25.017300, 121.539800, seq_no=100001)
    signed_cot = platoon_aid.sign_cot(sample_cot)
    signed_cot_bytes = len(canonicalize_payload(signed_cot))

    sample_header = {
        "height": 172800,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "prev_hash": "a" * 64,
        "merkle_root": "b" * 64,
        "leaf_count": 100,
        "aggregator_id": "Battalion-HQ",
        "block_type": "MICRO_BATCH",
        "merkle_scheme": "UID_BOUND_V1",
    }
    block_hash = hashlib.sha256(
        canonicalize_payload(sample_header)).hexdigest()
    committed_header = {
        **sample_header,
        "block_hash": block_hash,
        "aggregator_sig": battalion_aid.sign_digest(block_hash),
    }
    header_json_bytes = len(canonicalize_payload(committed_header))

    # 依實際帳本 JSONL 格式量測「每增加一個葉節點」的位元組數（leaf_hashes + leaf_uids）
    def jsonl_line(k: int) -> int:
        blk = {
            **committed_header,
            "leaf_hashes": ["c" * 64] * k,
            "leaf_uids": [f"Platoon-1-{i:06d}" for i in range(k)],
        }
        return len(json.dumps(blk, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1

    leaf_json_bytes = (jsonl_line(101) - jsonl_line(1)) / 100

    return {
        "signed_cot_bytes": signed_cot_bytes,
        "header_json_bytes": header_json_bytes,
        "header_binary_bytes": COMPACT_BINARY_HEADER_BYTES,
        "leaf_json_bytes": leaf_json_bytes,
        "leaf_binary_bytes": COMPACT_BINARY_LEAF_BYTES,
    }


def run_storage_estimation(sizes: dict[str, int]) -> list[dict[str, Any]]:
    """
    對比「傳統全量 CoT 上鏈」與「本系統雙軌架構（僅鏈上錨定 Merkle Root 區塊頭）」之每日容量需求。
    """
    scenarios = [
        {"name": "低強度警戒（排／連級）", "cot_per_sec": 10, "batch_interval_s": 1.0},
        {"name": "常態巡邏（營級）", "cot_per_sec": 50, "batch_interval_s": 0.5},
        {"name": "高強度接戰（營級滿載）", "cot_per_sec": 200, "batch_interval_s": 0.5},
        {"name": "大規模聯合作戰（旅級）", "cot_per_sec": 500, "batch_interval_s": 0.5},
    ]

    rows: list[dict[str, Any]] = []
    for sc in scenarios:
        daily_cots = int(sc["cot_per_sec"] * SECONDS_PER_DAY)
        daily_blocks = int(SECONDS_PER_DAY / sc["batch_interval_s"])
        leaves_per_block = int(sc["cot_per_sec"] * sc["batch_interval_s"])

        mib = 1024 ** 2
        full_chain_mib = (daily_cots * sizes["signed_cot_bytes"]) / mib
        header_json_mib = (daily_blocks * sizes["header_json_bytes"]) / mib
        header_bin_mib = (daily_blocks * sizes["header_binary_bytes"]) / mib
        # 本系統帳本實際保存葉節點（漏報比對、刪除偵測、Proof 重建所需）
        ledger_json_mib = header_json_mib + (daily_cots * sizes["leaf_json_bytes"]) / mib
        ledger_bin_mib = header_bin_mib + (daily_cots * sizes["leaf_binary_bytes"]) / mib

        saving_json_pct = (1.0 - ledger_json_mib / full_chain_mib) * 100.0
        saving_bin_pct = (1.0 - ledger_bin_mib / full_chain_mib) * 100.0
        saving_header_only_pct = (1.0 - header_bin_mib / full_chain_mib) * 100.0

        rows.append(
            {
                **sc,
                "daily_cots": daily_cots,
                "daily_blocks": daily_blocks,
                "leaves_per_block": leaves_per_block,
                "full_chain_gib": full_chain_mib / 1024,
                "header_json_mib": header_json_mib,
                "header_bin_mib": header_bin_mib,
                "ledger_json_gib": ledger_json_mib / 1024,
                "ledger_bin_gib": ledger_bin_mib / 1024,
                "saving_json_pct": saving_json_pct,
                "saving_bin_pct": saving_bin_pct,
                "saving_header_only_pct": saving_header_only_pct,
            }
        )

    return rows


def build_markdown_report(
    latency_rows: list[dict[str, Any]],
    sizes: dict[str, int],
    storage_rows: list[dict[str, Any]],
) -> str:
    env_info = (
        f"{platform.system()} {platform.release()} / Python {platform.python_version()} / "
        f"cryptography {cryptography.__version__} / CPU: {platform.processor() or platform.machine()}"
    )

    def fmt(st: dict[str, float]) -> str:
        return f"{st['item_median']:.4f} / {st['item_p95']:.4f} (±{st['item_sd']:.4f})"

    lines = [
        "### 實測效能與鏈上儲存容量評估（可併入報告第 5、6 節）",
        "",
        f"- **測試環境**：{env_info}",
        f"- **方法**：單執行緒；預熱 {WARMUP} 次；每組規模 {ROUNDS} 輪。表中單筆耗時為「中位數 / p95（±標準差）」，單位 ms。",
        f"- **實測封包大小**：單筆 `Signed_CoT` = **{sizes['signed_cot_bytes']} Bytes**；"
        f"區塊頭（JSON）= **{sizes['header_json_bytes']} Bytes**；"
        f"每個葉節點於帳本 JSONL 中 = **{sizes['leaf_json_bytes']:.1f} Bytes**（leaf_hash + leaf_uid）；"
        f"緊湊二進位估算：區塊頭 {sizes['header_binary_bytes']} Bytes、每葉 {sizes['leaf_binary_bytes']} Bytes。",
        "- **Merkle 樹**：RFC 6962 風格（葉 0x00／內部 0x01 前綴，奇數節點晉升不複製）；葉節點輸入為 UID-Bound 摘要（UID_BOUND_V1）。",
        "",
        "#### 表 5-1：不同情資批次規模之密碼學與梅克爾樹延遲（單筆：中位數 / p95 (±SD)，ms）",
        "",
        "| 批次筆數 (N) | SHA-256 | ECDSA P-256 簽章 | ECDSA P-256 驗章 | Merkle 建樹+簽章（批次總計中位數） | Proof 深度 / 單筆抽驗 | 單筆總密碼學開銷 |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in latency_rows:
        st = r["stats"]
        lines.append(
            f"| {r['n']} | {fmt(st['hash'])} | {fmt(st['sign'])} | {fmt(st['verify'])} | "
            f"{st['merkle']['total_median']:.2f} ms | "
            f"{r['proof_depth']} 步 / {st['spv']['item_median']:.4f} | "
            f"**{r['single_median']:.4f}** / {r['single_p95']:.4f} |"
        )

    lines.extend(
        [
            "",
            "#### 表 6-1：每日帳本儲存容量估算（傳統全量上鏈 vs. 本系統梅克爾錨定，含葉節點）",
            "",
            "> 單位為二進位前綴（GiB = 1024³ Bytes、MiB = 1024² Bytes）。"
            "「僅區塊頭」欄為理論下限（葉節點移至鏈下時），本系統現行帳本因漏報比對與刪除偵測需保存葉節點。",
            "",
            "| 作戰強度情境 | 情資速率 / 聚合週期 | 每日情資總數 | 傳統全量上鏈 | 本系統帳本（JSONL / 二進位估算） | 節省比例（JSONL / 二進位） | 僅區塊頭下限（二進位）與節省 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )

    for s in storage_rows:
        lines.append(
            f"| {s['name']} | "
            f"{s['cot_per_sec']} 筆/秒 / {s['batch_interval_s']} 秒 ({s['leaves_per_block']} 筆/塊) | "
            f"{s['daily_cots']:,} 筆 | "
            f"{s['full_chain_gib']:.2f} GiB/日 | "
            f"{s['ledger_json_gib']:.2f} GiB / {s['ledger_bin_gib']:.2f} GiB | "
            f"**{s['saving_json_pct']:.2f}%** / **{s['saving_bin_pct']:.2f}%** | "
            f"{s['header_bin_mib']:.2f} MiB（{s['saving_header_only_pct']:.2f}%） |"
        )

    lines.extend(
        [
            "",
            "註：帳本容量與「情資總量」呈 O(N) 線性關係（葉節點），區塊頭部分則與「時間」呈線性、與情資量無關。",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    print("正在執行 100 / 500 / 1000 筆密碼學與梅克爾樹延遲壓測...")
    latency_rows = run_latency_benchmark()

    print("正在量測實際序列化封包大小並計算每日鏈上容量...")
    sizes = measure_unit_sizes()
    storage_rows = run_storage_estimation(sizes)

    md_report = build_markdown_report(latency_rows, sizes, storage_rows)

    out_path = ROOT_DIR / "data" / "benchmark_report.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md_report, encoding="utf-8")

    print("\n" + "=" * 78)
    print(md_report)
    print("=" * 78)
    print(f"Markdown 報表已輸出至：{out_path}")


if __name__ == "__main__":
    main()
