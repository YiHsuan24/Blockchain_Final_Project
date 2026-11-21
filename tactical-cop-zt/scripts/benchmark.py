from __future__ import annotations
from core.crypto_core import (
    MerkleTree,
    TacticalAID,
    canonicalize_payload,
    compute_cot_hash,
    create_cot_payload,
)

import hashlib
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

from core.crypto_core import (  # noqa: E402
    MerkleTree,
    TacticalAID,
    canonicalize_payload,
    compute_cot_hash,
    create_cot_payload,
)

BATCH_SIZES = (100, 500, 1000)
ROUNDS = 3
SECONDS_PER_DAY = 86_400

# 生產環境二進位區塊頭緊湊編碼固定長度（單位：Bytes）：
# height(8) + timestamp_us(8) + prev_hash(32) + merkle_root(32)
# + leaf_count(4) + aggregator_id(16) + raw_ecdsa_p256_sig_r_s(64) = 164 Bytes
COMPACT_BINARY_HEADER_BYTES = 164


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
    for _ in range(20):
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

            # 4. 營部建構梅克爾樹 + 區塊頭簽章
            t0 = time.perf_counter()
            tree = MerkleTree(hashes)
            _ = battalion_aid.sign_digest(tree.root)
            merkle_build_totals.append((time.perf_counter() - t0) * 1000)
            proof_depth = len(tree.get_proof(0))

            # 5. SPV 路徑產生與單筆抽驗（全量 n 筆取平均）
            t0 = time.perf_counter()
            for idx, h in enumerate(hashes):
                proof = tree.get_proof(idx)
                if not MerkleTree.verify_proof(h, proof, tree.root):
                    raise RuntimeError("Merkle Proof 驗證失敗")
            spv_totals.append((time.perf_counter() - t0) * 1000)

        avg_hash_total = statistics.mean(hash_totals)
        avg_sign_total = statistics.mean(sign_totals)
        avg_verify_total = statistics.mean(verify_totals)
        avg_merkle_total = statistics.mean(merkle_build_totals)
        avg_spv_total = statistics.mean(spv_totals)

        # 單筆情資從產出到完成審計之純密碼學開銷（Hash + Sign + Verify + 均攤建樹 + SPV 抽驗）
        single_crypto_ms = (
            (avg_hash_total / n)
            + (avg_sign_total / n)
            + (avg_verify_total / n)
            + (avg_merkle_total / n)
            + (avg_spv_total / n)
        )

        results.append(
            {
                "n": n,
                "hash_total_ms": avg_hash_total,
                "hash_avg_ms": avg_hash_total / n,
                "sign_total_ms": avg_sign_total,
                "sign_avg_ms": avg_sign_total / n,
                "verify_total_ms": avg_verify_total,
                "verify_avg_ms": avg_verify_total / n,
                "merkle_total_ms": avg_merkle_total,
                "proof_depth": proof_depth,
                "spv_avg_ms": avg_spv_total / n,
                "single_crypto_ms": single_crypto_ms,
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
    }
    block_hash = hashlib.sha256(
        canonicalize_payload(sample_header)).hexdigest()
    committed_header = {
        **sample_header,
        "block_hash": block_hash,
        "aggregator_sig": battalion_aid.sign_digest(block_hash),
    }
    header_json_bytes = len(canonicalize_payload(committed_header))

    return {
        "signed_cot_bytes": signed_cot_bytes,
        "header_json_bytes": header_json_bytes,
        "header_binary_bytes": COMPACT_BINARY_HEADER_BYTES,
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

        full_chain_mb = (daily_cots * sizes["signed_cot_bytes"]) / (1024 ** 2)
        full_chain_gb = full_chain_mb / 1024
        dual_json_mb = (
            daily_blocks * sizes["header_json_bytes"]) / (1024 ** 2)
        dual_bin_mb = (
            daily_blocks * sizes["header_binary_bytes"]) / (1024 ** 2)

        saving_json_pct = (1.0 - (dual_json_mb / full_chain_mb)) * 100.0
        saving_bin_pct = (1.0 - (dual_bin_mb / full_chain_mb)) * 100.0

        rows.append(
            {
                **sc,
                "daily_cots": daily_cots,
                "daily_blocks": daily_blocks,
                "leaves_per_block": leaves_per_block,
                "full_chain_gb": full_chain_gb,
                "dual_json_mb": dual_json_mb,
                "dual_bin_mb": dual_bin_mb,
                "saving_json_pct": saving_json_pct,
                "saving_bin_pct": saving_bin_pct,
            }
        )

    return rows


def build_markdown_report(
    latency_rows: list[dict[str, Any]],
    sizes: dict[str, int],
    storage_rows: list[dict[str, Any]],
) -> str:
    env_info = f"{platform.system()} {platform.release()} / Python {platform.python_version()} / CPU: {platform.processor() or 'x86_64'}"

    lines = [
        "### 實測效能與鏈上儲存容量評估（可併入報告第 5、6 節）",
        "",
        f"- **測試環境**：{env_info}（每組規模重複測試 {ROUNDS} 輪取平均值）",
        f"- **實測封包大小**：單筆 `Signed_CoT` = **{sizes['signed_cot_bytes']} Bytes**；單一狀態鏈區塊頭（JSON 格式）= **{sizes['header_json_bytes']} Bytes**；緊湊二進位區塊頭（Binary）= **{sizes['header_binary_bytes']} Bytes**。",
        "",
        "#### 表 5-1：不同情資批次規模之密碼學與梅克爾樹壓測延遲",
        "",
        "| 批次筆數 (N) | SHA-256 總耗時 (平均) | ECDSA P-256 簽章 (平均) | ECDSA P-256 驗章 (平均) | Merkle 建樹+簽章 | Proof 深度 / 單筆抽驗 | 單筆總密碼學開銷 |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in latency_rows:
        lines.append(
            f"| {r['n']} | "
            f"{r['hash_total_ms']:.2f} ms ({r['hash_avg_ms']:.4f} ms) | "
            f"{r['sign_total_ms']:.2f} ms ({r['sign_avg_ms']:.4f} ms) | "
            f"{r['verify_total_ms']:.2f} ms ({r['verify_avg_ms']:.4f} ms) | "
            f"{r['merkle_total_ms']:.2f} ms | "
            f"{r['proof_depth']} 步 / {r['spv_avg_ms']:.4f} ms | "
            f"**{r['single_crypto_ms']:.4f} ms** |"
        )

    lines.extend(
        [
            "",
            "#### 表 6-1：每日鏈上儲存容量估算（傳統全量上鏈 vs. 本系統雙軌梅克爾錨定）",
            "",
            "| 作戰強度情境 | 情資速率 / 聚合週期 | 每日情資總數 | 傳統全量上鏈容量 | 本系統鏈上容量（JSON / Binary） | 鏈上空間節省比例（JSON / Binary） |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
    )

    for s in storage_rows:
        lines.append(
            f"| {s['name']} | "
            f"{s['cot_per_sec']} 筆/秒 / {s['batch_interval_s']} 秒 ({s['leaves_per_block']} 筆/塊) | "
            f"{s['daily_cots']:,} 筆 | "
            f"{s['full_chain_gb']:.2f} GB/日 | "
            f"{s['dual_json_mb']:.2f} MB / {s['dual_bin_mb']:.2f} MB | "
            f"**{s['saving_json_pct']:.2f}%** / **{s['saving_bin_pct']:.2f}%** |"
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
