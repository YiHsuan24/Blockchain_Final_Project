from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.crypto_core import MerkleTree, TacticalAID, canonicalize_payload


class TrustLedger:
    """
    許可制單聚合者雜湊簽章稽核鏈
    (Permissioned Single-Aggregator Hash-Chained Audit Ledger)。

    設計邊界：
    1. 由單一服務程序維護雜湊鏈與 Merkle Commitment，
       並由聚合者對區塊頭進行 ECDSA P-256 簽章。

    2. 不包含跨獨立節點的帳本複製、Leader Election、
       Raft 或 PBFT 共識。

    3. 區塊提交成功僅代表本地寫入程序完成，
       不代表跨節點確認或分散式最終性。

    4. 本地歷史完整性驗證仍依賴聚合者簽章金鑰
       及可信的驗證基準；無法單獨防止管理者重寫歷史。
    """

    def __init__(self, chain_path: Path, aggregator_aid: TacticalAID) -> None:
        self.chain_path = chain_path
        self.aggregator_aid = aggregator_aid
        self.blocks: list[dict[str, Any]] = []
        self.chain_path.parent.mkdir(parents=True, exist_ok=True)
        self.reset()

    @staticmethod
    def _compute_header_hash(header: dict[str, Any]) -> str:
        return hashlib.sha256(canonicalize_payload(header)).hexdigest()

    def _save(self) -> None:
        self.chain_path.write_text(
            json.dumps(self.blocks, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def reset(self) -> None:
        """初始化創世區塊（Genesis Block）並覆寫本地帳本。"""
        genesis_header = {
            "height": 0,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "prev_hash": "0" * 64,
            "merkle_root": "0" * 64,
            "leaf_count": 0,
            "aggregator_id": self.aggregator_aid.unit_id,
            "block_type": "GENESIS",
        }
        block_hash = self._compute_header_hash(genesis_header)
        genesis_block = {
            **genesis_header,
            "block_hash": block_hash,
            "aggregator_sig": self.aggregator_aid.sign_digest(block_hash),
            "leaf_hashes": [],
        }
        self.blocks = [genesis_block]
        self._save()

    @property
    def latest_block(self) -> dict[str, Any]:
        return self.blocks[-1]

    def append_block(
        self,
        leaf_hashes: list[str],
        block_type: str = "MICRO_BATCH",
    ) -> tuple[dict[str, Any], MerkleTree]:
        """將一批子單位情報指紋建構梅克爾樹，簽署區塊頭並附加至狀態鏈。"""
        tree = MerkleTree(leaf_hashes)
        prev = self.latest_block

        header = {
            "height": prev["height"] + 1,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "prev_hash": prev["block_hash"],
            "merkle_root": tree.root,
            "leaf_count": len(leaf_hashes),
            "aggregator_id": self.aggregator_aid.unit_id,
            "block_type": block_type,
        }
        block_hash = self._compute_header_hash(header)
        block = {
            **header,
            "block_hash": block_hash,
            "aggregator_sig": self.aggregator_aid.sign_digest(block_hash),
            "leaf_hashes": list(leaf_hashes),
        }
        self.blocks.append(block)
        self._save()
        return block, tree

    def get_block(self, height: int) -> dict[str, Any] | None:
        if 0 <= height < len(self.blocks):
            return self.blocks[height]
        return None

    def get_all_committed_hashes(self) -> set[str]:
        """回傳所有已上鏈錨定之情資指紋集合，供旁路隱匿比對使用。"""
        committed: set[str] = set()
        for blk in self.blocks[1:]:
            committed.update(blk.get("leaf_hashes", []))
        return committed

    def verify_chain(self, identity_registry: dict[str, str]) -> tuple[bool, list[str]]:
        """驗證整條狀態鏈的雜湊串接、梅克爾樹根與營部簽章是否完整無損。"""
        errors: list[str] = []
        if not self.blocks:
            return False, ["EMPTY_CHAIN"]

        for idx, blk in enumerate(self.blocks):
            header = {
                "height": blk["height"],
                "timestamp": blk["timestamp"],
                "prev_hash": blk["prev_hash"],
                "merkle_root": blk["merkle_root"],
                "leaf_count": blk["leaf_count"],
                "aggregator_id": blk["aggregator_id"],
                "block_type": blk["block_type"],
            }
            expected_hash = self._compute_header_hash(header)
            if not hmac.compare_digest(expected_hash, blk["block_hash"]):
                errors.append(f"BLOCK_{idx}_HEADER_HASH_MISMATCH")

            if idx > 0:
                prev_blk = self.blocks[idx - 1]
                if not hmac.compare_digest(blk["prev_hash"], prev_blk["block_hash"]):
                    errors.append(f"BLOCK_{idx}_BROKEN_PREV_HASH_LINK")

                leaf_hashes = blk.get("leaf_hashes", [])
                if not leaf_hashes or MerkleTree(leaf_hashes).root != blk["merkle_root"]:
                    errors.append(f"BLOCK_{idx}_MERKLE_ROOT_MISMATCH")

            pub_pem = identity_registry.get(blk["aggregator_id"])
            if not pub_pem or not TacticalAID.verify_digest(
                blk["block_hash"], blk["aggregator_sig"], pub_pem
            ):
                errors.append(f"BLOCK_{idx}_INVALID_AGGREGATOR_SIGNATURE")

        return len(errors) == 0, errors
