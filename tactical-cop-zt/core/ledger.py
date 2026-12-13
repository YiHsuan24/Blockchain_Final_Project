from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.crypto_core import MerkleTree, TacticalAID, canonicalize_payload

HEADER_FIELDS = (
    "height",
    "timestamp",
    "prev_hash",
    "merkle_root",
    "leaf_count",
    "aggregator_id",
    "block_type",
)


class TrustLedger:
    """
    許可制單聚合者雜湊簽章稽核鏈
    (Permissioned Single-Aggregator Hash-Chained Audit Ledger)。

    設計邊界：
    1. 由單一服務程序維護雜湊鏈與 Merkle Commitment，
       並由聚合者對區塊頭進行 ECDSA P-256 簽章。

    2. 不包含跨獨立節點的帳本複製、Leader Election、
       Raft 或 PBFT 共識。

    3. 區塊提交成功僅代表本地寫入程序完成（JSONL 追加並 fsync），
       不代表跨節點確認或分散式最終性。

    4. 本地歷史完整性驗證仍依賴聚合者簽章金鑰
       及可信的驗證基準；無法單獨防止管理者重寫歷史。

    儲存格式：
    - 每個區塊為 JSONL 檔案中的一行，只追加不覆寫（每次提交 O(1) 寫入）。
    - 服務重啟時載入既有帳本並延續高度，不再於啟動時清空。
    - 區塊本體額外保存 leaf_hashes（葉節點指紋）與 leaf_uids（對應情資 uid），
      供漏報比對、刪除偵測與 Merkle Proof 重建使用；兩者均以區塊頭中的
      leaf_count 與 merkle_root 綁定驗證。
    """

    def __init__(self, chain_path: Path, aggregator_aid: TacticalAID) -> None:
        self.chain_path = chain_path
        self.aggregator_aid = aggregator_aid
        self.blocks: list[dict[str, Any]] = []
        self._uid_index: dict[str, tuple[int, int]] = {}
        self.chain_path.parent.mkdir(parents=True, exist_ok=True)
        if self.chain_path.exists() and self.chain_path.stat().st_size > 0:
            self._load()
        else:
            self.reset()

    # ------------------------------------------------------------------
    # 儲存
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_header_hash(header: dict[str, Any]) -> str:
        return hashlib.sha256(canonicalize_payload(header)).hexdigest()

    def _append_line(self, block: dict[str, Any]) -> None:
        line = json.dumps(block, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self.chain_path.open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    def _load(self) -> None:
        blocks: list[dict[str, Any]] = []
        with self.chain_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    blocks.append(json.loads(line))
        self.blocks = blocks
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        self._uid_index = {}
        for blk in self.blocks:
            for i, uid in enumerate(blk.get("leaf_uids", [])):
                self._uid_index[uid] = (blk["height"], i)

    def reset(self) -> None:
        """初始化創世區塊（Genesis Block）並重建本地帳本（僅供示範重置）。"""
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
            "leaf_uids": [],
        }
        self.chain_path.write_text("", encoding="utf-8")
        self.blocks = []
        self._uid_index = {}
        self._append_line(genesis_block)
        self.blocks.append(genesis_block)

    # ------------------------------------------------------------------
    # 寫入
    # ------------------------------------------------------------------

    @property
    def latest_block(self) -> dict[str, Any]:
        return self.blocks[-1]

    def append_block(
        self,
        leaf_hashes: list[str],
        block_type: str = "MICRO_BATCH",
        leaf_uids: list[str] | None = None,
    ) -> tuple[dict[str, Any], MerkleTree]:
        """將一批子單位情報指紋建構梅克爾樹，簽署區塊頭並追加至狀態鏈。"""
        if leaf_uids is not None and len(leaf_uids) != len(leaf_hashes):
            raise ValueError("leaf_uids 與 leaf_hashes 長度不一致。")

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
            "leaf_uids": list(leaf_uids or []),
        }
        self._append_line(block)
        self.blocks.append(block)
        for i, uid in enumerate(block["leaf_uids"]):
            self._uid_index[uid] = (block["height"], i)
        return block, tree

    # ------------------------------------------------------------------
    # 查詢
    # ------------------------------------------------------------------

    def get_block(self, height: int | None) -> dict[str, Any] | None:
        if height is not None and 0 <= height < len(self.blocks):
            return self.blocks[height]
        return None

    def get_all_committed_hashes(self) -> set[str]:
        """回傳所有已上鏈錨定之情資指紋集合，供旁路隱匿比對使用。"""
        committed: set[str] = set()
        for blk in self.blocks[1:]:
            committed.update(blk.get("leaf_hashes", []))
        return committed

    def get_committed_uid_map(self) -> dict[str, str]:
        """回傳 {uid: 已上鏈 payload_hash}，供資料庫刪除（MISSING_RECORD）偵測使用。"""
        out: dict[str, str] = {}
        for blk in self.blocks[1:]:
            for uid, h in zip(blk.get("leaf_uids", []), blk.get("leaf_hashes", [])):
                out[uid] = h
        return out

    def locate_uid(self, uid: str) -> tuple[dict[str, Any], int, str, list[dict[str, str]]] | None:
        """
        依 uid 從帳本（而非可遭竄改的資料庫）找出：區塊、葉索引、已承諾指紋與 Merkle Proof。
        供還原流程重建正確的 block_height / merkle_proof。
        """
        pos = self._uid_index.get(uid)
        if pos is None:
            return None
        height, idx = pos
        blk = self.blocks[height]
        tree = MerkleTree(blk["leaf_hashes"])
        return blk, idx, blk["leaf_hashes"][idx], tree.get_proof(idx)

    # ------------------------------------------------------------------
    # 驗證
    # ------------------------------------------------------------------

    def verify_chain(self, identity_registry: dict[str, str]) -> tuple[bool, list[str]]:
        """驗證整條狀態鏈的高度、雜湊串接、葉節點數、梅克爾樹根與聚合者簽章。"""
        errors: list[str] = []
        if not self.blocks:
            return False, ["EMPTY_CHAIN"]

        for idx, blk in enumerate(self.blocks):
            try:
                header = {k: blk[k] for k in HEADER_FIELDS}
            except KeyError as exc:
                errors.append(f"BLOCK_{idx}_MISSING_FIELD_{exc.args[0]}")
                continue

            if blk["height"] != idx:
                errors.append(f"BLOCK_{idx}_HEIGHT_MISMATCH")

            expected_hash = self._compute_header_hash(header)
            if not hmac.compare_digest(expected_hash, blk["block_hash"]):
                errors.append(f"BLOCK_{idx}_HEADER_HASH_MISMATCH")

            leaf_hashes = blk.get("leaf_hashes", [])
            leaf_uids = blk.get("leaf_uids", [])

            # 綁定區塊頭中已簽署的 leaf_count，阻擋增刪或複製葉節點
            if len(leaf_hashes) != blk["leaf_count"]:
                errors.append(f"BLOCK_{idx}_LEAF_COUNT_MISMATCH")
            if leaf_uids and len(leaf_uids) != len(leaf_hashes):
                errors.append(f"BLOCK_{idx}_LEAF_UID_COUNT_MISMATCH")

            if idx > 0:
                prev_blk = self.blocks[idx - 1]
                if not hmac.compare_digest(blk["prev_hash"], prev_blk["block_hash"]):
                    errors.append(f"BLOCK_{idx}_BROKEN_PREV_HASH_LINK")

                try:
                    root_ok = bool(leaf_hashes) and MerkleTree(leaf_hashes).root == blk["merkle_root"]
                except ValueError:
                    root_ok = False
                if not root_ok:
                    errors.append(f"BLOCK_{idx}_MERKLE_ROOT_MISMATCH")

            pub_pem = identity_registry.get(blk["aggregator_id"])
            if not pub_pem or not TacticalAID.verify_digest(
                blk["block_hash"], blk["aggregator_sig"], pub_pem
            ):
                errors.append(f"BLOCK_{idx}_INVALID_AGGREGATOR_SIGNATURE")

        return len(errors) == 0, errors
