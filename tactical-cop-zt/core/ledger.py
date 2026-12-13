from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.crypto_core import (
    MerkleTree,
    TacticalAID,
    canonicalize_payload,
    compute_bound_leaf_digest,
)

BASE_HEADER_FIELDS = (
    "height",
    "timestamp",
    "prev_hash",
    "merkle_root",
    "leaf_count",
    "aggregator_id",
    "block_type",
)

# 區塊格式版本：
# - 無 merkle_scheme 欄位之區塊視為 v8 舊格式：葉節點輸入為 payload_hash，leaf_uids 不受承諾保護。
# - UID_BOUND_V1（v9）：葉節點輸入為 compute_bound_leaf_digest(uid, payload_hash)，
#   且 merkle_scheme 欄位納入已簽署之區塊頭。
SCHEME_LEGACY_V8 = "PAYLOAD_HASH_V8"
SCHEME_UID_BOUND_V1 = "UID_BOUND_V1"
CURRENT_SCHEME = SCHEME_UID_BOUND_V1


class LedgerReadOnlyError(RuntimeError):
    """帳本載入時偵測到損壞，為保留證據而拒絕追加新區塊。"""


def block_scheme(block: dict[str, Any]) -> str:
    return block.get("merkle_scheme", SCHEME_LEGACY_V8)


def header_of(block: dict[str, Any]) -> dict[str, Any]:
    header = {k: block[k] for k in BASE_HEADER_FIELDS}
    if "merkle_scheme" in block:
        header["merkle_scheme"] = block["merkle_scheme"]
    return header


def leaf_input_for(block: dict[str, Any], uid: str, payload_hash: str) -> str:
    """依區塊格式版本，回傳某筆情資在該區塊中作為 Merkle 葉節點輸入的 32-byte 摘要。"""
    if block_scheme(block) == SCHEME_UID_BOUND_V1:
        return compute_bound_leaf_digest(uid, payload_hash)
    return payload_hash


def leaf_inputs_of(block: dict[str, Any]) -> list[str]:
    hashes = block.get("leaf_hashes", [])
    if block_scheme(block) == SCHEME_UID_BOUND_V1:
        uids = block.get("leaf_uids", [])
        if len(uids) != len(hashes):
            raise ValueError("leaf_uids 與 leaf_hashes 數量不一致")
        return [compute_bound_leaf_digest(u, h) for u, h in zip(uids, hashes)]
    return list(hashes)


class TrustLedger:
    """
    許可制單聚合者雜湊簽章稽核鏈
    (Permissioned Single-Aggregator Hash-Chained Audit Ledger)。

    設計邊界：
    1. 單一服務程序維護雜湊鏈與 Merkle Commitment，聚合者以 ECDSA P-256 簽署區塊頭。
    2. 不包含跨獨立節點的帳本複製、Leader Election、Raft 或 PBFT 共識。
    3. 提交成功僅代表本地 JSONL 追加並 fsync 完成，不代表分散式最終性。
    4. 歷史完整性驗證依賴聚合者金鑰與可信驗證基準；無法單獨防止持鑰管理者重寫歷史。

    儲存與故障語意：
    - 每個區塊為 JSONL 一行，只追加不覆寫；重啟時載入既有帳本並延續高度。
    - 最後一行若為未寫完的撕裂紀錄（torn write）：原始位元組另存為
      `<帳本>.torn-<時間>` 作為證據，再截斷至最後一個完整行（該區塊從未完成提交，
      其情資仍在 Outbox 中待重新提交）。
    - 中間任一行無法解析：視為帳本損壞，進入唯讀模式並拒絕追加，避免覆寫證據。
    """

    def __init__(self, chain_path: Path, aggregator_aid: TacticalAID, repair_torn_tail: bool = True) -> None:
        self.chain_path = chain_path
        self.aggregator_aid = aggregator_aid
        self.blocks: list[dict[str, Any]] = []
        self.read_only = False
        self.load_errors: list[str] = []
        self.load_warnings: list[str] = []
        self._uid_index: dict[str, tuple[int, int]] = {}
        self._reset_verify_cache()
        self.chain_path.parent.mkdir(parents=True, exist_ok=True)
        if self.chain_path.exists() and self.chain_path.stat().st_size > 0:
            self._load(repair_torn_tail=repair_torn_tail)
        if not self.blocks and not self.read_only:
            self.reset()

    @classmethod
    def open_readonly(cls, chain_path: Path, aggregator_aid: TacticalAID) -> "TrustLedger":
        """以唯讀方式載入帳本（不截斷、不修復、不建立創世區塊），供磁碟驗證使用。"""
        obj = cls.__new__(cls)
        obj.chain_path = chain_path
        obj.aggregator_aid = aggregator_aid
        obj.blocks = []
        obj.read_only = True
        obj.load_errors = []
        obj.load_warnings = []
        obj._uid_index = {}
        obj._reset_verify_cache()
        if chain_path.exists():
            obj._load(repair_torn_tail=False)
        return obj

    # ------------------------------------------------------------------
    # 儲存
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_header_hash(header: dict[str, Any]) -> str:
        return hashlib.sha256(canonicalize_payload(header)).hexdigest()

    def _append_line(self, block: dict[str, Any]) -> None:
        line = json.dumps(block, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self.chain_path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    def _load(self, repair_torn_tail: bool) -> None:
        raw = self.chain_path.read_bytes()
        segments = raw.split(b"\n")
        tail = segments.pop()            # 最後一個換行之後的內容（正常情況為空）
        blocks: list[dict[str, Any]] = []

        for lineno, seg in enumerate(segments, start=1):
            if not seg.strip():
                continue
            try:
                blocks.append(json.loads(seg.decode("utf-8")))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self.load_errors.append(f"LEDGER_PARSE_ERROR_LINE_{lineno}")
                self.read_only = True

        if tail.strip():
            try:
                blocks.append(json.loads(tail.decode("utf-8")))
                # 完整 JSON 但缺少換行：補上換行後即為正常紀錄
                if repair_torn_tail and not self.read_only:
                    with self.chain_path.open("ab") as f:
                        f.write(b"\n")
                        f.flush()
                        os.fsync(f.fileno())
                self.load_warnings.append("LEDGER_TAIL_MISSING_NEWLINE")
            except (json.JSONDecodeError, UnicodeDecodeError):
                if repair_torn_tail and not self.read_only:
                    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    evidence = self.chain_path.with_name(f"{self.chain_path.name}.torn-{ts}")
                    evidence.write_bytes(tail)
                    with self.chain_path.open("r+b") as f:
                        f.truncate(len(raw) - len(tail))
                        f.flush()
                        os.fsync(f.fileno())
                    self.load_warnings.append(f"LEDGER_TORN_TAIL_QUARANTINED:{evidence.name}")
                else:
                    self.load_errors.append("LEDGER_TORN_TAIL")

        self.blocks = blocks
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        self._uid_index = {}
        for blk in self.blocks:
            for i, uid in enumerate(blk.get("leaf_uids", [])):
                self._uid_index.setdefault(uid, (blk["height"], i))

    def reset(self) -> None:
        """初始化創世區塊並重建本地帳本（僅供示範重置）。"""
        genesis_header = {
            "height": 0,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "prev_hash": "0" * 64,
            "merkle_root": "0" * 64,
            "leaf_count": 0,
            "aggregator_id": self.aggregator_aid.unit_id,
            "block_type": "GENESIS",
            "merkle_scheme": CURRENT_SCHEME,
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
        self.read_only = False
        self.load_errors = []
        self.load_warnings = []
        self._reset_verify_cache()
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
        """將一批情資（uid, payload_hash）建構 UID-Bound 梅克爾樹，簽署區塊頭並追加至帳本。"""
        if self.read_only:
            raise LedgerReadOnlyError("帳本已偵測到損壞並處於唯讀模式，拒絕追加。")
        if not leaf_hashes:
            raise ValueError("區塊至少需要 1 筆情資。")
        uids = list(leaf_uids or [])
        if len(uids) != len(leaf_hashes):
            raise ValueError("UID_BOUND_V1 區塊必須提供與 leaf_hashes 等長的 leaf_uids。")
        if len(set(uids)) != len(uids):
            raise ValueError("同一區塊內出現重複 uid。")
        already = [u for u in uids if u in self._uid_index]
        if already:
            raise ValueError(f"uid 已存在於帳本，拒絕重複承諾：{already[:3]}")

        draft = {"merkle_scheme": CURRENT_SCHEME, "leaf_hashes": list(leaf_hashes), "leaf_uids": uids}
        tree = MerkleTree(leaf_inputs_of(draft))
        prev = self.latest_block

        header = {
            "height": prev["height"] + 1,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "prev_hash": prev["block_hash"],
            "merkle_root": tree.root,
            "leaf_count": len(leaf_hashes),
            "aggregator_id": self.aggregator_aid.unit_id,
            "block_type": block_type,
            "merkle_scheme": CURRENT_SCHEME,
        }
        block_hash = self._compute_header_hash(header)
        block = {
            **header,
            "block_hash": block_hash,
            "aggregator_sig": self.aggregator_aid.sign_digest(block_hash),
            "leaf_hashes": list(leaf_hashes),
            "leaf_uids": uids,
        }
        self._append_line(block)
        self.blocks.append(block)
        for i, uid in enumerate(uids):
            self._uid_index[uid] = (block["height"], i)
        return block, tree

    # ------------------------------------------------------------------
    # 查詢
    # ------------------------------------------------------------------

    def get_block(self, height: int | None) -> dict[str, Any] | None:
        if height is not None and 0 <= height < len(self.blocks):
            return self.blocks[height]
        return None

    def contains_uid(self, uid: str) -> bool:
        return uid in self._uid_index

    def get_all_committed_hashes(self) -> set[str]:
        committed: set[str] = set()
        for blk in self.blocks[1:]:
            committed.update(blk.get("leaf_hashes", []))
        return committed

    def get_committed_uid_map(self) -> dict[str, str]:
        """回傳 {uid: 已承諾 payload_hash}。UID_BOUND_V1 區塊之配對受 Merkle Root 保護。"""
        out: dict[str, str] = {}
        for blk in self.blocks[1:]:
            for uid, h in zip(blk.get("leaf_uids", []), blk.get("leaf_hashes", [])):
                out.setdefault(uid, h)
        return out

    def locate_uid(self, uid: str) -> tuple[dict[str, Any], int, str, list[dict[str, str]]] | None:
        """依 uid 從帳本找出：區塊、葉索引、已承諾指紋與 Merkle Proof（依該區塊格式版本）。"""
        pos = self._uid_index.get(uid)
        if pos is None:
            return None
        height, idx = pos
        blk = self.blocks[height]
        tree = MerkleTree(leaf_inputs_of(blk))
        return blk, idx, blk["leaf_hashes"][idx], tree.get_proof(idx)

    # ------------------------------------------------------------------
    # 驗證
    # ------------------------------------------------------------------

    def _reset_verify_cache(self) -> None:
        self._verified_upto = -1
        self._verified_head_hash: str | None = None
        self._verified_uids: set[str] = set()

    def _verify_block(
        self,
        idx: int,
        blk: dict[str, Any],
        prev_blk: dict[str, Any] | None,
        identity_registry: dict[str, str],
        seen_uids: set[str],
    ) -> list[str]:
        errors: list[str] = []
        try:
            header = header_of(blk)
        except KeyError as exc:
            return [f"BLOCK_{idx}_MISSING_FIELD_{exc.args[0]}"]

        scheme = block_scheme(blk)
        if scheme not in (SCHEME_LEGACY_V8, SCHEME_UID_BOUND_V1):
            errors.append(f"BLOCK_{idx}_UNKNOWN_MERKLE_SCHEME")

        if blk["height"] != idx:
            errors.append(f"BLOCK_{idx}_HEIGHT_MISMATCH")

        if not hmac.compare_digest(self._compute_header_hash(header), str(blk.get("block_hash", ""))):
            errors.append(f"BLOCK_{idx}_HEADER_HASH_MISMATCH")

        leaf_hashes = blk.get("leaf_hashes", [])
        leaf_uids = blk.get("leaf_uids", [])
        if len(leaf_hashes) != blk["leaf_count"]:
            errors.append(f"BLOCK_{idx}_LEAF_COUNT_MISMATCH")
        if scheme == SCHEME_UID_BOUND_V1 and len(leaf_uids) != len(leaf_hashes):
            errors.append(f"BLOCK_{idx}_LEAF_UID_COUNT_MISMATCH")
        elif leaf_uids and len(leaf_uids) != len(leaf_hashes):
            errors.append(f"BLOCK_{idx}_LEAF_UID_COUNT_MISMATCH")

        for uid in leaf_uids:
            if uid in seen_uids:
                errors.append(f"BLOCK_{idx}_DUPLICATE_UID")
                break
        seen_uids.update(leaf_uids)

        if idx > 0:
            if prev_blk is None or not hmac.compare_digest(blk["prev_hash"], prev_blk["block_hash"]):
                errors.append(f"BLOCK_{idx}_BROKEN_PREV_HASH_LINK")
            try:
                root_ok = bool(leaf_hashes) and MerkleTree(leaf_inputs_of(blk)).root == blk["merkle_root"]
            except ValueError:
                root_ok = False
            if not root_ok:
                errors.append(f"BLOCK_{idx}_MERKLE_ROOT_MISMATCH")

        pub_pem = identity_registry.get(blk["aggregator_id"])
        if not pub_pem or not TacticalAID.verify_digest(
            blk["block_hash"], blk["aggregator_sig"], pub_pem
        ):
            errors.append(f"BLOCK_{idx}_INVALID_AGGREGATOR_SIGNATURE")
        return errors

    def verify_chain(self, identity_registry: dict[str, str], full: bool = False) -> tuple[bool, list[str]]:
        """
        驗證全鏈：高度、雜湊串接、leaf_count、跨區塊 uid 唯一性、Merkle Root（依版本）與簽章。
        預設為增量驗證：已驗證通過的前綴只要最後一塊雜湊未變即不重算（區塊僅由 append 追加）；
        full=True 時從創世區塊完整重驗。
        """
        errors: list[str] = list(self.load_errors)
        if not self.blocks:
            return False, errors + ["EMPTY_CHAIN"]

        cache_ok = (
            not full
            and 0 <= self._verified_upto < len(self.blocks)
            and self.blocks[self._verified_upto].get("block_hash") == self._verified_head_hash
        )
        if cache_ok:
            start = self._verified_upto + 1
            seen = set(self._verified_uids)
        else:
            self._reset_verify_cache()
            start = 0
            seen = set()

        new_errors: list[str] = []
        for idx in range(start, len(self.blocks)):
            prev_blk = self.blocks[idx - 1] if idx > 0 else None
            new_errors.extend(
                self._verify_block(idx, self.blocks[idx], prev_blk, identity_registry, seen)
            )

        if not new_errors and not self.load_errors:
            self._verified_upto = len(self.blocks) - 1
            self._verified_head_hash = self.blocks[-1].get("block_hash")
            self._verified_uids = seen
        errors.extend(new_errors)
        return len(errors) == 0, errors
