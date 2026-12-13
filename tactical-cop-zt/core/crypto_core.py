from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


# ==============================================================================
# 1. 規範化 CoT 序列化與 SHA-256 雜湊
# ==============================================================================

def create_cot_payload(
    unit_id: str,
    target_type: str,
    lat: float,
    lon: float,
    seq_no: int = 1,
    stale_seconds: int = 300,
    ext: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    建立標準化 CoT (Cursor-on-Target) 戰術情報載荷。

    ext：來源追溯欄位（一併納入簽章範圍），例如：
      - cot_uid：WinTAK/ATAK 原始事件 uid
      - cot_time：原始 CoT 事件之觀測時間（與後端接收時間 time 區分）
      - raw_xml_sha256：原始 CoT XML 位元組之 SHA-256
      - src_device_uid：發報終端裝置 uid
      - identity_source：簽章身分判定依據（device_binding / parent_callsign / api / fallback）
    """
    now = datetime.now(timezone.utc)
    stale = now + timedelta(seconds=stale_seconds)
    payload: dict[str, Any] = {
        "uid": f"{unit_id}-{seq_no:06d}",
        "unit_id": unit_id,
        "seq_no": seq_no,
        "target_type": target_type,
        "lat": round(float(lat), 6),
        "lon": round(float(lon), 6),
        "time": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "start": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "stale": stale.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "ext": dict(ext or {}),
    }
    return payload


def canonicalize_payload(payload: dict[str, Any]) -> bytes:
    """
    將 JSON 載荷進行規範化序列化（鍵值排序、去除多餘空白）。
    確保相同語意的資料在排部、營部與指揮中心算出完全一致的位元組序列。
    """
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_cot_hash(payload: dict[str, Any]) -> str:
    """計算 CoT 原始載荷的 SHA-256 十六進位指紋（64 hex chars / 32 bytes）。"""
    return hashlib.sha256(canonicalize_payload(payload)).hexdigest()


UID_BINDING_PREFIX = b"\x02"


def compute_bound_leaf_digest(uid: str, payload_hash: str) -> str:
    """
    UID-Bound 葉節點摘要（merkle_scheme = "UID_BOUND_V1"）：

        D_i = SHA256(0x02 || len(Encode) (4 bytes, big-endian) || Encode(uid_i, H_i))

    其中 Encode 為鍵值排序、無空白的 UTF-8 JSON：{"payload_hash": H_i, "uid": uid_i}。
    D_i 再交由 MerkleTree 以 0x00 前綴計算葉節點雜湊，使 Merkle Root 同時承諾
    「情資識別碼」與「情資內容摘要」的配對關係；交換、替換 uid 均會改變 Root。

    注意：此摘要僅用於帳本承諾，不取代 Signed_CoT 的 payload_hash 與 ECDSA 簽章。
    """
    if not isinstance(uid, str) or not uid:
        raise ValueError("uid 必須為非空字串。")
    if len(bytes.fromhex(payload_hash)) != 32:
        raise ValueError("payload_hash 必須為 32-byte SHA-256 十六進位字串。")
    binding = json.dumps(
        {"uid": uid, "payload_hash": payload_hash.lower()},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(
        UID_BINDING_PREFIX + len(binding).to_bytes(4, "big") + binding
    ).hexdigest()


# ==============================================================================
# 2. 自主身分（AID）與 ECDSA P-256 硬體安全模組模擬
# ==============================================================================

class TacticalAID:
    """
    模擬終端硬體安全元件（Android Keystore / StrongBox TEE）。
    採用 NIST P-256 (SECP256R1) 曲線，私鑰封裝於物件內部不提供匯出介面。
    """

    def __init__(self, unit_id: str, private_key: ec.EllipticCurvePrivateKey | None = None) -> None:
        self.unit_id = unit_id
        self._private_key = private_key or ec.generate_private_key(ec.SECP256R1())
        self._public_key = self._private_key.public_key()

    @classmethod
    def load_or_create(cls, unit_id: str, key_dir: Path) -> "TacticalAID":
        """
        從本地金鑰目錄載入既有私鑰；不存在時產生並保存。

        注意：此為原型「軟體金鑰模擬」，私鑰以未加密 PEM 存於磁碟，
        目的僅在於讓系統重啟後仍能驗證歷史簽章與區塊；
        正式部署應改由 Android Keystore / StrongBox / HSM 保管且不可匯出。
        """
        key_dir.mkdir(parents=True, exist_ok=True)
        key_path = key_dir / f"{unit_id}.pem"
        if key_path.exists():
            private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if not isinstance(private_key, ec.EllipticCurvePrivateKey):
                raise ValueError(f"{key_path} 不是 EC 私鑰。")
            return cls(unit_id, private_key)
        aid = cls(unit_id)
        key_path.write_bytes(
            aid._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        return aid

    @property
    def public_key_pem(self) -> str:
        """匯出 PEM 格式公鑰，供註冊至軍方許可制身分白名單。"""
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def sign_digest(self, hex_digest: str) -> str:
        """對既有的 32-byte SHA-256 雜湊值進行 ECDSA Prehashed 簽章。"""
        digest_bytes = bytes.fromhex(hex_digest)
        if len(digest_bytes) != 32:
            raise ValueError("SHA-256 digest 必須為 32 bytes。")
        signature = self._private_key.sign(
            digest_bytes,
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
        return signature.hex()

    def sign_cot(self, cot_payload: dict[str, Any]) -> dict[str, Any]:
        """計算 CoT 雜湊並產出不可拆解的密碼學簽章物件（Signed_CoT）。"""
        payload_hash = compute_cot_hash(cot_payload)
        signature_hex = self.sign_digest(payload_hash)
        return {
            "signer_id": self.unit_id,
            "payload": cot_payload,
            "payload_hash": payload_hash,
            "signature": signature_hex,
        }

    @staticmethod
    def verify_digest(hex_digest: str, signature_hex: str, public_key_pem: str) -> bool:
        """以公鑰驗證指定 32-byte SHA-256 雜湊值的 ECDSA 簽章。"""
        try:
            public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
            digest_bytes = bytes.fromhex(hex_digest)
            sig_bytes = bytes.fromhex(signature_hex)
            public_key.verify(
                sig_bytes,
                digest_bytes,
                ec.ECDSA(utils.Prehashed(hashes.SHA256())),
            )
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    @staticmethod
    def verify_cot(signed_cot: dict[str, Any], public_key_pem: str) -> tuple[bool, str]:
        """
        完整驗證 Signed_CoT：
        1. 重新計算明文 payload 的 SHA-256，防範只改明文未改 hash 欄位。
        2. 比對重算雜湊與附帶的 payload_hash。
        3. 以重算雜湊驗證 ECDSA 簽章，防範攻擊者同時偽造明文與 hash 欄位。
        """
        payload = signed_cot.get("payload")
        claimed_hash = signed_cot.get("payload_hash", "")
        signature_hex = signed_cot.get("signature", "")

        if not isinstance(payload, dict):
            return False, "INVALID_PAYLOAD_FORMAT"

        recomputed_hash = compute_cot_hash(payload)
        if not hmac.compare_digest(recomputed_hash, claimed_hash):
            return False, "PAYLOAD_HASH_MISMATCH"

        if not TacticalAID.verify_digest(recomputed_hash, signature_hex, public_key_pem):
            return False, "INVALID_ECDSA_SIGNATURE"

        return True, "VERIFIED"


# ==============================================================================
# 3. 梅克爾樹（Merkle Tree）聚合與 O(log N) 路徑驗證
# ==============================================================================

class MerkleTree:
    """
    二元梅克爾樹（SHA-256，RFC 6962 / RFC 9162 相容之樹形與雜湊前綴）：

    - 葉節點雜湊：LeafHash = SHA256(0x00 || leaf)，其中 leaf 為 32-byte 情報指紋。
    - 內部節點雜湊：NodeHash = SHA256(0x01 || left || right)。
      以不同前綴做 domain separation，避免「把內部節點偽裝成葉節點」的第二原像攻擊。
    - 奇數節點：直接晉升至上一層（不複製配對）。
      舊版「複製最後一個節點」會使 [a,b,c] 與 [a,b,c,c] 得到相同 Merkle Root
      （即 Bitcoin CVE-2012-2459 類型問題），本版已移除。
      逐層晉升所得樹形與 RFC 6962 之 MTH 定義一致。
    """

    LEAF_PREFIX = b"\x00"
    NODE_PREFIX = b"\x01"

    def __init__(self, leaf_hashes: list[str]) -> None:
        if not leaf_hashes:
            raise ValueError("MerkleTree 至少需要 1 個葉節點雜湊。")

        leaves: list[bytes] = []
        for h in leaf_hashes:
            b = bytes.fromhex(h)
            if len(b) != 32:
                raise ValueError(f"葉節點雜湊長度錯誤（需為 32 bytes）：{h}")
            leaves.append(self._hash_leaf(b))

        self.levels: list[list[bytes]] = []
        self._build_tree(leaves)

    @classmethod
    def _hash_leaf(cls, leaf: bytes) -> bytes:
        return hashlib.sha256(cls.LEAF_PREFIX + leaf).digest()

    @classmethod
    def _hash_pair(cls, left: bytes, right: bytes) -> bytes:
        return hashlib.sha256(cls.NODE_PREFIX + left + right).digest()

    def _build_tree(self, leaves: list[bytes]) -> None:
        current_level = leaves
        self.levels.append(current_level)

        while len(current_level) > 1:
            next_level = [
                self._hash_pair(current_level[i], current_level[i + 1])
                for i in range(0, len(current_level) - 1, 2)
            ]
            if len(current_level) % 2 == 1:
                next_level.append(current_level[-1])  # 奇數節點直接晉升
            self.levels.append(next_level)
            current_level = next_level

    @property
    def root(self) -> str:
        """回傳頂層 Merkle Root（64 字元十六進位字串）。"""
        return self.levels[-1][0].hex()

    @property
    def leaf_count(self) -> int:
        return len(self.levels[0])

    def get_proof(self, index: int) -> list[dict[str, str]]:
        """
        產生指定葉節點索引的梅克爾驗證路徑（Audit Path）。
        路徑長度 <= ceil(log2(N))；晉升而無兄弟節點的層級不產生步驟。
        """
        if index < 0 or index >= self.leaf_count:
            raise IndexError(f"索引超出範圍：{index}（葉節點總數：{self.leaf_count}）")

        proof: list[dict[str, str]] = []
        idx = index
        for level in self.levels[:-1]:
            if idx % 2 == 0:
                if idx + 1 < len(level):
                    proof.append({"position": "right", "hash": level[idx + 1].hex()})
                # 否則：本節點為奇數晉升節點，此層無兄弟
            else:
                proof.append({"position": "left", "hash": level[idx - 1].hex()})
            idx //= 2
        return proof

    @staticmethod
    def verify_proof(
        leaf_hash_hex: str,
        proof: list[dict[str, str]],
        expected_root_hex: str,
    ) -> bool:
        """
        獨立驗證函式：僅憑單筆情報指紋、Merkle Proof 與鏈上 Merkle Root，
        即可在 O(log N) 時間內確認該情資包含於該次匯總且未遭修改。
        """
        try:
            leaf = bytes.fromhex(leaf_hash_hex)
            if len(leaf) != 32:
                return False
            current = MerkleTree._hash_leaf(leaf)

            for step in proof:
                sibling = bytes.fromhex(step["hash"])
                if len(sibling) != 32:
                    return False
                position = step["position"]
                if position == "left":
                    current = MerkleTree._hash_pair(sibling, current)
                elif position == "right":
                    current = MerkleTree._hash_pair(current, sibling)
                else:
                    return False

            return hmac.compare_digest(current.hex(), expected_root_hex)
        except (KeyError, ValueError, TypeError):
            return False


# ==============================================================================
# 4. 單元驗證與效能基準測試（攻防驗證）
# ==============================================================================

if __name__ == "__main__":
    print("=== [1] 初始化終端 AID 與許可制身分白名單 ===")
    platoons = {
        "Platoon-1": TacticalAID("Platoon-1"),
        "Platoon-2": TacticalAID("Platoon-2"),
        "Platoon-3": TacticalAID("Platoon-3"),
    }
    battalion_hq = TacticalAID("Battalion-HQ")

    identity_registry: dict[str, str] = {
        uid: aid.public_key_pem for uid, aid in platoons.items()
    }
    identity_registry["Battalion-HQ"] = battalion_hq.public_key_pem

    print("=== [2] 基層單位產出 CoT 並以硬體私鑰簽章 ===")
    raw_cots = [
        create_cot_payload("Platoon-1", "Enemy_Tank", 25.017300, 121.539800, seq_no=1),
        create_cot_payload("Platoon-2", "Enemy_Artillery", 25.021100, 121.543200, seq_no=1),
        create_cot_payload("Platoon-3", "Hostile_UAV", 25.015500, 121.531000, seq_no=1),
    ]
    signed_cots = [
        platoons[c["unit_id"]].sign_cot(c) for c in raw_cots
    ]

    for sc in signed_cots:
        ok, status = TacticalAID.verify_cot(sc, identity_registry[sc["signer_id"]])
        print(f"  {sc['signer_id']} 簽章驗證: {ok} ({status}) | Hash={sc['payload_hash'][:16]}...")

    print("\n=== [3] 中間層級（營部）建立梅克爾樹並簽署 Merkle Root ===")
    leaf_hashes = [sc["payload_hash"] for sc in signed_cots]
    tree = MerkleTree(leaf_hashes)
    root_sig = battalion_hq.sign_digest(tree.root)

    root_ok = TacticalAID.verify_digest(
        tree.root, root_sig, identity_registry["Battalion-HQ"]
    )
    print(f"  Merkle Root: {tree.root}")
    print(f"  營部 Root 簽章驗證: {root_ok}")

    # 抽驗 Platoon-3（索引 2，同時驗證奇數葉節點配對邏輯）
    proof_p3 = tree.get_proof(2)
    p3_ok = MerkleTree.verify_proof(signed_cots[2]["payload_hash"], proof_p3, tree.root)
    print(f"  Platoon-3 SPV 路徑驗證（步數={len(proof_p3)}）: {p3_ok}")

    print("\n=== [4] 攻防測試：模擬中繼層／DBA 竄改座標 0.0001 度 ===")
    tampered_cot = json.loads(json.dumps(signed_cots[0]))
    tampered_cot["payload"]["lat"] = 25.017400  # 僅微調 0.0001 度
    tampered_cot["payload"]["target_type"] = "Civilian_Ambulance"

    # 情況 A：DBA 只改明文，未改 payload_hash
    ok_a, status_a = TacticalAID.verify_cot(tampered_cot, identity_registry["Platoon-1"])
    print(f"  攻擊 A（僅改明文）驗證結果: {ok_a} ({status_a})")

    # 情況 B：DBA 同時重算並覆蓋 payload_hash，企圖繞過雜湊比對
    forged_hash = compute_cot_hash(tampered_cot["payload"])
    tampered_cot["payload_hash"] = forged_hash
    ok_b, status_b = TacticalAID.verify_cot(tampered_cot, identity_registry["Platoon-1"])
    proof_p1 = tree.get_proof(0)
    merkle_ok_b = MerkleTree.verify_proof(forged_hash, proof_p1, tree.root)
    print(f"  攻擊 B（明文與雜湊同改）簽章驗證: {ok_b} ({status_b}) | Merkle 驗證: {merkle_ok_b}")

    print("\n=== [5] 效能基準測試（報告第 5、6 節實測數據參考） ===")
    n_batch = 500
    bench_cots = [
        create_cot_payload("Platoon-1", "Enemy_Tank", 25.0 + i * 0.0001, 121.5, seq_no=i)
        for i in range(n_batch)
    ]

    t0 = time.perf_counter()
    bench_hashes = [compute_cot_hash(c) for c in bench_cots]
    t_hash = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    bench_tree = MerkleTree(bench_hashes)
    t_merkle = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    bench_sigs = [platoons["Platoon-1"].sign_digest(h) for h in bench_hashes[:100]]
    t_sign = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    pub_pem = identity_registry["Platoon-1"]
    for h, s in zip(bench_hashes[:100], bench_sigs):
        assert TacticalAID.verify_digest(h, s, pub_pem)
    t_verify = (time.perf_counter() - t0) * 1000

    print(f"  {n_batch} 筆 CoT SHA-256 總耗時: {t_hash:.3f} ms（平均 {t_hash / n_batch:.4f} ms/筆）")
    print(f"  {n_batch} 筆 Merkle Tree 聚合耗時: {t_merkle:.3f} ms（Proof 長度={len(bench_tree.get_proof(0))}）")
    print(f"  100 筆 ECDSA P-256 簽章耗時: {t_sign:.3f} ms（平均 {t_sign / 100:.4f} ms/筆）")
    print(f"  100 筆 ECDSA P-256 驗章耗時: {t_verify:.3f} ms（平均 {t_verify / 100:.4f} ms/筆）")