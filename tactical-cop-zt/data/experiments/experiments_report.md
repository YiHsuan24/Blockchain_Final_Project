# 安全正確性與故障恢復實驗結果

- **執行時間**：2026-12-13 19:53:51（耗時 314.2 秒）
- **環境**：Windows 11／Python 3.13.3／Intel64 Family 6 Model 140 Stepping 2, GenuineIntel
- **程式版本**：APP_VERSION 1.2.0；檔案指紋 `server.py`=0e2b53cacf47、`core/crypto_core.py`=e5c500b1cd71、`core/ledger.py`=acbfb1e62170、`core/cot_xml.py`=0d69a5c07e93、`tests/steps.py`=fe75d4380b05、`tests/scenarios.py`=e48987b841de
- **方法**：每個情境使用獨立暫存資料目錄，以子程序載入服務；故障注入以 `TCOP_FAULT_INJECT` 讓子程序於指定點 `os._exit(77)`，再以新子程序模擬重啟。

## 測試矩陣（23/23 通過）

| 編號 | 對應威脅／修正 | 情境 | 預期 | 實際觀察 | 結果 | 耗時 (s) |
| :--- | :--- | :--- | :--- | :--- | :---: | ---: |
| SEC-01 | 基準 | 正常簽署並提交 3 筆情資 | 全數 VERIFIED、帳本有效 | verified=3, chain_valid=True | ✅ PASS | 10.249 |
| SEC-02 | TM-1a | DBA 只修改 SQLite 座標（不改雜湊欄位） | TAMPERED（PAYLOAD_HASH_MISMATCH） | TAMPERED / PAYLOAD_HASH_MISMATCH ／ MERKLE_PROOF_MISMATCH | ✅ PASS | 9.654 |
| SEC-03 | TM-1a | DBA 修改座標與類別並偽造 payload_hash | TAMPERED（INVALID_ECDSA_SIGNATURE＋MERKLE_PROOF_MISMATCH） | TAMPERED / INVALID_ECDSA_SIGNATURE ／ MERKLE_PROOF_MISMATCH | ✅ PASS | 4.678 |
| SEC-04 | TM-1b | DBA 刪除已承諾情資 | MISSING_RECORD（COMMITTED_BUT_DELETED_FROM_DB） | MISSING_RECORD / COMMITTED_BUT_DELETED_FROM_DB | ✅ PASS | 3.583 |
| SEC-05 | TM-1c | DBA 清除已承諾情資之 block_height | TAMPERED（COMMITMENT_REFERENCE_REMOVED） | TAMPERED / COMMITMENT_REFERENCE_REMOVED | ✅ PASS | 3.055 |
| SEC-06 | TM-1d | 未持鑰者修改帳本檔中的 merkle_root | 帳本驗證失敗（HEADER_HASH_MISMATCH） | disk_valid=False / BLOCK_1_HEADER_HASH_MISMATCH, BLOCK_1_MERKLE_ROOT_MISMATCH | ✅ PASS | 5.687 |
| SEC-07 | TM-1d（F1） | 交換區塊內兩筆 leaf_uids（v8 無法偵測） | 帳本驗證失敗（MERKLE_ROOT_MISMATCH） | disk_valid=False / BLOCK_1_MERKLE_ROOT_MISMATCH | ✅ PASS | 11.739 |
| SEC-08a | TM-1d（F1） | 以另一筆 uid 取代 leaf_uid（v8 可藉此隱藏刪除） | 帳本驗證失敗（MERKLE_ROOT_MISMATCH） | disk_valid=False / BLOCK_1_MERKLE_ROOT_MISMATCH | ✅ PASS | 21.54 |
| SEC-08b | TM-1d | 複製葉節點（CVE-2012-2459 類） | 帳本驗證失敗（LEAF_COUNT_MISMATCH） | disk_valid=False / BLOCK_1_LEAF_COUNT_MISMATCH, BLOCK_1_MERKLE_ROOT_MISMATCH | ✅ PASS | 18.504 |
| SEC-08c | TM-1d | 修改葉節點 payload_hash | 帳本驗證失敗（MERKLE_ROOT_MISMATCH） | disk_valid=False / BLOCK_1_MERKLE_ROOT_MISMATCH | ✅ PASS | 6.155 |
| SEC-08d | TM-1d | 刪除葉節點 | 帳本驗證失敗（LEAF_COUNT_MISMATCH） | disk_valid=False / BLOCK_1_LEAF_COUNT_MISMATCH, BLOCK_1_MERKLE_ROOT_MISMATCH | ✅ PASS | 6.103 |
| SEC-09 | TA-2 | 以內容遭竄改的副本嘗試還原 | 拒絕還原（HTTP 422），資料仍為 MISSING_RECORD | HTTP 422 / 資料狀態 ['MISSING_RECORD', 'COMMITTED_BUT_DELETED_FROM_DB'] | ✅ PASS | 2.652 |
| SEC-10 | TM-1a（F2） | 待錨定期間 DBA 竄改情資內容 | 不予承諾，標記 TAMPERED（ROW_MODIFIED_BEFORE_COMMIT） | 已承諾=False / TAMPERED / PAYLOAD_HASH_MISMATCH ／ ROW_MODIFIED_BEFORE_COMMIT | ✅ PASS | 1.495 |
| SEC-11 | TM-1b（F2） | 待錨定期間 DBA 刪除情資 | 不予承諾，MISSING_RECORD（PENDING_DELETED_FROM_DB） | 已承諾=False / MISSING_RECORD / PENDING_DELETED_FROM_DB | ✅ PASS | 1.154 |
| SEC-12 | F4 | 非示範模式呼叫重置、竄改、刪除、斷網、扣押 | 全部拒絕（HTTP 403），帳本不變 | {'reset': 403, 'tamper': 403, 'delete': 403, 'partition': 403, 'omission': 403} / 已承諾 3 筆 | ✅ PASS | 2.391 |
| SEC-13 | TM-6 | 嚴格身分模式下，無法判定發報終端之 CoT | 拒收（不進入待錨定） | strict=True / accepted=0 | ✅ PASS | 1.414 |
| SEC-14 | 冪等性 | 對已承諾 uid 重複承諾；無待錨定時重複提交 | 拒絕重複承諾、不產生新區塊 | 拒絕=True / 高度 1→1 / 重複承諾 0 | ✅ PASS | 2.261 |
| FI-01 | F2 | SQLite 交易提交前中斷 | 不留下半筆情資（情資表與 Outbox 皆無該筆） | 情資表 3 / Outbox 3 / 已承諾 3 | ✅ PASS | 3.699 |
| FI-02 | F2 | SQLite 提交後、帳本追加前中斷 | 重啟後自動補交，無重複承諾、無誤報 | 已承諾 1 / 重複 0 / 待錨定 0 | ✅ PASS | 2.58 |
| FI-03 | F3 | 帳本已追加（fsync）、SQLite 回填前中斷 | 重啟後依帳本回填錨定，不重複上鏈 | 高度 1 / 已承諾 5 / 依帳本回填 5 / 重複 0 | ✅ PASS | 3.314 |
| FI-04 | F3 | 帳本最後一行只寫入一部分（撕裂寫入） | 保留證據檔、截斷未完成紀錄，該批情資重新提交 | 證據檔 ['trust_chain.jsonl.torn-20261213T115600Z'] / 已承諾 5 / 警告 ['LEDGER_TORN_TAIL_QUARANTINED:trust_chain.jsonl.torn-20261213T115600Z'] | ✅ PASS | 6.94 |
| FI-05 | F2 | 正常關機時仍有待錨定情資 | 關機流程排空佇列（剩餘 0） | 關機前待錨定 5 → 剩餘 0 | ✅ PASS | 1.992 |
| FI-06 | F3 | FI-03 恢復後再重啟 3 次（重複對帳） | 冪等：區塊高度與承諾數不變 | 高度 [1, 1, 1, 1] / 承諾數 [4, 4, 4, 4] | ✅ PASS | 7.903 |

## E3-1 故障恢復結果（100 筆）

| 實驗 | 原本情資筆數 | 恢復後已承諾 | 重複承諾 | 不一致筆數 | 帳本有效 | 備註 |
| :--- | ---: | ---: | ---: | ---: | :---: | :--- |
| 正常重啟 | 100 | 100 | 0 | 0 | True |  |
| 待錨定階段中斷 | 101 | 101 | 0 | 0 | True | 含觸發中斷的第 n+1 筆 |
| 帳本追加後中斷 | 100 | 100 | 0 | 0 | True | 依帳本回填 100 筆，高度 1 |
| 已提交區塊遭修改 | 100 | 不適用 | 不適用 | 1 | False | BLOCK_1_MERKLE_ROOT_MISMATCH |

> 「已提交區塊遭修改」列的「不一致筆數」為帳本驗證錯誤數，帳本有效＝False 代表竄改已被偵測。

## E3-2 背景審計偵測延遲（注入 → 首次偵測）

| 攻擊 | 審計週期 (s) | 試驗次數 | 偵測次數 | P50 (s) | P95 (s) | 最大 (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| UPDATE 竄改 | 1.0 | 30 | 30 | 0.342 | 0.807 | 1.000 |
| DELETE 刪除 | 1.0 | 30 | 30 | 0.403 | 0.912 | 1.017 |

> 以與服務相同的 `audit_tick()` 與審計週期，在測試執行緒中週期執行；注入時間點於週期內隨機分布。

## E3-3 實際儲存量（1000 筆，每 25 筆一個區塊）

| 檔案 | 總位元組 | 每筆位元組 |
| :--- | ---: | ---: |
| `trust_chain.jsonl` | 110,310 | 110.3 |
| `cop_intel.db` | 1,232,896 | 1232.9 |
| `peer_replicas.jsonl` | 517,472 | 517.5 |

> 區塊數 40；寫入 1000 筆共 22.047 秒（單執行緒、直接呼叫，未含 HTTP），約 45.4 筆/秒。SQLite 檔案大小含頁面配置，非精確逐筆成本。
