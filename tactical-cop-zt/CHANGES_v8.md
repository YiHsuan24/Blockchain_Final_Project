# v8 程式修正說明（2026-12-13）

原始 v7 檔案已備份於 `_backup_v7/`。

| # | 問題（v7） | 修正（v8） | 檔案 |
| :-- | :-- | :-- | :-- |
| 1 | 每筆情資各自成一個單葉區塊，未實作微批次聚合 | 背景任務每 0.5 秒（或滿 256 筆）將待錨定佇列建成一棵梅克爾樹上鏈；`commit_now=true` 可立即提交 | `server.py` |
| 2 | 數據面延遲包含上鏈與整檔重寫，兩軌未解耦 | 數據面＝驗章＋寫入 COP 資料庫；信任面非同步批次提交，指標分開記錄（`last_data_plane_ms` / `last_merkle_commit_ms` / `last_batch_size`） | `server.py` |
| 3 | 簽章身分由目標名稱是否含 "2"/"3" 決定（Enemy2 → Platoon-2） | 依發報終端判定：自身定位呼號綁定終端 uid → 標繪點位以 `<link relation="p-p">` 父終端查綁定 → `parent_callsign`；無法判定時標記 `fallback`（`TCOP_STRICT_IDENTITY=1` 則拒收） | `core/cot_xml.py`, `server.py` |
| 4 | 簽章對象為重組後的精簡欄位，遺失原始 uid 與觀測時間 | payload 新增 `ext`（`cot_uid`、`cot_type`、`cot_time`、`raw_xml_sha256`、`src_device_uid`、`identity_source`）一併簽章 | `core/crypto_core.py`, `server.py` |
| 5 | Merkle 奇數節點複製（CVE-2012-2459 類），且無葉／內部節點區分 | RFC 6962 風格：葉 `SHA256(0x00‖leaf)`、內部 `SHA256(0x01‖L‖R)`，奇數節點晉升不複製；已以 RFC 6962 參考實作比對 n=1..129 | `core/crypto_core.py` |
| 6 | `verify_chain` 未檢查 `leaf_count` | 檢查高度、`leaf_count` 與葉節點數一致；新增 `/api/ledger/verify_disk` 直接驗證磁碟帳本 | `core/ledger.py`, `server.py` |
| 7 | DBA `DELETE` 已上鏈資料不會被偵測 | 帳本保存 `leaf_uids`，審計比對「已承諾但資料庫不存在」→ `MISSING_RECORD`；清除錨定欄位 → `COMMITMENT_REFERENCE_REMOVED`；新增 `/api/demo/delete_dba` 與前端按鈕 | `core/ledger.py`, `server.py`, `static/cop.html` |
| 8 | 還原只 UPDATE 既有列、不核對帳本 | 還原前驗證副本簽章，且副本指紋須等於帳本該 uid 之承諾；由帳本重建 `block_height`/`leaf_index`/`merkle_proof`，可還原已刪除列 | `server.py` |
| 9 | 啟動即清空帳本與資料庫、金鑰每次重新產生 | 帳本改為 append-only JSONL（`data/trust_chain.jsonl`，每塊一行 + fsync）並於重啟時載入；金鑰持久化於 `data/keys/`；序號由帳本回復 | `core/ledger.py`, `core/crypto_core.py`, `server.py` |
| 11 | WinTAK 定期重播已分享標記，每次重播都成為新情資（實機測試發現同一批目標重複上鏈 5 次） | 依 TAK 事件 uid ＋（類型、座標、呼號）內容指紋去重：未變動的重播略過、變動視為目標更新；自身定位未移動時每 60 秒記錄一次存活心跳；`TCOP_TAK_DEBUG=1` 可印出被略過／過濾的封包 | `server.py` |
| 10 | 壓測僅 3 輪平均；儲存估算未計葉節點、GB/MB 單位混用 | 30 輪、預熱 200 次，報告中位數／p95／標準差；儲存估算以實際 JSONL 格式量測並計入葉節點，單位改為 GiB/MiB | `scripts/benchmark.py` |

## 仍維持的原型限制（報告須照實描述）
- 後端以軟體金鑰代簽（`data/keys/*.pem` 未加密），非終端 TEE。
- Gossip 池、待錨定佇列、斷網佇列在記憶體中；友軍副本（`data/peer_replicas.jsonl`）與帳本同屬一個主機管理域。
- 單聚合者、無外部見證或共識；持有聚合者私鑰者仍可重寫歷史。

## 執行
```bash
uvicorn server:app --host 127.0.0.1 --port 8000
python -m scripts.benchmark        # 於本機重跑，更新 data/benchmark_report.md
```
重置示範：COP 介面「重置」或 `POST /api/demo/reset`（金鑰保留）。
首次以 v8 啟動會建立新帳本並重建資料庫（舊 `trust_chain.json` 不再使用）。
