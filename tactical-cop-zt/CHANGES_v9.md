# v9 程式修正說明（2026-12-13）

v8 原始檔案已備份於 `_backup_v8/`。v8 修正內容見 `CHANGES_v8.md`。

## 核心正確性修正

| # | v8 問題（已以測試重現） | v9 修正 | 驗證 |
| :-- | :-- | :-- | :-- |
| F1 | `leaf_uids` 不受 Merkle Root 承諾：交換或取代 uid 後帳本驗證仍通過，可藉此隱藏 `DELETE` | **UID-Bound 葉節點**：`D = SHA256(0x02 ‖ len ‖ Encode(uid, payload_hash))`、`Leaf = SHA256(0x00 ‖ D)`；區塊頭新增並簽署 `merkle_scheme = "UID_BOUND_V1"`；跨區塊 uid 唯一性檢查；v8 舊區塊（無此欄位）依舊規則驗證 | SEC-07、SEC-08a |
| F2 | 待錨定情資只在記憶體：中斷後合法情資被誤報為 `NO_LEDGER_COMMITMENT` | **持久化 Outbox**（`commit_outbox` 表）：情資與待錨定紀錄於同一 SQLite 交易提交；提交前以資料庫明文重新驗章，待錨定期間遭竄改或刪除者標記 `CONFLICT`、不予承諾；正常關機時排空佇列 | FI-01、FI-02、FI-05、SEC-10、SEC-11 |
| F3 | 帳本追加後、SQLite 回填前中斷會誤報；帳本最後一行撕裂時服務無法啟動 | **啟動與每次批次前對帳**：Outbox 仍為 PENDING 但已在帳本者，核對承諾指紋後回填，不重複上鏈（不一致則 `CONFLICT`，不自動覆蓋）；**撕裂尾行**另存 `trust_chain.jsonl.torn-<時間>` 證據檔後截斷；中間行損壞則進入唯讀模式拒絕追加 | FI-03、FI-04、FI-06 |
| F4 | 示範用高權限 API 無隔離 | `TCOP_DEMO_MODE=1` 才開放重置、DBA 模擬、扣押、斷網、還原、強制提交；預設關閉時回傳 403。**這是操作隔離，不是身分認證或 RBAC** | SEC-12 |
| ⑤ | 報告稱「背景每秒審計」，實際只在戰情大屏輪詢時才執行 | 後端背景審計每 `TCOP_AUDIT_INTERVAL_S`（預設 1 秒）執行並輸出 `[AUDIT]` 告警日誌；每 `TCOP_DISK_VERIFY_INTERVAL_S`（預設 30 秒）重新讀取磁碟帳本完整驗證；鏈驗證改為增量 | E3-2 |

## 測試與實驗（新增）

| 檔案 | 用途 |
| :-- | :-- |
| `tests/steps.py` | 單一測試步驟，於獨立子程序執行；故障注入點 `TCOP_FAULT_INJECT` = `before_db_commit`／`after_db_commit`／`after_ledger_append` |
| `tests/scenarios.py` | SEC-01～14、FI-01～06 測試矩陣（含威脅模型對應），E3 恢復、偵測延遲、儲存量實驗 |
| `tests/test_scenarios.py` | pytest 入口（選用，需另行 `pip install pytest`） |
| `scripts/run_experiments.py` | 執行全部測試與實驗，輸出 `data/experiments/experiments_report.md` 與 `results_<時間>.json`（含預期、實際、通過與否、耗時、程式指紋） |

## 執行方式

```bash
# 測試與實驗（不影響 data/ 正式資料；約 2～4 分鐘）
python -m scripts.run_experiments
python -m scripts.run_experiments --quick      # 略過偵測延遲

# 示範（五幕攻防需開啟示範模式）
TCOP_DEMO_MODE=1 uvicorn server:app --host 127.0.0.1 --port 8000
```

## 相容性
- 既有 v8 帳本可直接沿用：舊區塊依 `PAYLOAD_HASH_V8` 規則驗證，新區塊使用 `UID_BOUND_V1`；v8 遺留的未錨定列會自動補登至 Outbox 並重新驗章後提交。
- 舊區塊的 `leaf_uids` 仍不受承諾保護（F1 限制只對 v9 之後的區塊解除）。如需完整 v9 保證，可於示範模式按「重置系統」建立新帳本。

## 仍維持的限制
- 後端軟體金鑰代簽（`data/keys/*.pem` 未加密）、單聚合者、無外部見證或共識。
- Gossip 池、斷網佇列、終端綁定仍在記憶體；友軍副本與帳本同屬一個主機管理域。
- `commit_outbox` 保留 COMMITTED 紀錄作為稽核軌跡，資料庫大小因此隨情資量成長。
