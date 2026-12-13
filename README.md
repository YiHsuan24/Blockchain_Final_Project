# Zero-Trust Tactical COP（基於零信任之分散式戰術情報傳遞與共同作戰圖像系統）

[![Python](https://img.shields.io/badge/Python-3.13.3-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![TAK Protocol](https://img.shields.io/badge/TAK-WinTAK--CIV%205.8.0%20%7C%20CoT%20XML-orange.svg)](https://www.tak.gov/)
[![Cryptography](https://img.shields.io/badge/Crypto-ECDSA%20P--256%20%7C%20SHA--256%20%7C%20RFC%206962%20Merkle-success.svg)]()

本專案實作一套結合**自主身分（AID）簽章**、**梅克爾樹（Merkle Tree）微批次聚合**與**許可制單聚合者雜湊簽章稽核鏈**的雙軌戰術情報原型，並支援 TAK 生態系民用版終端 **WinTAK-CIV 5.8.0**（Cursor-on-Target XML）實機接入。系統在數據面即時更新作戰圖像（COP）的同時，讓中央指揮所能偵測特權資料庫管理者（Rogue DBA）的竄改與刪除、模擬偵測中繼層扣押，並支援斷網孤島復通合併。

> **定位聲明**：本原型為單聚合者概念驗證（PoC）。簽章由後端以軟體金鑰代簽（非終端 TEE），尚未實作跨管理域見證節點或分散式共識，**不能宣稱已消除對單一帳本管理者的信任依賴**。詳見期末報告第 4.1.1 節威脅模型與第 5.3 節限制。

---

## 核心架構與技術特色

1. **數據面與信任面雙軌解耦**
   - **Data Plane**：驗章後立即寫入 SQLite `cop_intel` 並渲染至 Leaflet 戰情大屏（狀態先為 `PENDING_COMMIT`）。
   - **Trust Plane**：32-byte SHA-256 指紋進入待錨定佇列，背景任務每 **0.5 秒（或滿 256 筆）** 建成一棵梅克爾樹，由聚合者簽署區塊頭後追加至 Append-Only JSONL 帳本（`trust_chain.jsonl`，fsync 持久化，重啟後延續）。
   - **UID-Bound、RFC 6962 風格梅克爾樹**：葉節點輸入 `SHA256(0x02‖len‖Encode(uid, payload_hash))`，再以 `0x00`／`0x01` 前綴區分葉與內部節點，奇數節點晉升不複製；區塊頭簽入 `merkle_scheme = UID_BOUND_V1` 與 `leaf_count`，v8 舊區塊依舊規則驗證。
   - **持久化 Outbox 與故障恢復**：情資與待錨定紀錄同一 SQLite 交易寫入；重啟與每次批次前依帳本對帳，不重複承諾；帳本撕裂尾行保留證據後截斷。
2. **WinTAK-CIV 實機接入**
   - 雙通道非同步攝取：終端自身定位（`UDP 127.0.0.1:6970`／`TCP 8087`）與團隊群播（`UDP Multicast 224.10.10.1:17015`）。
   - **依發報終端判定簽章身分**（終端 uid 綁定 → `<link relation="p-p">` 父終端 → `parent_callsign`），不依目標名稱。
   - 原始 CoT 的 `uid`、觀測時間、`raw_xml_sha256` 一併納入簽章；以內容指紋過濾 WinTAK 的定期重播。
3. **五幕攻防與後端背景審計**（每秒審計、每 30 秒重驗磁碟帳本）
   - **DBA 竄改**：即使連同雜湊欄位一併偽造，仍觸發 `INVALID_ECDSA_SIGNATURE | MERKLE_PROOF_MISMATCH`。
   - **DBA 刪除**：以帳本承諾的 uid 比對，觸發 `MISSING_RECORD`；清除錨定欄位觸發 `COMMITMENT_REFERENCE_REMOVED`。
   - **副本還原**：副本須通過簽章驗證且指紋等於帳本承諾，再由帳本重建 Merkle Proof 覆寫（可還原已刪除列）。
   - **中繼扣押（同程序模擬）**：Gossip 指紋池與帳本比對 → `OMISSION_DETECTED`。
   - **斷網復通（同程序模擬）**：離線簽章佇列於復通後以單一 `REJOIN_MERGE` 區塊合併。

---

## 專案目錄結構

```text
tactical-cop-zt/
├── core/
│   ├── crypto_core.py      # 規範化 CoT 序列化、SHA-256、ECDSA P-256、RFC 6962 梅克爾樹與 SPV 驗證、金鑰持久化
│   ├── ledger.py           # Append-Only JSONL 稽核鏈、leaf_count 綁定、全鏈驗證、uid 索引
│   └── cot_xml.py          # CoT XML 解析、發報終端識別、MIL-STD-2525 屬性映射
├── static/
│   └── cop.html            # 中央指揮所戰情大屏（Leaflet 地圖、攻防控制台、連續審計儀表板）
├── scripts/
│   ├── benchmark.py        # 30 輪密碼學與梅克爾樹壓測（N = 100 / 500 / 1000）與儲存估算
│   └── run_experiments.py  # 安全正確性與故障恢復測試矩陣、E3 實驗報告
├── tests/                  # SEC-01～14、FI-01～06 情境（子程序隔離＋故障注入）
├── data/                   # 執行期資料（帳本、資料庫、金鑰；除壓測報告外皆不納入版控）
├── server.py               # FastAPI 雙軌後端、微批次聚合、連續審計與 WinTAK 監聽器
├── CHANGES_v8.md / CHANGES_v9.md  # 修正說明
└── requirements.txt
```

---

## 快速啟動

### 1. 安裝
```bash
git clone https://github.com/YiHsuan24/Blockchain_Final_Project.git
cd Blockchain_Final_Project/tactical-cop-zt

python -m venv .venv
source .venv/Scripts/activate      # Windows (Git Bash)
# source .venv/bin/activate        # Linux / macOS
pip install -r requirements.txt
```

### 2. 啟動後端與戰情大屏
```bash
TCOP_DEMO_MODE=1 uvicorn server:app --host 127.0.0.1 --port 8000   # 示範模式：開放攻防按鈕
```
開啟 **`http://127.0.0.1:8000/`**。首次啟動會在 `data/` 建立帳本與原型金鑰（`data/keys/`，未加密，**請勿提交**）。

可選環境變數：

| 變數 | 預設 | 說明 |
| :--- | :--- | :--- |
| `TCOP_BATCH_INTERVAL_S` | `0.5` | 信任面微批次週期（秒） |
| `TCOP_BATCH_MAX_LEAVES` | `256` | 單一區塊最大葉節點數 |
| `TCOP_STRICT_IDENTITY` | `0` | `1`＝無法判定發報終端時拒收 |
| `TCOP_TAK_DEBUG` | `0` | `1`＝印出被過濾或去重的 TAK 封包 |
| `TCOP_DEMO_MODE` | `0` | `1`＝開放重置、DBA 模擬、扣押、斷網、還原（操作隔離，非身分認證） |
| `TCOP_AUDIT_INTERVAL_S` | `1.0` | 後端背景審計週期 |
| `TCOP_HEARTBEAT_KEEPALIVE_S` | `60` | 終端未移動時的存活心跳間隔 |

### 3. 串接 WinTAK-CIV（選配）
1. WinTAK **Settings → Network Preferences → Manage Outputs** 新增：
   - 定位心跳：`UDP 127.0.0.1:6970`（或 `TCP 127.0.0.1:8087`）
   - 目標群播：`UDP 224.10.10.1:17015`
2. 終端呼號設為 `Platoon-1`（或 `Platoon-2`、`Platoon-3`），先等待一次自身定位，再以 **Send → Teams** 分享目標。

### 4. 測試、實驗、壓測與驗證 API
```bash
python -m scripts.run_experiments                    # 23 項安全／故障恢復測試＋E3 實驗 → data/experiments/
python -m scripts.benchmark                          # 產生 data/benchmark_report.md
curl http://127.0.0.1:8000/api/audit                 # 連續審計結果
curl http://127.0.0.1:8000/api/ledger/verify_disk    # 直接驗證磁碟上的帳本檔
```

---

## 實測效能摘要（v9）

測試平台：Windows 11／Python 3.13.3／cryptography 50.0.2／Intel64 Family 6 Model 140；30 輪，預熱 200 次。

| 評估項目 | 實測數據 | 備註 |
| :--- | :---: | :--- |
| 單筆全套密碼學開銷（中位數／p95） | `0.19～0.91 ms`／`≤ 1.26 ms` | 含 SHA-256、簽驗章、均攤 UID-Bound 建樹與 SPV 抽驗；受執行環境影響大 |
| 1000 筆 UID-Bound 建樹＋區塊簽章 | `41.26 ms` | Proof 深度 10 步 |
| 數據面（驗章＋SQLite 寫入） | `10.4～31.2 ms` | v8 實機大屏的最近一次操作觀測值，非統計分布 |
| 信任面提交（建樹＋簽章＋JSONL fsync） | `15.4～35.2 ms` | v8 實機大屏的最近一次操作觀測值；持久化 I/O 可能是主要成本，尚未分解 |
| 安全／故障恢復測試矩陣 | `23 / 23 通過` | SEC-01～14、FI-01～06 |
| 背景審計偵測延遲 P95 | `0.81 s`（竄改）／`0.91 s`（刪除） | 審計週期 1 秒，各 30 次 |
| 單執行緒直接寫入吞吐量（Windows） | `約 45 筆/秒` | 每筆同步落盤；Linux 雲端約 450 筆/秒 |
| 旅級每日帳本容量推估（500 筆/秒） | `3.55 GiB`（JSONL）／`1.64 GiB`（二進位估算） | 含葉節點，較全量上鏈節省 82.9%／92.1%；為儲存推估，非已達吞吐量 |

完整表格見 `tactical-cop-zt/data/benchmark_report.md` 與期末報告第 5、6 節。

---

## 授權與免責聲明
本專案為學術研究與技術概念驗證（PoC）原型，僅供資安架構、分散式帳本與戰術通訊協定研究交流使用。
