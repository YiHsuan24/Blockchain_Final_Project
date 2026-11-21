# Zero-Trust Tactical COP（基於零信任之分散式戰術情報傳遞與共同作戰圖像系統）

[![Python](https://img.shields.io/badge/Python-3.13.3-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![TAK Protocol](https://img.shields.io/badge/TAK-WinTAK--CIV%205.8.0%20%7C%20CoT%20XML-orange.svg)](https://www.tak.gov/)
[![Cryptography](https://img.shields.io/badge/Crypto-ECDSA%20P--256%20%7C%20SHA--256%20%7C%20Merkle%20Tree-success.svg)]()

本專案實作一套結合**自主身分（Autonomous Identity, AID）**、**梅克爾樹（Merkle Tree）層級聚合**與**許可制輕量狀態鏈**的雙軌解耦戰術情報原型系統，並直接支援美軍標準戰術情資終端 **WinTAK-CIV 5.8.0**（Cursor-on-Target XML 協定）實機接入。系統在維持戰術毫秒級地圖渲染（Data Plane）的前提下，賦予中央指揮所（COP）端到端驗證基層情資完整性、即時偵測特權資料庫管理者（Rogue DBA）竄改、揪出中繼節點惡意隱匿，以及斷網孤島復通合併的能力。

---

## 核心架構與技術特色

1. **高速數據面與輕量信任面雙軌解耦（Dual-Track Architecture）**
   - **Data Plane（高速數據面）**：完整 `Signed_CoT` 封包（508 Bytes）即時寫入明文資料庫（SQLite `cop_intel`）並渲染至 Leaflet 作戰圖像大屏，實測端到端總延遲僅 **19.03–35.28 ms**。
   - **Trust Plane（輕量信任面）**：僅將 32-byte SHA-256 情報指紋以 0.5 秒微批次彙總建構二元梅克爾樹，並將單一 Merkle Root 簽章錨定於 Append-Only 狀態鏈，每日鏈上新增容量鎖定於常數級 **27.03 MB（二進位區塊頭）**，較全量上鏈節省最高 **99.87%** 儲存空間。
2. **異質 TAK 終端實機接入（WinTAK-CIV CoT XML Ingestion）**
   - 內建雙通道非同步攝取引擎（`core/cot_xml.py` + `server.py`），分離處理終端定位心跳（`UDP 127.0.0.1:6970` / `TCP 8087`，實施 15 秒頻率節流）與團隊目標群播（`UDP Multicast 224.10.10.1:17015`），自動解析 MIL-STD-2525 CoT Type（友軍 `a-f-G`、敵軍 `a-h-G`、中立 `a-n-G`、未知 `a-u-G`）並觸發 NIST P-256 ECDSA 簽章上鏈。
3. **四幕攻防演練與連續密碼學審計（Continuous Audit & Self-Healing）**
   - **DBA 竄改抓包與自癒還原**：每秒巡檢並強制重算明文紀錄雜湊，即使攻擊者連同資料庫 Hash 欄位一併偽造覆寫，仍立即觸發 `INVALID_ECDSA_SIGNATURE | MERKLE_PROOF_MISMATCH` 紅點閃爍告警，並支援一鍵向誠實友軍節點拉取簽章副本覆寫還原。
   - **旁路 Gossip 抗隱匿（Omission Detection）**：比對旁路無線電廣播之 32-byte 交易指紋池與鏈上梅克爾葉節點，即時揪出中繼節點蓄意扣押漏報（`OMISSION_DETECTED`）。
   - **斷網孤島復通（Partition & Rejoin）**：支援前線單位離線簽章佇列，專線恢復後以單一 `REJOIN_MERGE` 區塊無縫合併上鏈。

---

## 專案目錄結構

```text
tactical-cop-zt/
├── core/
│   ├── crypto_core.py      # 規範化 CoT 序列化、SHA-256、NIST P-256 ECDSA 簽驗章、二元梅克爾樹與 SPV 驗證
│   ├── ledger.py           # 許可制 Append-Only 狀態鏈與全鏈完整性校驗
│   └── cot_xml.py          # WinTAK / ATAK 標準 CoT XML 封包提取與 MIL-STD-2525 屬性映射解析器
├── templates/
│   └── cop.html            # 中央指揮所零信任戰情大屏（Leaflet 互動地圖、三幕攻防控制台、連續審計儀表板）
├── scripts/
│   └── benchmark.py        # 多輪密碼學與梅克爾樹批次壓測腳本（N = 100 / 500 / 1000）
├── server.py               # FastAPI 雙軌後端、WinTAK TCP/UDP Multicast 監聽器與背景連續審計引擎
├── requirements.txt        # Python 套件相依清單
└── README.md
```

---

## 快速啟動指南

### 1. 環境建置與安裝依賴
建議使用 **Python 3.11+**（實測環境為 Python 3.13.3）：

```bash
git clone https://github.com/<your-username>/tactical-cop-zt.git
cd tactical-cop-zt

python -m venv .venv
# Windows (Git Bash / MINGW64)
source .venv/Scripts/activate
# Linux / macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. 啟動零信任戰情後端與大屏
```bash
uvicorn server:app --reload --host 127.0.0.1 --port 8000
```
啟動後開啟瀏覽器前往 **`http://127.0.0.1:8000/`**，即可進入戰情大屏進行網頁端四幕攻防測試。

### 3. 串接實機 WinTAK-CIV 終端（選配）
若本機已安裝 **WinTAK-CIV 5.8.0**，可依以下設定將真實戰術標繪即時同步至本系統：
1. 開啟 WinTAK 右下角 **`Settings` → `Network Preferences` → `Manage Outputs`**，新增兩條已勾選輸出：
   - **定位心跳**：Protocol `UDP`、Address `127.0.0.1`、Port `6970`（或 `TCP 127.0.0.1:8087`）
   - **目標群播**：Protocol `UDP`、Address `224.10.10.1`、Port `17015`
2. 於 WinTAK 地圖使用 **`Point Dropper`** 放置目標後，點擊右側清單該目標旁的 **`SEND` → `Teams -> Cyan`** 送出，瀏覽器戰情地圖將在 1 秒內自動渲染該點位並完成鏈上驗證。

### 4. 執行密碼學效能基準壓測
```bash
python scripts/benchmark.py
```

---

## 實測效能數據摘要

測試平台：Windows 11 / Python 3.13.3 / Intel64 Family 6 Model 140 Stepping 2

| 評估項目 | 實測數據 | 備註 |
| :--- | :---: | :--- |
| **AID Sign（單筆 ECDSA P-256 簽章）** | `0.3737 ~ 0.5350 ms` | 前線終端硬體級簽章開銷 |
| **Merkle Proof（建樹與 SPV 驗證）** | `2.3929 ~ 4.0591 ms` | 1000 筆批次建樹 + 簽章僅需 `5.30 ms` |
| **Data Plane（端到端攝取至落盤總延遲）** | `19.0316 ~ 35.2826 ms` | 遠低於 `100 ms` 戰術指管即時性門檻 |
| **單筆全套密碼學均攤開銷** | `0.6034 ~ 0.6893 ms` | 含 SHA-256、簽驗章、梅克爾建樹與路徑抽驗 |
| **每日鏈上儲存容量（0.5s 微批次聚合）** | `27.03 MB / 日` | 旅級 500 筆/秒高載下較全量上鏈節省 **99.87%** |

---

## 授權與免責聲明
本專案為學術研究與技術概念驗證（PoC）原型，僅供資安架構、分散式帳本與戰術通訊協定研究交流使用。
