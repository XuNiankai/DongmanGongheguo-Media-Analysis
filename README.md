# DongmanGongheguo 離線媒體分析

分析 `動漫共和國 / ContentLabs` 下載的 `.media`（`CLDLENC2` v2）容器，
並提供一個**本機使用**的解密工具。

> 適用範圍：同一臺電腦下載、同一臺電腦解密。
> 儲存庫不包含任何影片、安裝程式、金鑰或解密產物。
>
> **使用前必讀：** 本專案僅限個人學習、研究及備份本人合法獲取的內容；
> 嚴禁商業用途、再散佈或公開傳播。完整條款見 [DISCLAIMER.md](DISCLAIMER.md)。

## 目錄

```
.
├─ tool/                 # 解密工具 (Python + 獨立 exe)
│  ├─ cldlenc.py
│  ├─ selftest.py
│  ├─ build.ps1
│  ├─ requirements.txt
│  ├─ README.md
│  └─ dist/              # 建置產物 (git ignored)
├─ docs/
│  └─ MEDIA格式分析報告.md
├─ research/             # 重現/驗證腳本
├─ samples/              # 本機樣本目錄 (git ignored)
├─ decrypted/            # 解密輸出 (git ignored)
└─ .venv/                # 本機 Python 環境 (git ignored)
```

## 快速開始

```powershell
# 1. 環境
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r tool\requirements.txt

# 2. 零參數：掃描本機預設下載目錄，輸出到 downloads\decrypted
.venv\Scripts\python.exe tool\cldlenc.py

# 或指定檔案/目錄
.venv\Scripts\python.exe tool\cldlenc.py decrypt D:\x.media -o out
```

獨立 exe 見 `tool\dist\cldlenc.exe`（建置產物，不入庫）。

## 支援

- `direct` 下載：`CLDLENC2` → MP4
- `hls` 下載：本機 m3u8 + AES-128 分段 → MPEG-TS
- 自動使用本機金鑰來源（`MachineGuid` / seed vault）
- 批次、遞迴、串流、完整性驗證

詳細用法見 [tool/README.md](tool/README.md)；
格式與金鑰推導見 [docs/MEDIA格式分析報告.md](docs/MEDIA格式分析報告.md)。

## 測試

```powershell
.venv\Scripts\python.exe tool\selftest.py
```

涵蓋 direct 容器、seed 金鑰源、HLS 分段管線。

## 使用範圍與免責聲明

本專案為非官方個人技術研究，與「動漫共和國」及其開發者、營運方、內容提供方無任何關聯，未獲授權或認可。

- 僅限個人學習、研究、格式分析及備份本人合法獲取的離線內容。
- 嚴禁商業用途、再散佈、公開傳播或任何侵權、違反服務條款的行為。
- 儲存庫不包含影片、金鑰、解密產物或下載連結；不提供跨機器解密或代解密服務。
- 按「現狀」提供，不提供任何擔保；使用者應自行確認內容來源合法，並自行承擔一切後果。
- 本專案不評價該軟體的合規性。

完整條款見 [DISCLAIMER.md](DISCLAIMER.md)。

## 說明

- 主金鑰與下載機器的安裝識別碼繫結，工具不提供跨機器解密。
- `samples/`、`decrypted/`、`tool/dist/`、`.venv/` 等均在 `.gitignore` 中。
