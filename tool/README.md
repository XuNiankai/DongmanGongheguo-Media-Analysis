# cldlenc — ContentLabs 離線媒體本機解密工具

> 使用前請閱讀專案根目錄的 [DISCLAIMER.md](../DISCLAIMER.md)。
> 僅限個人學習、研究及備份本人合法獲取的離線內容；禁止商業用途、再散佈或公開傳播。

解析 `動漫共和國 / ContentLabs` 在**本機**下載的 `CLDLENC2` 離線媒體，
輸出可播放的 MP4 / MPEG-TS。

> 適用範圍：**同一臺電腦下載、同一臺電腦解密**。
> 檔案金鑰繫結下載機器的安裝識別碼，工具只使用本機的金鑰來源，不做跨機器搬運。

## 支援範圍

- **CLDLENC2 v2 容器**（direct 協定）：內層為完整 MP4
- **HLS 協定**：外層解密後是 AES-128-CBC 分段；自動讀取本機
  `manifests\<id>.m3u8` 與 `keys\<id>-key-N.bin`，按 `EXT-X-BYTERANGE`
  切片、按媒體序號推導 IV、去 PKCS#7 填充並合併為 `.ts`
- 容器內的金鑰檔案 / m3u8 本身就是 `CLDLENC2`，同樣自動解開
- 自動識別並略過**未下載完成**的檔案（給出明確提示）
- 批次 / 遞迴 / 串流解密

## 本機金鑰來源（自動）

主金鑰推導：`MachineGuid` → `SHA-256` → `HKDF-SHA256`，
檔案金鑰再用主金鑰做 `AES-256-GCM` 解封裝。

工具按順序嘗試本機來源：

1. `%LOCALAPPDATA%\DongmanGongheguo\state\secure-session-fallback\offline-media-seed.vault`
   （本機使用隨機種子時）
2. 本機 `MachineGuid`（`platform` 來源）

兩個候選都會用檔案標頭的 GCM tag 驗證，自動選中正確的一個。無需手工輸入金鑰。

## 預設路徑

- 下載目錄：`%LOCALAPPDATA%\DongmanGongheguo\cache\contentlabs\downloads\episodes`
- 狀態目錄：`%LOCALAPPDATA%\DongmanGongheguo\state`
- 零參數執行時，自動掃描預設 `episodes` 目錄，輸出到 `downloads\decrypted`

## 用法

```powershell
# 零參數：解密預設 downloads\episodes 下的全部 .media
cldlenc.exe

# 指定檔案 / 目錄（目錄預設只掃 .media，-r 遞迴）
cldlenc.exe decrypt "D:\x.media" -o out
cldlenc.exe decrypt "D:\downloads" -r -o out --overwrite

# 檢視資訊（不解密）
cldlenc.exe info "D:\x.media"

# 只驗證完整性
cldlenc.exe decrypt "D:\x.media" --verify-only
```

常用選項：

| 選項 | 說明 |
|---|---|
| `-o, --out-dir` | 輸出目錄 |
| `--overwrite` | 覆寫既有輸出 |
| `--info` / `info` | 只顯示容器/金鑰/HLS 資訊 |
| `--verify-only` | 只驗證，不寫檔案 |
| `--app-root` | 本機 app 資料根目錄（預設 `%LOCALAPPDATA%\DongmanGongheguo`） |
| `--state-dir` | 本機 state 目錄（預設自動發現） |
| `--manifests-dir` / `--keys-dir` | 覆寫 HLS 清單/金鑰目錄 |
| `--no-hls` | 關閉 HLS 處理，直接輸出內層資料 |
| `--hls-iv sequence\|zero` | 無 `IV=` 時的 IV 約定（預設 `sequence`） |
| `--quiet` | 安靜模式 |

## 輸出格式

- direct 下載 → `.mp4`（H.264 + AAC）
- HLS 下載 → `.ts`（MPEG-TS，播放器可直接開啟）

如需把 `.ts` 轉成 MP4（需要系統裡有 `ffmpeg`）：

```powershell
ffmpeg -i input.ts -c copy -bsf:a aac_adtstoasc output.mp4
```

## 建置

```powershell
pip install -r requirements.txt pyinstaller
python -m PyInstaller --onefile --name cldlenc cldlenc.py
```

或直接執行 `build.ps1`，產物在 `dist\cldlenc.exe`（約 10 MB，免 Python）。

## 自測

```powershell
python selftest.py
```

涵蓋：direct 容器、seed 金鑰源、HLS 分段管線。
