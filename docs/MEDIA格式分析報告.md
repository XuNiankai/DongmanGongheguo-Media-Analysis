# 動漫共和國離線媒體（.media / CLDLENC2）格式分析報告

日期：2026-12-12
樣本：
- `51920d8862f11d6939ec7dea4e2091ea055609a1a63f993c3b76e032bb2cfb8d-1.media`（354,233,218 B）
- `51920d8862f11d6939ec7dea4e2091ea055609a1a63f993c3b76e032bb2cfb8d-2.media`（407,096,137 B）

關聯程式：`F:\APP\DongmanGongheguo`（安裝版 1.0.3，核心為 `slots\a.g1\bin\runtime-shell.exe`，Rust 實作）
安裝程式 `DongmanGongheguo-1.0.3-setup.exe`（VMProtect 保護）不是解密主體；儲存庫不包含安裝程式和影片樣本。

> 本文件為個人非官方技術研究，僅用於學習與格式分析；
> 不提供影片、金鑰或破解服務。完整聲明見 [../DISCLAIMER.md](../DISCLAIMER.md)。

---

## 1. 結論

`.media` 都是 **ContentLabs 離線媒體容器 v2（`CLDLENC2`）**，但內層有兩種下載協定：

| 協定 | 內層內容 | 輸出 |
|---|---|---|
| `direct` | 完整 MP4（H.264 High@L4.0 + AAC，1920×1080） | `.mp4` |
| `hls` | AES-128-CBC 加密的 MPEG-TS 分段 + 本機 m3u8 + 金鑰檔案 | `.ts` |

本機樣本（《尼古喵喵》，contentId `331010077428125697`，1080p）：

| 集數 | 協定 | 輸出 | 時長 |
|---|---|---|---|
| 01–03、06–09 | direct | MP4 | ≈23:40 |
| 04 / 05 | hls（284 分段） | MPEG-TS | ≈23:40 |

已解密到 `decrypted\`。下載中繼資料見 `state\contentlabs\downloads.msgpack`，
其中 `downloadProtocols` 標明每集是 `direct` 還是 `hls`。

---

## 2. 容器格式

總佈局：`88 位元組標頭` + `N 個加密區塊` + `36 位元組尾端區塊`

### 2.1 檔案標頭（88 位元組）

| 位移 | 長度 | 含義 |
|---|---|---|
| 0 | 8 | `CLDLENC2` 魔術數字 |
| 8 | 1 | 版本 = `0x02` |
| 9 | 1 | 旗標 = `0x10`（AES-256） |
| 10 | 2 | 保留 = 0 |
| 12 | 16 | 每檔案 salt/ID（參與所有區塊的 AAD） |
| 28 | 12 | 檔案金鑰封裝用的 GCM nonce |
| 40 | 32 | 被封裝的檔案金鑰（密文） |
| 72 | 16 | GCM tag |

檔案金鑰封裝：**AES-256-GCM**
- key = 安裝主金鑰（見第 3 節）
- nonce = header[28:40]
- AAD = header[0:28]
- 密文 = header[40:72]，tag = header[72:88]
- 解開得到 32 位元組 **file_key**

### 2.2 資料區塊

除了最後一個區塊外，每個區塊固定：

```
[12 位元組 GCM nonce][最多 65536 位元組密文][16 位元組 tag]   = 65564 位元組
```

- 加密：AES-256-GCM，key = file_key
- AAD = `header[12:28]`（16 位元組）+ `BE64(chunk_index)`（8 位元組）+ `0x00`（1 位元組）
- 明文按順序拼接即得到完整 MP4 檔案

### 2.3 尾端區塊（36 位元組）

```
[12 位元組 nonce][8 位元組密文][16 位元組 tag]
```

- AAD = `header[12:28]` + `BE64(chunk_count)` + `0x01`
- 明文 = `BE64(明文總長度)`，用於長度/完整性驗證

已對所有樣本的全部資料區塊和尾端區塊逐一驗證 GCM tag，全部透過。

### 2.4 HLS 內層（04 / 05 等 `hls` 集數）

外層 `CLDLENC2` 解開後不是 MP4，而是 **AES-128-CBC 加密的 MPEG-TS 分段串**。
同目錄下還有同樣被 `CLDLENC2` 包裹的本機清單和金鑰：

- `downloads\manifests\<id>.m3u8` → 解密後是標準 HLS：
  ```
  #EXT-X-MEDIA-SEQUENCE:0
  #EXT-X-KEY:METHOD=AES-128,URI="app://private-file/contentlabs-offline/keys/<id>-key-0.bin"
  #EXTINF:7.841178,
  #EXT-X-BYTERANGE:3456016@0
  app://private-file/contentlabs-offline/episodes/<id>-4.media
  ```
- `downloads\keys\<id>-key-0.bin` → 解密後是 16 位元組 AES-128 金鑰
- 分段按 `#EXT-X-BYTERANGE` 的 `長度@位移` 在內層資料中定位
- 無 `IV=` 時，IV = `BE128(MEDIA-SEQUENCE + 分段序號)`（已用 TS PSI 段的 CRC32 驗證）
- 每個分段 AES-128-CBC 解密後去掉 PKCS#7 填充，順序拼接即為 MPEG-TS

驗證結果：04 號 284 個分段全部 CRC 正確，合併後 2,090,720 個 TS 包同步位元組
全部為 `0x47`，app 自帶 `avformat-61.dll` 可正常識別。

---

## 3. 安裝主金鑰推導（HKDF-SHA256）

主金鑰不是固定常量，而是繫結目前 Windows 安裝：

```
platform   = HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid 的小寫字串
IKM        = SHA-256(platform UTF-8)
PRK        = HMAC-SHA256(key = "contentlabs.pc offline media v3\0", data = IKM)
master_key = HMAC-SHA256(key = PRK, data = "contentlabs-offline-media-master-v3" || 0x01)
```

即標準 **HKDF-SHA256**（salt = `contentlabs.pc offline media v3\0`，
info = `contentlabs-offline-media-master-v3`，L = 32）。

驗證方式：
- 以本機 MachineGuid 依上述流程推導，得到的 master_key 可通過檔案標頭的 AES-GCM tag 驗證。
- 實際 MachineGuid 與 master_key 值已略，避免公開本機的解密能力。

相關狀態檔案（`%LOCALAPPDATA%\DongmanGongheguo\state\`）：
- `secure-session-fallback\offline-media-source.vault`
  （`CLSS` 記錄，酬載就是字串 `platform`，表示「用平台識別碼推導」）
- `secure-session-fallback\offline-media-legacy.vault`
  （舊版金鑰遷移標記）

換一臺機器後 MachineGuid 不同，主金鑰也會不同；但同樣可以用該機 MachineGuid 重新推導。

---

## 4. 本機解密工具 `cldlenc`

原始碼 [../tool/cldlenc.py](../tool/cldlenc.py)，獨立 exe [../tool/dist/cldlenc.exe](../tool/dist/cldlenc.exe)（免 Python），
詳細說明 [../tool/README.md](../tool/README.md)。

適用範圍就是**同一臺電腦下載、同一臺電腦解密**，工具只使用本機金鑰來源。

```powershell
# 零參數：自動掃描預設下載目錄
# %LOCALAPPDATA%\DongmanGongheguo\cache\contentlabs\downloads\episodes
# 輸出到 downloads\decrypted
tool\dist\cldlenc.exe

# 指定檔案 / 目錄
tool\dist\cldlenc.exe decrypt D:\x.media -o out
tool\dist\cldlenc.exe decrypt D:\downloads -r -o out --overwrite
tool\dist\cldlenc.exe info D:\x.media
tool\dist\cldlenc.exe decrypt D:\x.media --verify-only
```

工具會自動：
- 讀取本機 `offline-media-seed.vault`（若有）和本機 `MachineGuid`
- 用檔案標頭的 GCM tag 驗證候選金鑰，自動選中正確來源
- 識別 direct / HLS 兩種下載；HLS 自動找本機 m3u8 和金鑰並合併為 `.ts`
- 未下載完成的檔案明確報錯；批次 / 遞迴 / 串流處理

---

## 5. 備註

- `.media` 與普通 MP4/TS 的差異只有外層標頭與尾端和逐區塊加密；解密後無需轉碼。
- HLS 集數輸出 `.ts`，播放器可直接開啟；如需 MP4：
  `ffmpeg -i x.ts -c copy -bsf:a aac_adtstoasc x.mp4`
- 檔名中的 64 位十六進位制是下載任務/媒體 ID，`-1`、`-2` 為集數序號。
- 分析痕跡：`research\` 下保留重現腳本；IDA 資料庫、樣本和解密產物均在 `.gitignore` 中。
