# 研究記錄與重現腳本

> 使用前請閱讀專案根目錄的 [DISCLAIMER.md](../DISCLAIMER.md)。
> 僅限個人學習、研究及本人合法獲取內容的分析；禁止商業用途、再散佈或公開傳播。

這裡保留了格式分析過程中用到的少量可重現腳本。完整結論見
[../docs/MEDIA格式分析報告.md](../docs/MEDIA格式分析報告.md)。

## 分析路徑

1. **定位實作**：安裝目錄 `F:\APP\DongmanGongheguo` 的核心二進位檔是
   `runtime-shell.exe`（Rust）。用 `strings.py` / `parse_pe.py` 找到
   `CLDLENC2`、`offline_vault`、`contentlabs-offline-media-master-v3` 等標記。
2. **容器格式**：靜態分析檔案標頭/尾端區塊和分塊邏輯，得到
   `88 位元組標頭 + N×(12B nonce + ≤64KiB AES-256-GCM + 16B tag) + 36B 尾端區塊`。
3. **金鑰來源**：`state\secure-session-fallback\*.vault` 是 `CLSS` 記錄，
   用 `parse_clss.py` 解析；`offline-media-source.vault` 的酬載是 `platform`
   或 `seed`。`platform` 走本機 `MachineGuid`，`seed` 走 32 位元組隨機種子。
4. **推導驗證**：`derive_key.py` 按 HKDF-SHA256 重新計算主金鑰，再用檔案標頭的
   AES-GCM tag 驗證，結果唯一且可重現。
5. **HLS 驗證**：`hls_probe.py` 用 `IV = BE128(媒體序號)` 解密分段，
   透過 TS PSI 段的 CRC32 確認 IV 約定；`verify_ts.py` 檢查整段同步位元組。

## 腳本

| 腳本 | 用途 |
|---|---|
| `parse_pe.py` | 列印 PE 區段表 |
| `parse_clss.py` | 解析 CLSS v1 vault 並驗證 SHA-256 |
| `strings.py` | 提取可列印 ASCII 字串 |
| `derive_key.py` | 從 MachineGuid 重新計算主金鑰 |
| `mp4_probe.py` | MP4 box / 時長 / H.264 SPS 解析度 |
| `verify_ts.py` | MPEG-TS 同步位元組檢查 |
| `hls_probe.py` | 本機 HLS 分段 IV / 填充 / PSI CRC 驗證 |

依賴：`cryptography`（僅 `hls_probe.py`）。

這些腳本只用於分析自己擁有的離線檔案，不包含任何樣本資料。
