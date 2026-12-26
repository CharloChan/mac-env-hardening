# 詳細操作手冊與獨立模式指引（Stage Playbooks）

本文件作為 [SKILL.md](../SKILL.md) 的漸進式參考手冊，僅在執行對應介面步驟或獨立模式時按需閱讀。

---

## 1. 通用多能力適配矩陣（Tier 1 / Tier 2 / Tier 3）

| 能力等級 | 適用 AI 類型 | 執行策略 |
|---|---|---|
| **Tier 1（桌面控制 / Computer Use / 主 Chrome 直控）** | 具備 macOS GUI 點擊或直接操控使用者主 Chrome 能力的 AI | **直接代點一般 App 與瀏覽器介面**（Clash Verge 匯入與開 TUN、本機 Chrome 改定位／Google／Meta、線路保護綁節點與啟用）；**無須開 `9222` 除錯端口**。僅在管理員密碼／Touch ID、未登入帳號、2FA 或 CAPTCHA 時交由使用者。 |
| **Tier 2（終端 ＋ 本機 Chrome CDP）** | 無桌面滑鼠權限，但可執行終端與 `Node.js v22+`（或 Chrome DevTools MCP）的 AI | 終端全自動執行；Stage 5 呼叫 `./scripts/chrome_antipoison.mjs` 透過本機 Chrome 除錯口自動完成 5 項防送中並自動關閉 `9222`；其餘 macOS App 彈窗合併於 `CHECKPOINT 2/3` 一次點完。 |
| **Tier 3（受限終端／無 Node.js v22+）** | 僅具基礎 Shell 且無法連通本機 Chrome 的 AI | 系統、配置生成、5 層掃描、依賴下載與體檢全自動；GUI 與瀏覽器內 5 項列出精簡網址由使用者點完並複檢。 |

---

## 2. CHECKPOINT 2 詳解：系統定位 ＋ Clash Verge Rev 介面設定

執行前先確保已無衝突代理進程（`FlClash` / `Clash Party` / `ClashX` 等已關閉 TUN、開機自啟並 `Cmd+Q` 退出），再彈出兩個視窗：
```zsh
open "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
open -a "Clash Verge"
```
於單次斷點完成以下項目：
1. **系統定位**：關閉「定位服務」總開關（按需決定是否關「尋找我的 Mac」）；若剛觸發 `xcode-select --install` 一併點完安裝。
2. **Clash Verge 匯入配置**：在「訂閱 / 配置（Profiles）」匯入 `~/Downloads/us-tun-profile.yaml` 並設為啟用。
3. **Clash Verge 系統設定**：
   - **開啟**：服務模式（Service Mode）、TUN 模式（TUN Mode）、開機自啟、靜默啟動、切換節點自動斷開舊連線（`auto_close_connection`）。
   - **關閉**：系統代理（System Proxy）、外部控制器（`enable_external_controller`）、**全域覆寫 DNS（`enable_dns_settings`）與新版 v2.5+ 單一配置覆寫 DNS（`profile_dns_settings`）**。
4. **代理分組**：確認 `PROXY` 主組預設選中 **`落地节点`**（同組亦顯示 `前置节点` 供查看與測速，日常出口請維持選中 `落地节点`），並確認單一合併的 **`日常高流量`** 分組（預設 `fallback` 穩定容災，支援多機場自動接手且已剔除資訊／免費垃圾節點）處於健康節點。

驗證 Stage 2 + Stage 3 通過後：
- 實測 `curl -fsS --max-time 8 https://ipinfo.io/json`；若出口 IP 時區與本機不一致，立刻用已預授權的 `sudo systemsetup -settimezone "<IP_TZ>"` 自動對齊！
- 立即刪除含密碼的暫存檔 `rm -f "$HOME/Downloads/us-tun-profile.yaml"`，無縫進入 Stage 4。

---

## 3. Stage 5 詳解：本機主 Chrome 防送中 5 項實作目標

### 必達 5 項目標（操作使用者已登入帳號的**主 Google Chrome**，非測試分身）
1. **`chrome://policy`**：點擊 **Reload policies**，驗證 `WebRtcIPHandling = disable_non_proxied_udp` 與 `DnsOverHttpsMode = off` 生效。
2. **`chrome://settings/content/location`**：將預設位置權限改為 **「Don't allow sites to see your location（不允許網站查看你的位置）」**，並刪除所有「允許查看位置」的舊網站例外。（*關鍵：非 MDM macOS 會靜默忽略 `defaults` 的定位策略，此處設定才是真正封鎖定位。*）
3. **Google 搜尋地區**（`https://www.google.com/preferences` → Other settings → Language & region → Results region）：鎖定為 **United States（美國）** 並確認儲存。
4. **Google 活動與定位控制**（`https://myactivity.google.com/activitycontrols` 與 `?settings=location`）：關閉 **Web & App Activity（網路和應用程式活動）**（僅暫停、不刪舊資料）與 **Search Services Personalization（搜尋服務個人化，含概略位置）**，並確認 **Timeline（時間軸／位置記錄）** 為關閉狀態。（若登入多個 Google 帳號，對 `authuser=1` 等同步處理。）
5. **Meta 帳號管理中心**（`https://accountscenter.facebook.com/info_and_permissions` 與 `https://accountscenter.instagram.com/info_and_permissions`）：
   - 已登入：進入 **「來自其他商企的動態（Activity from other businesses）」**（舊版為「Meta 技術之外的動態」），改為 **「不允許我們使用此動態向你展示相關內容（Don't allow us to use this activity to show you relevant content）」** 並點確認後重載驗證生效。
   - 未登入／2FA／reCAPTCHA：**嚴禁輸入密碼或繞過驗證**，保留登入分頁提醒使用者手動登入後補跑（網頁不使用 FB/IG 可略過）。

### 依能力等級執行
- **Tier 1（路徑 A）**：直接操作主 Chrome 開新分頁（不關既有分頁）完成上述 5 項，不需開 `9222`。
- **Tier 2（路徑 B）**：
  1. `node ./scripts/chrome_antipoison.mjs --open-debug` → **`⛔ CHECKPOINT 2.5`** 請使用者勾選「Allow remote debugging for this browser instance」。
  2. `node ./scripts/chrome_antipoison.mjs --apply --keep-login-tabs`（若本次同時清理了舊 Claude，追加 `--clear-claude-site-data` 一次精準清零 `claude.ai`／`.anthropic.com`／`portal.anthropic.com` Cookie 與 IndexedDB；多帳號加 `--authuser 1`；Meta 補登入後跑 `--apply --only-meta`；若 Chrome 跳出「Allow remote debugging」短期授權提示，腳本會等待最多 60 秒）。
  3. 全部完成且無待登入項時，腳本會自動嘗試取消勾選並 TCP 實測確認 `127.0.0.1:9222` 關閉（或單獨跑 `--disable-debug`）。
- **Tier 3（路徑 C）**：提供 5 個網址由使用者逐項點擊確認。

### 補充紀律（特別是剛清過舊 Claude 的電腦）
- 清除 Chrome 中 `claude.ai`、`.anthropic.com`（`ajs_anonymous_id`）、`portal.anthropic.com`（`anthropic-device-id` / IndexedDB / LocalStorage）、`console.anthropic.com`、`platform.claude.com` 與 Claude 擴展的 Cookie 與站點資料（**最佳實踐：建立全新獨立 Chrome Profile 專供美區帳號與 OAuth 登入**）；換新號後切勿執行 `claude --resume`。
- 避免將綁有 `+86` 手機或中國區付款資料的舊 Google 帳號重度綁定於此美區家寬 IP。

---

## 4. CHECKPOINT 3 詳解：Santa 系統授權 ＋ RouteGuard 線路保護啟用

一次開啟全部必要視窗（提醒：欲鎖定的 `Claude.app`、`Claude Switch.app`、`claude` CLI 請先裝好再點啟用，開保護前先勿登入新號）：
```zsh
open "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"
open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
open "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"
open -a "线路保护"
```
一次完成後回覆「已顯示保護中」（Tier 1 可代點 RouteGuard 綁定與啟用）：
1. **Santa 授權**：開啟「端點安全延伸功能 → Santa」與「完全磁碟取用權限 → Santa」。
2. **首次開啟放行**：若出現未公證提示，於「隱私權與安全性」最底部點「仍要打開」一次。
3. **安裝後台保護服務**：在「线路保护 → 環境準備」點「安裝後台保護服務」並輸入管理員密碼。
4. **綁定雙跳線路**：選 `前置节点 → 落地节点` →「檢查配置」核對公網 IPv4 正確後儲存。
5. **勾選受保護目標**：勾選欲保護的 App／CLI（**切勿**勾選供自檢的 Google Chrome）。
6. **啟用保護**：點「檢查並啟用」，等待 PF 物理鎖、5 項直連探針、Santa 攔截與無頭 Chrome 自檢全過顯示「保護中」。

驗收通過後自動執行 Stage 8 並交付以下 3 項備忘：
- 外測複核 4 項連結（見 [troubleshooting.md](./troubleshooting.md)）
- 緊急斷網離線恢復指令：`"/Applications/线路保护.app/Contents/Resources/tools/emergency_recover.command"`
- 日常維護：改 Clash 配置前先暫停 RouteGuard；插新 USB 網卡／熱點線記得補跑 `networksetup -setv6off "<網卡名>"`。

---

## 5. 獨立模式執行指引（模式 B / C / D / E）

### 模式 B：獨立清理／卸載本地 Claude（7 層殘留 ＋ Chrome 精準清站點資料）
1. 唯讀掃描：`./scripts/claude_clean.sh --audit`（若僅遇 401/429 鎖檔急救，直接跑 `./scripts/claude_clean.sh --fix-lock-only` 即可，不動帳號與對話）
2. **`⛔ CHECKPOINT`**：展示全部殘留清單；確認已退出全部 Claude / Claude Switch 進程且 RouteGuard 非 `GUARDED`，並確認模式：
   - **只清痕跡留 App**：`./scripts/claude_clean.sh --clean --yes --keep-skills`（可改 `--wipe-all` / `--keep-switch`）
   - **清空痕跡 ＋ 徹底卸載 App 與 CLI 本體**：`./scripts/claude_clean.sh --clean --yes --uninstall-apps`（連同 `Claude.app`、`Claude Switch.app` 與原生／Homebrew／npm／pnpm／bun 版 `claude` CLI 一併卸載；若 `/Applications` 需 `sudo rm -rf` 先確認再執行）
3. 自動複檢歸零後，接續執行 Chrome 瀏覽器層精準清理（不影響其他網站登入態，跑完自動關閉 `9222`）：
   ```zsh
   node ./scripts/chrome_antipoison.mjs --open-debug
   # 使用者勾選遠端除錯後：
   node ./scripts/chrome_antipoison.mjs --clear-claude-only
   ```
   最後提醒檢查 `~/.zshrc` 舊憑證環境變數，並切記**換新號後嚴禁執行 `claude --resume`**。

### 模式 C：獨立唯讀體檢（零修改）
同時執行（絕不修改任何系統設定）：
```zsh
./scripts/audit_env.sh --mode full --check-ip
./scripts/claude_clean.sh --audit
```

### 模式 D：獨立 3 維度本機分流掃描與規則匯出
1. 執行全量免 root 掃描（靜態：已安裝軟體／LaunchAgents／CloudStorage 與雲端 CLI／Docker 與開發鏡像；歷史：`HTTPStorages` 連網套件／網路 CLI／舊代理 `DIRECT` 規則／瀏覽器近 60 天一級網域；實況：`lsof` 活躍外連 ＋ Clash Mihomo UNIX Socket `/connections` 抓誤走美國家寬的國內網域與反向誤直連告警；嚴格隱私隔離）：
   ```zsh
   /usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history
   ```
2. 向使用者展示建議直連項、歷史足跡、實況審計、權衡項與必須維持走 `PROXY` 項；依確認結果執行：
   ```zsh
   /usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history --export-rules /tmp/extra-direct.txt --include recommended,browser_cn
   # 若同時要繼承舊代理配置裡的自訂直連規則，將 --include 改為 recommended,browser_cn,legacy_direct
   ```
   如需重新產出完整 Clash 配置，接續以 `build_clash_profile.py --extra-direct-file /tmp/extra-direct.txt` 安全注入。

### 模式 E：獨立防家寬 IP 送中加固（Chrome / Google / Meta）
適用已配置好代理的 Mac 單獨補跑防送中：
1. 寫入 Chrome 系統層策略：`./scripts/harden_system.sh --chrome`
2. 依上方「第 3 節 Stage 5 詳解」選擇 Tier 1 直控或 Tier 2 `chrome_antipoison.mjs` 完成 5 項目標並自動關閉除錯口。
3. 最後以 `curl -fsS --max-time 8 https://www.google.com/` 與 `audit_env.sh --check-ip` 複核家寬出口與定位狀態。
