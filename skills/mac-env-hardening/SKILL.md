---
name: mac-env-hardening
description: >-
  End-to-end guided setup workflow for hardening an Apple Silicon macOS machine
  with region/timezone alignment, Location Services disablement, full-interface IPv6
  blocking, optional 7-layer local Claude Desktop/Code credential & Keychain wipe,
  single-group Clash Verge Rev TUN mode with anti-leak DoH DNS and strict China
  whitelist split-routing, Chrome WebRTC/DoH/Geolocation hardening + Google/Meta
  anti-GeoIP-poisoning (防送中) checklist, and Santa + RouteGuard (线路保护) kill switch.
  Use when the user wants to configure a new Mac anti-leak proxy environment, wipe
  local Claude credentials/Keychain/device IDs cleanly, prevent residential IP GeoIP
  poisoning (防送中), generate a Clash TUN profile from front/landing nodes, install
  Clash Verge/Chrome/Santa/RouteGuard in the optimal dependency order, or audit an
  existing Mac for IP/DNS/IPv6/WebRTC/location/Claude leaks.
---

# macOS 防洩漏、代理環境、防送中與本地 Claude 清理全流程（mac-env-hardening）

本 Skill 涵蓋三大能力，預設按**不可顛倒的 8 階段順序（Stage 1 → Stage 8）**執行，亦支援獨立呼叫單一模組：
- **系統與網路防洩漏**：關閉定位、鎖定目標美國時區與語系、全網卡禁用 IPv6、可選 7 層清空舊機本地 Claude 憑證／鑰匙圈／裝置 ID
- **代理核心與國內白名單**：**Clash Verge Rev 純 TUN 模式 ＋ 單一 `PROXY` 主出口 ＋ 四層防洩漏 DoH ＋ 嚴格國內白名單直連**（無全域 `GEOIP,CN,DIRECT`）
- **瀏覽器防洩漏與防家寬 IP 送中**：Chrome 系統層封鎖 WebRTC 非代理 UDP、關閉內建 DoH、**全域封鎖網站地理位置 (`DefaultGeolocationSetting = 2`)**，並配合 Google／Meta 電腦端帳號防送中檢核
- **底層熔斷圍欄（完整版）**：**Santa ＋ 線路保護（RouteGuard）** PF 物理口禁直出、雙跳固定出口校驗與異常進程熔斷

> **目錄資源**
> - 體檢／驗收腳本：[scripts/audit_env.sh](./scripts/audit_env.sh)
> - 本機軟體與服務分流掃描建議器：[scripts/scan_split_routing.py](./scripts/scan_split_routing.py)
> - 本地 Claude 6 層殘留掃描與安全清理器：[scripts/claude_clean.sh](./scripts/claude_clean.sh)
> - 本機 Chrome 防送中自動加固腳本（CDP）：[scripts/chrome_antipoison.mjs](./scripts/chrome_antipoison.mjs)
> - 節點解析與配置生成器：[scripts/build_clash_profile.py](./scripts/build_clash_profile.py)
> - 分階段依賴下載安裝器：[scripts/download_deps.sh](./scripts/download_deps.sh)
> - 去敏單組 TUN + 國內白名單模板：[resources/clash-tun-cn-whitelist.yaml](./resources/clash-tun-cn-whitelist.yaml)
> - 異常排查、防送中拉回與緊急恢復：[references/troubleshooting.md](./references/troubleshooting.md)

---

## ⚠️ 嚴格執行鐵律（Strict Execution Contract — 違反即視為任務失敗）

1. **禁止擅自替代核心代理軟體（最重要）**：
   - 本流程標準代理軟體為 **`Clash Verge Rev`**（`/Applications/Clash Verge.app`）。
   - **即使目標電腦已安裝 `FlClash`、`Clash Party`、`Mihomo Party`、`Clash Nyanpasu`、`ClashX`、`Surge`、`Shadowrocket` 等其他代理軟體，也嚴禁擅自跳過安裝 Clash Verge Rev 或拿它們直接頂替！**
   - 只有在**使用者明確書面指示**「保留舊代理、不要裝 Clash Verge」時，才允許偏離；否則必須先關閉舊代理的 TUN、系統代理與開機自啟，統一改用 Clash Verge Rev。
2. **禁止跳過決策／授權斷點，同時嚴禁在非斷點無故停頓（Continuous Batch Execution）**：
   - 本流程已將全部人工互動極致壓縮為 **3 個合併斷點（`⛔ CHECKPOINT 1 / 2 / 3`；無桌面控制之 Tier 2 另含 1 次 Chrome 除錯開關 `CHECKPOINT 2.5`）**，涵蓋 Stage 1 參數與 `sudo` 預授權、macOS 系統密碼／Touch ID 授權、帳號登入／2FA／CAPTCHA 安全驗證。
   - **連續推進鐵律（最重要）**：在每個批次區間內，只要上一階段驗收通過（`PASS`），AI **必須在同一回合內立刻連續執行下一階段的所有自動化命令**，**嚴禁每完成一階段就停下來問「要不要繼續進 Stage X？」或等待使用者催促！** 只有在遇到標記 `⛔ CHECKPOINT`、實測驗收 `FAIL`、或網頁跳出未登入／2FA／CAPTCHA 時才允許停下來等使用者回覆。
3. **禁止跳步與帶病推進**：
   - 完整配置必須嚴格按照 **Stage 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8** 順序推進（僅在批次內允許連續無縫推進，不改變執行依賴順序）。
   - **每個階段結束後，AI 必須完成該階段的實測驗收檢查**；通過（`PASS`）即記錄並無縫接續下一階段，在抵達下一個 `⛔ CHECKPOINT` 時一併彙整回報；只要有任何一項驗收 `FAIL`，必須立刻停下修復，嚴禁帶病推進。
   - **絕不可在線路保護啟用後才回頭改 Clash 配置或清理 Claude 檔案**（會觸發防漏斷網或狀態異常）。
4. **強制使用內建模板與 5 層分流掃描／清理腳本（禁止跳過或手寫）**：
   - Stage 1 **必須**執行 `./scripts/scan_split_routing.py --scan-browser-history`，完成本機 **5 層全量掃描（已安裝軟體、LaunchAgents/Daemons 常駐服務、CloudStorage 與雲端 CLI、Docker／開發鏡像源、瀏覽器近 60 天一級網域與書籤；嚴格遵守隱私隔離，絕不讀取網址路徑／搜尋詞／標題或任何 Token）**，並將使用者確認的規則透過 `--export-rules` 與 `--extra-direct-file` 安全注入。
   - 生成 Clash 配置**必須**呼叫 `./scripts/build_clash_profile.py`（使用內建 `clash-tun-cn-whitelist.yaml` 模板），嚴禁自行手寫殘缺 YAML 或擅自加上全域 `GEOIP,CN,DIRECT`。
   - 檢測／清理／卸載本地 Claude 殘留**必須**呼叫 `./scripts/claude_clean.sh`（先 `--audit` 展示清單，取得明確確認後才執行 `--clean --yes`）。
5. **嚴禁洩漏憑證 & 集中預先確認 `sudo`**：
   - 回覆使用者時**絕不回顯**節點密碼、UUID、Reality public-key／short-id、完整分享連結、瀏覽器網址路徑／標題或 Keychain／環境變數值。
   - 所有 `sudo` 指令於 **`⛔ CHECKPOINT 1` 一次完整列出並取得使用者預授權**；獲授權後 Stage 2（系統偽裝／休眠／可選卸載系統區 `Claude.app`）與 Stage 4（Santa `.pkg` 安裝）直接連續執行，不再中途反覆中斷詢問。
6. **獨立安裝包與非沙盒提醒**：
   - 禁止直接從舊開發機拷貝含 `Contents/Resources/tools/source-root` 的 `线路保护.app`，一律使用獨立分發版 DMG。
   - 若當前 AI 終端預設啟用受限沙盒，`audit_env.sh`、`claude_clean.sh`、`scutil`、`networksetup`、`santactl`、`download_deps.sh`、`chrome_antipoison.mjs` 與 `control.sock` 查詢需要完整本機與網路權限（非沙盒執行），不可將受沙盒阻擋的檢查視為通過。

---

## 🧠 通用多能力適配原則（不同 AI 代理自動走最省力路徑）

本 Skill 同時相容**具備桌面操作能力的 AI**與**純終端／IDE 型 AI**。執行至含介面點擊的步驟（Stage 2、3、5、6、7）時，AI 應依自身實際可用工具自動選用最高等級路徑，**不強迫有桌面控制能力的 AI 走繁瑣的除錯端口繞路**：

| 能力等級 | 適用 AI 類型 | 執行策略 |
|---|---|---|
| **Tier 1（桌面控制 / Computer Use / 本機瀏覽器直控）** | 具 macOS GUI 點擊控制、Accessibility 自動化或直接操作使用者主 Chrome 能力的 AI | **直接代點所有一般介面操作**（Clash Verge 匯入與開 TUN、本機 Chrome 改定位／Google／Meta、線路保護綁節點與點啟用）；**僅在遇到管理員密碼／Touch ID、未登入帳號、2FA 或 CAPTCHA 時暫停請使用者介入**。無須開啟 `9222` 遠端除錯端口。 |
| **Tier 2（終端 ＋ 本機 Chrome CDP 腳本）** | 無桌面滑鼠鍵盤權限，但可跑本機終端與 `Node.js v22+`（或 Chrome DevTools MCP）的 AI | 終端腳本全自動執行；**Stage 5** 呼叫 `./scripts/chrome_antipoison.mjs` 透過本機 Chrome 遠端除錯自動完成 Chrome／Google／Meta 全部防送中設定（僅請使用者開關一次除錯勾選）；其餘 macOS App 介面則自動彈窗引導點擊並即時驗收。 |
| **Tier 3（受限終端／無 Node.js v22+）** | 僅有基礎 Shell 工具且無法連通本機 Chrome 的 AI | 系統、Clash 配置生成、依賴下載與體檢仍由內建腳本全自動完成；GUI 與瀏覽器內選項則為使用者自動開啟對應設定頁並逐項驗收。 |

---

## 執行模式選擇

- **模式 A（標準全流程 — 預設）**：新機開荒或舊機全面改造，嚴格執行下方 **Stage 1 → Stage 8**。
- **模式 B（獨立模式：只清理／卸載本地 Claude 資訊）**：使用者僅要求清理／重置本地 Claude 帳號與裝置痕跡時，直接跳至文末「[獨立流程：本地 Claude 7 層殘留掃描與清理](#獨立流程本地-claude-7-層殘留掃描與清理)」。
- **模式 C（獨立模式：唯讀體檢）**：使用者僅要求檢查現況時，僅執行 `./scripts/audit_env.sh --check-ip` 與 `./scripts/claude_clean.sh --audit`，不修改任何設定。
- **模式 D（獨立模式：掃描本機軟體、開發鏡像與瀏覽器常用站點並產出分流建議）**：使用者想檢查目前電腦安裝了哪些軟體／常用網站需要補充直連規則時，執行 `/usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history`（僅統計高頻一級網域與次數，絕不讀路徑或標題）並依結果產出客製規則。

---

## 8 階段連續推進流程（模式 A — 嚴格順序、極簡 3 次斷點不碎停）

> **批次連續執行節奏總覽（AI 必須嚴格照此節奏連續衝刺，勿中途碎停）**：
> - **啟動掃描** → Stage 1 三重掃描（含 5 層分流掃描）→ **`⛔ CHECKPOINT 1`（唯一參數、分流與 `sudo` 總確認）**
> - **自動衝刺 Batch 1** → 生成 Clash YAML（含客製直連）→ Stage 2 系統偽裝＋關 IPv6＋可選清／卸載 Claude → Stage 3 下載安裝 Clash Verge → **`⛔ CHECKPOINT 2`（一次點完定位開關 ＋ Clash Verge 啟用）**
> - **自動衝刺 Batch 2** → 驗收 Stage 2+3 並自動對齊時區 → Stage 4 全自動裝 Chrome ＋ Santa `.pkg` ＋ RouteGuard → Stage 5 寫 Chrome 策略並完成 5 項防送中（Tier 1 不中斷直衝；Tier 2 僅停一次 **`⛔ CHECKPOINT 2.5`** 勾選除錯開關，跑完自動關口）→ **`⛔ CHECKPOINT 3`（完整版最後 1 次：一次點完 Santa 兩項授權 ＋ RouteGuard 啟用）**
> - **自動收官 Batch 3** → 驗收 Stage 6 `preflight.py` → 驗收 Stage 7 `control.sock` → Stage 8 `audit_env.sh --strict --check-ip` 總驗收交付！

### Stage 1：基線體檢 ＋ 5 層軟體／服務／瀏覽器分流掃描 ＋ 參數與 `sudo` 總確認 ＋ 生成配置

1. **先執行三重唯讀基線掃描**（不可跳過；`scan_split_routing.py --scan-browser-history` 同時涵蓋 5 層：已安裝軟體、LaunchAgents/Daemons、CloudStorage 與雲端 CLI、Docker／開發鏡像源、瀏覽器近 60 天一級網域與書籤，嚴格隱私隔離絕不讀路徑／標題）：
   ```zsh
   ./scripts/audit_env.sh --mode full
   ./scripts/claude_clean.sh --audit
   /usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history
   ```
   *(若瀏覽器紀錄受 macOS TCC 限制無法讀取，腳本會優雅降級並提示，不阻斷流程。)*
2. **⛔ CHECKPOINT 1（全流程唯一參數與提權總確認 — 未收到回覆嚴禁修改系統！）**：
   向使用者回報三重掃描摘要（衝突代理、舊 Claude 殘留、5 層分流掃描結果），並用以下清單一次問齊：
   - **① 前置節點 ＋ 落地節點**：若尚未提供，請貼上分享連結（`vless://` / `ss://` / `trojan://` / `vmess://` / `hy2://` / `socks5://` / `http://`）或 Clash YAML 片段。（若僅有單節點，明確告知不相容 RouteGuard。）
   - **② 衝突代理處置**（僅在偵測到 FlClash 等軟體時必問）：確認將**停用並退出舊代理**，按標準安裝改用 **Clash Verge Rev**。
   - **③ 舊 Claude 殘留清理與卸載**（僅在偵測到殘留或已安裝 Claude App/CLI 時必問；全新機 0 殘留則註明自動跳過）：
     - **A. 只清空帳號與裝置痕跡（保留 App 主程式）**：`--clean --yes --keep-skills`（可加 `--wipe-all` / `--keep-switch`）
     - **B. 清空全部痕跡 ＋ 徹底卸載 Claude App 與 CLI 本體**：`--clean --yes --uninstall-apps`（連同 `Claude.app`、`Claude Switch.app`、原生／Homebrew／npm／pnpm／bun 版 `claude` CLI 一併卸載）
     - **C. 暫不清理**
   - **④ 目標時區與防護等級**：確認目標時區（預設 `America/Los_Angeles`，Stage 3 會自動核對落地 IP 時區）與防護等級（預設**完整版**：含 Santa ＋ 線路保護；可改選**基礎版**）。
   - **⑤ 可選開關**（回覆「全部默認」即可）：Apple 服務直連（預設開）、停用系統休眠 `disablesleep 1`（預設開）、遠端控制 UU/ToDesk/向日葵直連（預設開；未偵測到 Docker/OrbStack 時建議 `--no-docker-direct`）。
   - **⑥ 5 層本機分流建議確認**（依 `scan_split_routing.py` 結果動態呈現；全新機無額外項則註明沿用標準 864 條白名單）：
     - 列出 **`[2]` 國內軟體與開發／Docker 鏡像源**、**`[5]` 本機常駐服務／雲盤／雲端 CLI**、**`[8]` 瀏覽器近 60 天高頻國內網域**與 **`[3]` 權衡項**（如 Steam／CrossOver），並協助檢視 **`[7]` 其他第三方軟體**與 **`[8]` 高頻未分類網域**有無漏網的國內小眾 App／公司內網入口；同時標註海外／AI 軟體將維持走 `PROXY` 絕不直連。
     - 請確認：**全部採用建議直連**、**指定增刪項目**，或**只用標準白名單**。
   - **⑦ 全流程 `sudo` 預先授權**：一次列出後續會用到的管理員指令（Stage 2 鎖時區／語系／休眠／可選移除 `/Applications/Claude.app` ＋ Stage 4 `sudo installer -pkg santa-latest.pkg -target /`），確認後後續自動執行不再中途反覆打斷。
3. **收到回覆後，立刻啟動「自動衝刺 Batch 1」（依序自動執行以下步驟直到 `⛔ CHECKPOINT 2`，中間不要停頓！）**：
   ```zsh
   # 若使用者確認加入 5 層掃描出的分流建議（可依選擇調整 --include）
   /usr/bin/python3 ./scripts/scan_split_routing.py \
     --scan-browser-history \
     --export-rules /tmp/extra-direct-rules.txt \
     --include recommended,browser_cn

   # 生成雙跳配置（依使用者選擇附加 --extra-direct-file / --no-apple-direct / --no-docker-direct / --no-remote-direct）
   /usr/bin/python3 ./scripts/build_clash_profile.py \
     --front "<前置連結或暫存檔路徑>" \
     --landing "<落地連結或暫存檔路徑>" \
     --extra-direct-file /tmp/extra-direct-rules.txt \
     --output "$HOME/Downloads/us-tun-profile.yaml"
   rm -f /tmp/extra-direct-rules.txt
   ```
   - 若使用者有額外補充小眾國內軟體或網域，可附加 `--extra-direct "<規則>"`（嚴拒全域 `GEOIP,CN,DIRECT`）。
   - 若使用者貼上多行 YAML 片段，先寫入權限 `600` 的暫存檔再傳入，生成完立即刪除暫存檔。
4. **Stage 1 驗收門檻（全部 `PASS` 立即無縫進入 Stage 2，不要停下來問「要不要繼續」！）**：
   - [ ] 已執行 `scan_split_routing.py --scan-browser-history` 並向使用者呈現 5 層掃描摘要
   - [ ] 已收到使用者對 `CHECKPOINT 1` 全部確認項（含 `sudo` 預授權與分流確認）的回覆
   - [ ] `build_clash_profile.py` 退出碼為 `0`；完整版須滿足 `routeguardCompatible: true`（不合規才停下更換節點）
   - [ ] `~/Downloads/us-tun-profile.yaml` 已生成（權限 `600`）且已安全注入使用者確認之自訂直連規則（若有）

---

### Stage 2：觸發 Xcode CLT ＋ 系統偽裝 ＋ 全網卡關 IPv6 ＋（可選）清空舊 Claude

> **為何排在 Clash 之前**：`xcode-select --install` 走 Apple CDN 不需代理但最耗時；在打通美國家寬前先完成系統偽裝、禁 IPv6 與清掉舊 Claude 憑證，可確保上線第一秒即零裸奔、零舊號關聯。

1. **安裝 Xcode 命令行工具**（若 Stage 1 顯示未安裝）：
   ```zsh
   xcode-select --install
   ```
   等待使用者點完安裝，確認 `xcode-select -p` 返回 `0`。
2. **鎖定時區、語系與系統隱私**（先向使用者確認 `sudo` 權限；將 `<TARGET_TZ>` 換為 Stage 1 確認值）：
   ```zsh
   sudo defaults write /Library/Preferences/com.apple.timezone.auto Active -bool false
   sudo systemsetup -settimezone "<TARGET_TZ>"

   defaults write -g AppleLocale -string "en_US"
   defaults write -g AppleLanguages -array "en-US" "zh-Hant-US"
   sudo defaults write /Library/Preferences/.GlobalPreferences Country -string "US"

   defaults write com.apple.assistant.support "Assistant Enabled" -bool false
   defaults write com.apple.AdLib allowApplePersonalizedAdvertising -bool false
   sudo defaults write "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory" AutoSubmit -bool false
   ```
   若使用者選擇停用系統休眠：
   ```zsh
   sudo pmset -a disablesleep 1
   ```
3. **關閉所有網路介面的 IPv6 與系統代理，並清理國內靜態 DNS**：
   ```zsh
   networksetup -listallnetworkservices | tail -n +2 | while IFS= read -r svc; do
     [[ -z "$svc" || "$svc" == \** ]] && continue
     networksetup -setv6off "$svc"
     networksetup -setwebproxystate "$svc" off
     networksetup -setsecurewebproxystate "$svc" off
     networksetup -setsocksfirewallproxystate "$svc" off
     networksetup -setautoproxystate "$svc" off
   done
   networksetup -setdnsservers "Wi-Fi" Empty
   ```
4. **（若 Stage 1 選擇清理／卸載舊 Claude）執行本地 6 層清空（與可選徹底卸載）並驗證歸零**：
   - 先確認所有 Claude / Claude Switch / `claude` 進程皆已完全退出，再依 Stage 1 選擇執行：
     ```zsh
     # 選項 A：只清空帳號與裝置痕跡（保留 Claude.app 主程式與自訂 skills）
     ./scripts/claude_clean.sh --clean --yes --keep-skills

     # 選項 B：清空全部痕跡 ＋ 徹底卸載 Claude.app / Claude Switch.app / 全部 claude CLI（含 brew/npm/pnpm/bun）
     ./scripts/claude_clean.sh --clean --yes --uninstall-apps
     # （若連 ~/.claude/skills 與 CLAUDE.md 也不要保留，追加 --wipe-all）
     ```
   - 若 `/Applications/Claude.app` 因權限需 `sudo rm -rf`，腳本會列出精確指令，由 AI 先確認後再提權移除。
   - 若腳本在 `[6]` 報出 Shell 設定檔（如 `~/.zshrc`）寫死了舊 `ANTHROPIC_API_KEY`／`CLAUDE_CODE_OAUTH_TOKEN`，明確提示使用者移除對應行並重開終端。
5. **自動無縫推進至 Stage 3 下載安裝 Clash Verge，再於「⛔ CHECKPOINT 2」一次讓使用者點完定位與 Clash 啟用**（不要在此單獨停下來浪費一輪對話！先接著跑完 Stage 3 步驟 1–2 下載安裝 Clash Verge Rev，再一併彈出定位視窗與 Clash Verge）：
   ```zsh
   open "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
   ```
   *(若尚未安裝 Xcode CLT，於 `CHECKPOINT 2` 一併請使用者點完安裝。)*
6. **Stage 2 驗收門檻（於 `CHECKPOINT 2` 使用者回覆後，與 Stage 3 一併實測驗收）**：
   - [ ] `xcode-select -p` 返回 `0`
   - [ ] `swift -e 'import CoreLocation; print(CLLocationManager.locationServicesEnabled())'` 輸出 `false`
   - [ ] `readlink /etc/localtime` 指向 `<TARGET_TZ>` 且 `defaults read /Library/Preferences/com.apple.timezone.auto Active` 為 `0`
   - [ ] `scutil --nwi` 顯示 `No IPv6 states found` 且 `scutil --proxy` 全部代理為 `0`
   - [ ] *(若有清理舊 Claude)* `claude_clean.sh --audit --strict`（若選徹底卸載則加 `--uninstall-apps`）退出碼為 `0`（歸零）

---

### Stage 3：清理舊代理衝突 ＋ 下載安裝 Clash Verge Rev ＋ 打通 TUN

> **為何 Clash 必須先裝**：打通代理後，Stage 4 下載 Chrome、Santa、RouteGuard 及目標 App 全部走高速代理，不再卡牆。

1. **停用衝突代理軟體（若 Stage 1 偵測到 FlClash / Clash Party / ClashX 等）**：
   - 請使用者先在舊代理 App 內關閉「開機自啟」與「TUN 模式」並完全退出（`Cmd+Q`）。
   - 驗證衝突代理進程已完全結束，且沒有其他軟體佔用 `198.18.0.1`。
2. **強制下載並安裝 Clash Verge Rev**（不可因其他代理存在而跳過）：
   ```zsh
   ./scripts/download_deps.sh clash
   ```
   *(若直連與自動鏡像皆逾時，請改用 `--mirror <前綴>` 或請使用者提供本地 DMG 跑 `--local-dmg <路徑>`。)*
3. **⛔ CHECKPOINT 2（合併 Stage 2 定位 ＋ Stage 3 Clash Verge 一次點完；`🤖 Tier 1 可代點 Clash Verge 介面，僅遇密碼／定位總開關交由使用者`）**：
   ```zsh
   open -a "Clash Verge"
   ```
   向使用者回報 Stage 1–2 自動執行摘要，並請一次點完以下動作後回覆「好了」：
   - **系統定位**（已彈出視窗）：關閉 **「定位服務」總開關**（若剛觸發 `xcode-select --install` 一併點完）。
   - **衝突代理**（若有）：退出舊 FlClash / Clash Party / ClashX 並關閉其開機自啟與 TUN。
   - **Clash Verge 啟用**：匯入 `~/Downloads/us-tun-profile.yaml` 並設為啟用 → 開啟 **服務模式（Service Mode）** ＋ **TUN 模式（TUN Mode）**；**關閉**系統代理（System Proxy）、外部控制器（`enable_external_controller`）以及全域與單一配置的覆寫 DNS（`enable_dns_settings` / `profile_dns_settings`）；開啟開機自啟、靜默啟動、切節點自動斷舊連線（`auto_close_connection`）→ 確認 `PROXY` 組預設已選中 `落地节点`（同組亦顯示 `前置节点` 供查看與測速）。
4. **收到回覆後，立刻啟動「自動衝刺 Batch 2」（依序驗收 Stage 2+3 → 自動清暫存 YAML → 連續跑完 Stage 4 與 Stage 5，中間絕不碎停！）**：
   - 先同時驗證 Stage 2 + Stage 3 全部門檻；若 `ipinfo.io` 時區與系統時區不一致，直接以已授權的 `sudo systemsetup -settimezone` 自動對齊！
   - 驗證通過後自動刪除含密碼的暫存檔 `~/Downloads/us-tun-profile.yaml`，並**立刻直接進入 Stage 4**（不要停下來問「要不要進 Stage 4」）。
5. **Stage 3 驗收門檻（全過立刻自動進入 Stage 4）**：
   - [ ] `/Applications/Clash Verge.app` 存在且無任何衝突代理進程運行中
   - [ ] `/var/run/clash-verge-service/users/$(id -u)/verge-mihomo.sock` 存在、且 `ifconfig -a` 有 `198.18.0.1` 的 `utun` 介面
   - [ ] `clash-verge.yaml` 通過全部安全不變量檢查（`ipv6: false`、`allow-lan: false`、`find-process-mode: always`、`fake-ip` + `dns-hijack`、`IP-CIDR6,::/0,REJECT`、`NETWORK,udp,REJECT`、無全域 `GEOIP,CN,DIRECT`）
   - [ ] 實測 `curl -fsS --max-time 8 https://ipinfo.io/json` 公網出口為預期落地 IP；若 `ipinfo` 時區與系統時區不一致，**立即回到 Stage 2 對齊系統時區**！

---

### Stage 4：透過已打通的代理，批量下載安裝其餘必裝軟體

1. **基礎版**（僅安裝 Google Chrome）：
   ```zsh
   ./scripts/download_deps.sh chrome
   ```
2. **完整版**（一口氣下載安裝 Chrome + Santa + 獨立可攜版 RouteGuard）：
   ```zsh
   ./scripts/download_deps.sh post-proxy
   ```
   - 若使用者已自備 `RouteGuard-*-arm64.dmg`，改對 `routeguard` 執行 `./scripts/download_deps.sh routeguard --local-dmg <路徑>`。
   - **自動安裝 Santa `.pkg`（已在 `CHECKPOINT 1` 取得 `sudo` 預授權，此處直接連續執行不中斷！）**：
     ```zsh
     sudo installer -pkg "$HOME/Downloads/santa-latest.pkg" -target /
     ```
     *(若使用者在 `CHECKPOINT 1` 未預先授權 `sudo`，才於此詢問一次。)*
3. **Stage 4 驗收門檻（全過立刻自動進入 Stage 5，不要停下來問「要不要繼續」！）**：
   - [ ] `/Applications/Google Chrome.app` 存在
   - [ ] *(完整版)* `/Applications/Santa.app` 存在
   - [ ] *(完整版)* `/Applications/线路保护.app` 存在、簽名校驗通過、且**不存在** `Contents/Resources/tools/source-root`

---

### Stage 5：瀏覽器防洩漏 ＋ 防家寬 IP 送中加固（Chrome / Google / Meta 全自動流程）

1. **寫入 Chrome 系統層防洩漏策略**：
   ```zsh
   # 封鎖 WebRTC 非代理 UDP（防洩漏真實本地／公網 IP — 非 MDM Mac 亦直接生效為 Recommended）
   defaults write com.google.Chrome WebRtcIPHandling -string "disable_non_proxied_udp"

   # 關閉 Chrome 內建 DoH（強制 DNS 走系統與 Clash TUN 劫持 — 非 MDM Mac 亦直接生效為 Recommended）
   defaults write com.google.Chrome DnsOverHttpsMode -string "off"

   # 寫入定位策略鍵作為基線備份（注意：無 MDM Profile 時新版 macOS Chrome 會忽略未強制管理的定位策略，
   # 因此「步驟 2」透過本機 Chrome CDP 修改 chrome://settings/content/location 為真正生效的關鍵！）
   defaults write com.google.Chrome DefaultGeolocationSetting -int 2
   defaults write com.google.Chrome GeolocationBlockedForUrls -array \
     -string "[*.]google.com" \
     -string "[*.]google.com.hk" \
     -string "[*.]google.cn" \
     -string "[*.]youtube.com" \
     -string "[*.]googleapis.com" \
     -string "[*.]facebook.com" \
     -string "[*.]instagram.com" \
     -string "[*.]threads.net" \
     -string "[*.]threads.com" \
     -string "[*.]whatsapp.com" \
     -string "[*.]meta.com" \
     -string "[*.]claude.ai" \
     -string "[*.]anthropic.com"
   killall cfprefsd 2>/dev/null || true
   ```

2. **本機主 Chrome 防送中 5 項實作目標（依 AI 能力自動擇一執行，不重複操作）**：

   **目標清單（所有路徑都必須達成這 5 項，並操作使用者日常登入帳號的主 Google Chrome，非測試分身）**：
   1. **`chrome://policy`**：點擊 **Reload policies**，確認 `WebRtcIPHandling = disable_non_proxied_udp` 與 `DnsOverHttpsMode = off` 生效。
   2. **`chrome://settings/content/location`**：將預設位置權限改為 **「Don't allow sites to see your location（不允許網站查看你的位置）」**，並刪除所有「允許查看位置」的舊網站例外（*關鍵：非 MDM Mac 上系統 `defaults` 的定位策略會被 Chrome 忽略，此步驟才是真正封鎖定位*）。
   3. **Google 搜尋地區（`https://www.google.com/preferences` → Other settings → Language & region → Results region）**：鎖定為 **United States（美國）** 並點確認儲存。
   4. **Google 活動與定位控制（`https://myactivity.google.com/activitycontrols` 與 `?settings=location`）**：關閉 **Web & App Activity（網路和應用程式活動）**（選僅暫停、不刪舊資料）與 **Search Services Personalization（搜尋服務個人化，含概略位置）**，並確認 **Timeline（時間軸／位置記錄）** 為關閉狀態。（若登入多個 Google 帳號，對 `authuser=1` 等同步檢查。）
   5. **Meta 帳號管理中心（`https://accountscenter.facebook.com/info_and_permissions` 與 `https://accountscenter.instagram.com/info_and_permissions`）**：
      - 若已登入：進入 **「來自其他商企的動態（Activity from other businesses）」**（舊版為「Meta 技術之外的動態」），切換為 **「不允許我們使用此動態向你展示相關內容（Don't allow us to use this activity to show you relevant content）」** 並點確認後重新載入驗證生效。
      - 若**未登入**、需要 2FA／密碼或觸發 **reCAPTCHA 安全驗證**：**嚴禁輸入密碼或繞過驗證**，保留登入分頁並明確提醒使用者手動登入後再接續完成（若電腦網頁端不使用 FB/IG 亦可略過）。

   **依 AI 能力自動選擇執行方式**：
   - **🚀 路徑 A — Tier 1（AI 具備桌面 GUI 控制 / Computer Use 或已連通使用者主 Chrome 工具）**：
     - **無須開啟 `chrome://inspect/#remote-debugging` 與 `9222` 端口**，直接在主 Chrome 開新分頁（不關使用者既有分頁）依序完成上述 5 項並回報實測結果；遇到帳號未登入、2FA 或 CAPTCHA 時停下提醒使用者登入後再繼續。
   - **⚙️ 路徑 B — Tier 2（無桌面 GUI 控制，有本機終端 ＋ Node.js v22+，呼叫內建 CDP 腳本）**：
     - **⛔ CHECKPOINT 2.5（僅 Tier 2 需要：開啟本機主 Chrome 遠端除錯開關，等待使用者勾選）**：
       ```zsh
       node ./scripts/chrome_antipoison.mjs --open-debug
       ```
       請使用者在切換到前景的主 Chrome 分頁勾選 **「Allow remote debugging for this browser instance（允許對此瀏覽器執行個體進行遠端偵錯）」** 並回覆「已開啟」。
     - 收到回覆後執行全自動加固（若有多個 Google 帳號可補跑 `--authuser 1`；若 Meta 補登入後可單跑 `--apply --only-meta`）：
       ```zsh
       node ./scripts/chrome_antipoison.mjs --apply --keep-login-tabs
       ```
       *(若 Chrome 跳出「Allow remote debugging」短期授權提示，腳本會等待最多 60 秒讓使用者點允許。)*
     - **自動安全收尾**：當 `--apply` 全部項目皆已完成且沒有待登入帳號時，腳本會**自動嘗試取消勾選 `chrome://inspect/#remote-debugging` 並實測驗證 `127.0.0.1:9222` 已關閉**（同時關閉臨時分頁），隨後**立刻無縫推進至 Stage 6+7 的 `⛔ CHECKPOINT 3`（不中途停頓！）**。若遇 Chrome 安全機制禁止透過遠端除錯自關端口，腳本會將該分頁切至前景並於 `CHECKPOINT 3` 一併提醒取消勾選。
   - **📝 路徑 C — Tier 3（無桌面控制且無 Node.js v22+）**：
     - 列出上述 5 個網址並交由使用者逐項手動完成後回覆確認。

3. **手動備援與日常防送中補充提醒**：
   - **舊 Claude 瀏覽器 OAuth 痕跡清理**：若在 Stage 2 清過舊 Claude，請一併清除 Chrome 中 `claude.ai`、`anthropic.com`、`console.anthropic.com`、`platform.claude.com` 的 Cookie 與站點資料（**最佳實踐：建立全新獨立的 Chrome Profile 專供美區帳號與 OAuth 登入**）。
   - **帳號與設備紀律**：避免將綁有 `+86` 手機號或中國區付款資料的舊 Google 帳號長期重度綁定於美區家寬 IP；這顆家寬只給已關定位的電腦使用，國內 App 已由 Clash 白名單強制直連不走家寬。

4. **Stage 5 驗收門檻（全過才准進下一階段）**：
   - [ ] `defaults read com.google.Chrome` 確認 `WebRtcIPHandling = "disable_non_proxied_udp"`、`DnsOverHttpsMode = off`、`DefaultGeolocationSetting = 2`
   - [ ] 上述 5 項瀏覽器／帳號防送中目標全數確認完成（Chrome 位置已全域封鎖、Google 搜尋地區為 `United States`、Google 活動與時間軸已關、Facebook / Instagram 已關閉站外動態或已明確提醒未登入狀態）
   - [ ] *(若走了路徑 B)* 已提醒使用者關閉 `chrome://inspect/#remote-debugging` 遠端除錯開關
   - *(若選擇**基礎版**，直接跳至 **Stage 8** 並加 `--mode basic --strict` 驗收！)*

---

### Stage 6 & Stage 7：（完整版）合併一次完成 Santa 系統授權 ＋ 啟用「線路保護（RouteGuard）」

1. **⛔ CHECKPOINT 3（全流程最後 1 次人工操作 — 合併 Stage 6 Santa 授權 ＋ Stage 7 線路保護啟用，不拆成兩次停頓！）**：
   一次為使用者開啟 Santa 授權設定與「线路保护」App：
   ```zsh
   # 1. 開啟 Santa 端點安全系統擴展（登入項目與延伸功能 → 端點安全延伸功能 → 開啟 Santa）
   open "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"

   # 2. 開啟 Santa 完全磁碟取用權限（找到 Santa 開啟開關）
   open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"

   # 3. （可選，若啟用閒置自動退出）開啟线路保护「輸入監控」
   open "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"

   # 4. 同時開啟「线路保护」App
   open -a "线路保护"
   ```
   *(若首次開啟「线路保护」出現未公證提示，請至「系統設定 → 隱私權與安全性」最底部點擊「仍要打開」一次；若要保護 `Claude.app`、`Claude Switch.app`、`claude` CLI 等應用，請趁點啟用前一併確認已安裝完成。)*
   請使用者一次點完下列動作後回覆「已顯示保護中」（`🤖 Tier 1 有桌面控制能力可代點節點綁定、勾選目標與「檢查並啟用」，僅 Touch ID / 密碼交由使用者`）：
   - **Santa 授權**：開啟「Santa 端點安全系統擴展」與「完全磁碟取用權限」。
   - **安裝後台保護服務**：在「线路保护 → 環境準備」點擊 **「安裝後台保護服務」** 並輸入管理員密碼。
   - **綁定雙跳線路**：選定 **前置节点 → 落地节点** → 點 **「檢查配置」** → 核對實測公網 IPv4 正確後儲存。
   - **勾選受保護目標**：勾選要保護的 App／CLI（**切勿**勾選用於自檢的 Google Chrome）。
   - **啟用保護**：點 **「檢查並啟用」**，等待 PF 物理鎖、5 項直連探針、Santa 攔截與無頭 Chrome 自檢全過。
2. **收到回覆後，立刻啟動「自動收官 Batch 3」（連續驗收 Stage 6 → Stage 7 → Stage 8，一氣呵成交付！）**：
   ```zsh
   /usr/bin/python3 "/Applications/线路保护.app/Contents/Resources/tools/preflight.py" --json
   ```
3. **Stage 6 & Stage 7 驗收門檻（全部 `PASS` 立刻無縫執行 Stage 8！）**：
   - [ ] `preflight.py --json` 中 `xcode_clt`、`clash_tun`、`santa_ext`、`santa_fda`、`chrome` 共 5 項全部 `passed: true`，且 **`clash_tun.detail` 必須確認是 Clash Verge（`"运行中"`）**，絕不可是 `"FlClash 运行中"` 等其他客戶端 fallback！
   - [ ] 查詢 `/var/run/local.routeguard/control.sock` 確認 `phase == "GUARDED"` 且 `failedChecks` 為空。

---

### Stage 8：全機最終嚴格驗收與交付備忘

1. 執行嚴格模式唯讀驗收腳本（**退出碼必須為 `0` 且 `FAIL=0` 才算完成**；若本次執行過舊 Claude 清理且尚未登入新號，請一併加上 `--check-claude-clean`）：
   ```zsh
   # 完整版（含 Santa + RouteGuard）
   ./scripts/audit_env.sh --mode full --strict --expected-tz "<TARGET_TZ>" --check-ip

   # 基礎版（不含 Santa + RouteGuard）
   ./scripts/audit_env.sh --mode basic --strict --expected-tz "<TARGET_TZ>" --check-ip
   ```
2. 向使用者輸出最終驗收報告，並附上 3 項交付備忘：
   - **瀏覽器手動複核 4 項外測**（連結見 [references/troubleshooting.md](./references/troubleshooting.md)）：出口 IP/時區、DNS Leak、WebRTC、IPv6（另確認 `chrome://policy` 的 `WebRtcIPHandling` / `DnsOverHttpsMode` 生效，且 `chrome://settings/content/location` 維持「不允許網站查看你的位置」）。
   - **緊急斷網離線恢復指令**：
     ```zsh
     "/Applications/线路保护.app/Contents/Resources/tools/emergency_recover.command"
     ```
   - **日常維護提醒**：之後若要修改 Clash 配置，請先在「线路保护」中**暫停**，改完再重新啟用；若插上新的 USB 網卡或 iPhone 熱點線，記得補跑 `networksetup -setv6off "<新網卡名稱>"`。

---

## 獨立流程：本地 Claude 7 層殘留掃描與清理（模式 B）

當使用者只需在現有 Mac 上**徹底清除本地 Claude Desktop ＋ Claude Code CLI 的帳號憑證、鑰匙圈與裝置 ID**（例如換號或清理舊環境），按以下 4 步執行：

1. **唯讀掃描**：
   ```zsh
   ./scripts/claude_clean.sh --audit
   ```
2. **⛔ HARD STOP（展示掃描到的全部殘留清單並確認選項）**：
   - 若偵測到 `Claude` / `claude` / `Claude Switch` 進程正在運行，請使用者先完全退出（`Cmd+Q` 與關閉終端）。
   - 若偵測到線路保護處於 `GUARDED`，請使用者先在「线路保护」暫停保護。
   - 確認清理層級與保留選項：
     - **只清空帳號與裝置痕跡（保留 App）**：`--clean --yes --keep-skills`（可改 `--wipe-all` / `--keep-switch`）
     - **清空痕跡 ＋ 徹底卸載 App 與 CLI 本體**：`--clean --yes --uninstall-apps`（連同 `Claude.app`、`Claude Switch.app` 與原生／Homebrew／npm／pnpm／bun 版 `claude` CLI 一併卸載，可追加 `--wipe-all` 連自訂 skills 也清）
3. **執行安全清理／卸載與自動歸零複檢**：
   ```zsh
   # 清空痕跡（保留 App）
   ./scripts/claude_clean.sh --clean --yes --keep-skills

   # 或：清空痕跡 ＋ 徹底卸載全部 Claude App 與 CLI
   ./scripts/claude_clean.sh --clean --yes --uninstall-apps
   ```
   *(若系統目錄 `/Applications/Claude.app` 需管理員權限，腳本會印出 `sudo rm -rf` 指令供確認後執行。)*
4. **補齊最後一層（瀏覽器 OAuth ＋ Shell 環境變數）**：
   - 若腳本提示 `~/.zshrc` 等檔案中寫死了 `ANTHROPIC_API_KEY`／`CLAUDE_CODE_OAUTH_TOKEN`，請使用者刪除對應行並重開終端。
   - **務必提醒使用者清理預設瀏覽器**中 `claude.ai`、`anthropic.com`、`console.anthropic.com`、`platform.claude.com` 的全部 Cookie 與站點資料（或換全新 Chrome Profile 登入新號），避免 OAuth 跳轉時自動關聯回舊帳號。
