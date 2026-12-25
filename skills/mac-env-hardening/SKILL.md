---
name: mac-env-hardening
description: >-
  End-to-end guided setup and modular toolkit for hardening an Apple Silicon macOS
  machine: region/timezone lock, Location Services disablement, full-interface IPv6
  blocking, optional 7-layer local Claude Desktop/CLI credential wipe & app uninstall,
  5-layer local app/service/dev-mirror/browser split-routing scan with safe Clash rule
  injection, three-lane Clash Verge Rev TUN mode (US residential PROXY + mandatory
  regular airport high-traffic offload group + 864+ strict China whitelist rules with
  anti-leak DoH DNS), automated Chrome/Google/Meta anti-GeoIP-poisoning (防送中),
  and Santa + RouteGuard (线路保护) kill switch. Use when configuring a new Mac proxy environment, preventing residential IP GeoIP poisoning (防送中), scanning
  installed apps/services/browser domains for Clash split-routing, wiping/uninstalling
  local Claude traces, or auditing a Mac for IP/DNS/IPv6/WebRTC/location leaks.
---

# mac-env-hardening（macOS 防洩漏、三軌分流代理、防送中與 Claude 清理總控）

> **腳本與文件資源（一律使用相對路徑呼叫內建腳本）**
> - 全機體檢／驗收：[scripts/audit_env.sh](./scripts/audit_env.sh)
> - 3 維度全量分流掃描（靜態／歷史／實況）：[scripts/scan_split_routing.py](./scripts/scan_split_routing.py)
> - 節點解析與配置生成：[scripts/build_clash_profile.py](./scripts/build_clash_profile.py)
> - 系統偽裝與 Chrome 策略封裝：[scripts/harden_system.sh](./scripts/harden_system.sh)
> - 本地 Claude 6 層清空與卸載：[scripts/claude_clean.sh](./scripts/claude_clean.sh)
> - 本機 Chrome/Google/Meta 防送中 CDP：[scripts/chrome_antipoison.mjs](./scripts/chrome_antipoison.mjs)
> - 分階段依賴下載安裝：[scripts/download_deps.sh](./scripts/download_deps.sh)
> - 單組 TUN + 864 條白名單模板：[resources/clash-tun-cn-whitelist.yaml](./resources/clash-tun-cn-whitelist.yaml)
> - 詳細介面操作與獨立模式手冊：[references/stage-playbooks.md](./references/stage-playbooks.md)
> - 異常排查與緊急恢復：[references/troubleshooting.md](./references/troubleshooting.md)

---

## 0. 意圖直達路由 ＋ 模糊喚醒選單

- **明確意圖 → 直接跳轉執行，不要多問選單**：
  - 配置新機／改造全套環境、或提供前置＋落地節點 → **模式 A（下方 Stage 1 → Stage 8）**
  - 只清／重置／卸載本地 Claude → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 B**
  - 只檢查現況／唯讀體檢 → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 C**
  - 只掃描本機軟體／服務／瀏覽器補分流建議 → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 D**
  - 只跑 Chrome / Google / Meta 防家寬 IP 送中 → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 E**
- **寬泛喚醒**（使用者僅說「執行 `mac-env-hardening`」「幫我處理這台電腦」等未指明任務）→ **先展示 5 選 1 選單**（若當前 AI 環境具備原生選擇題工具如 `ask_question` / `AskUserQuestion`，優先使用卡片並把第 1 項標為推薦；否則輸出編號清單）：
  1. **全流程配置（模式 A · Stage 1 → 8）** *(推薦 — 新機開荒或舊機完整加固)*
  2. **僅防家寬 IP 送中（模式 E）** *(Chrome 真封鎖定位 ＋ Google ＋ Meta 自動加固)*
  3. **僅 5 層本機分流掃描（模式 D）** *(掃描已安裝軟體／常駐服務／開發鏡像／瀏覽器高頻站點)*
  4. **僅清空／卸載本地 Claude（模式 B）** *(6 層憑證與裝置 ID 歸零，可選徹底卸載 App/CLI)*
  5. **僅全機唯讀體檢（模式 C）** *(零修改檢查 IP/DNS/IPv6/WebRTC/定位/衝突代理/Claude 殘留)*

---

## ⚠️ 5 條不可違反紅線（Hard Contract — 違反即任務失敗）

1. **禁止替代核心代理軟體**：標準代理為 **`Clash Verge Rev`**（`/Applications/Clash Verge.app`）。即使已安裝 `FlClash`、`Clash Party`、`ClashX` 等，未經使用者明確書面指示保留舊代理，嚴禁跳過安裝或以其頂替。
2. **連續推進鐵律（禁止無故碎停）**：全流程僅設 **3 個合併斷點（`⛔ CHECKPOINT 1 / 2 / 3`；無桌面控制之 Tier 2 另含 1 次 `CHECKPOINT 2.5`）**。只要上一階段實測驗收 `PASS`，**必須在同一回合立刻無縫執行下一階段所有自動步驟，嚴禁停下問「要不要繼續進 Stage X？」**；僅在抵達 `CHECKPOINT`、驗收 `FAIL`、或網頁遇登入／2FA／CAPTCHA 時才停下。
3. **強制使用內建 7 支腳本（禁止手抄長命令與跳過 5 層掃描）**：
   - Stage 1 必跑 `scan_split_routing.py --scan-browser-history`（3 維度全量免 root 掃描：靜態軟體／常駐服務／雲盤與 CLI／開發鏡像 ＋ 歷史 `HTTPStorages` 連網套件／網路 CLI／舊代理自訂直連／瀏覽器近 60 天一級網域 ＋ 即時 `lsof` 外連與 Clash UNIX Socket 連線審計；嚴格隱私隔離絕不讀密碼／Cookie／路徑／標題），**且必須向使用者取得普通機場訂閱連結與省流分類**，以 `build_clash_profile.py --sub-url ... --extra-direct-file ...` 生成三軌配置（嚴拒 `GEOIP,CN,DIRECT`，嚴禁將核心 AI／Google 帳號分流至機場；僅在使用者明確書面表示「不用普通機場」時才允許 `--allow-single-group`）。
   - Stage 2／Stage 5 系統與 Chrome 策略必跑 `harden_system.sh`；清 Claude 必跑 `claude_clean.sh`；禁裝含 `source-root` 的開發版 `线路保护.app`。
4. **通用多能力適配（Tier 1 / 2 / 3，詳見 [stage-playbooks.md](./references/stage-playbooks.md)）**：具桌面控制能力的 AI（Tier 1）直接代點一般 App 與主 Chrome 介面、免開 `9222`；無桌面控制（Tier 2）走 `chrome_antipoison.mjs`；遇密碼／Touch ID／未登入／2FA／CAPTCHA 一律停手交由使用者。
5. **斷點續跑、憑證保護與集中 `sudo`**：中途恢復時先跑 `audit_env.sh`，已 `PASS` 階段自動跳過從首個未過階續跑；絕不回顯密碼／UUID／Token／網址路徑與標題；所有 `sudo` 於 `CHECKPOINT 1` 以 `harden_system.sh --dry-run` 一次預先授權，後續自動執行不再反覆打斷；終端受沙盒限制時須以完整權限執行實測。

---

## 模式 A：8 階段連續推進流程（嚴格順序 · 3 次批次斷點）

> **衝刺節奏**：`Stage 1 三重掃描` → **`⛔ CHECKPOINT 1`** → *Batch 1（生配置＋Stage 2＋裝 Clash）* → **`⛔ CHECKPOINT 2`** → *Batch 2（驗收 2+3＋對齊時區＋Stage 4＋Stage 5 防送中）* → **`⛔ CHECKPOINT 3`** → *Batch 3（驗收 6+7＋Stage 8 `--strict` 交付）*

### Stage 1：三重掃描（含 5 層分流）＋ 總確認 ＋ 生成配置
1. **立刻執行三重唯讀掃描**（同步用 `--dry-run` 預覽本次 `sudo` 清單）：
   ```zsh
   ./scripts/audit_env.sh --mode full
   ./scripts/claude_clean.sh --audit
   /usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history
   ./scripts/harden_system.sh --all --tz America/Los_Angeles --dry-run
   ```
2. **⛔ CHECKPOINT 1（全流程唯一參數、5 層分流與 `sudo` 總確認）**：
   回報掃描摘要（衝突代理、舊 Claude 殘留、5 層軟體／常駐服務／雲盤與 CLI／開發鏡像／瀏覽器高頻站點結果），一次確認（未收到回覆不修改系統；已有選擇題工具優先用卡片）：
   - **① 前置 ＋ 落地節點**（分享連結或 YAML；單節點須明告不相容 RouteGuard）
   - **② 普通機場訂閱連結 ＋ 省流分類（必問必配，嚴禁跳過！）**：請使用者提供 1 個普通機場訂閱連結（`http://` 或 `https://`），並確認要分流進 **`日常高流量`** 分組替美國家寬省流量的分類（預設全開，可指定增減）：`dev_downloads`（GitHub/Docker/HuggingFace 大檔下載）、`gaming`（Steam/Epic/Battle.net）、`media`（YouTube/Netflix/Spotify/TikTok）、`social_media`（IG/Telegram/Discord/Reddit）。**核心 AI（Claude/ChatGPT/Codex/Cursor）與 Google 帳號／金融／RouteGuard 自檢站由腳本硬鎖定在美區家寬 `PROXY`，絕不分流！** *(除非使用者明確書面表示沒有普通機場並要求改單組，否則不得略過此項。)*
   - **③ 衝突代理處置**（僅偵測到 FlClash 等時必問：停用退出舊代理，統一裝 Clash Verge Rev）
   - **④ 舊 Claude 處理**（0 殘留且未安裝自動跳過）：`A. 清痕跡留 App (--keep-skills)` / `B. 清痕跡＋徹底卸載 (--uninstall-apps，可加 --wipe-all)` / `C. 暫不清理`
   - **⑤ 目標時區、防護等級與可選開關**（回覆「全部默認」即可）：時區預設 `America/Los_Angeles` ＋ **完整版**（Santa＋線路保護，可改基礎版）；Apple 直連（開）、禁休眠 `disablesleep 1`（開）、遠控直連（開；無 Docker/OrbStack 時建議 `--no-docker-direct`）
   - **⑥ 3 維度本機分流建議勾選**：列出 `[2]` 國內軟體／開發鏡像、`[5]` 背景服務／雲盤／雲端 CLI、`[8]` 歷史足跡（`HTTPStorages` 連網套件／網路 CLI／舊代理自訂 `DIRECT`）、`[9]` 即時外連進程與 Clash 誤走代理審計、`[10]` 瀏覽器近 60 天高頻國內網域、`[11]` 普通機場高流量分流建議、`[3]` 權衡項與 `[7]` 未分類第三方（確認全部採用 / 指定增刪，需繼承舊代理規則加 `legacy_direct` / 僅標準 864 條白名單）
   - **⑦ 全流程 `sudo` 預授權**：列出上方 `--dry-run` 之 `sudo` 指令 ＋（完整版）`sudo installer -pkg "$HOME/Downloads/santa-latest.pkg" -target /` ＋（若選卸載）`sudo rm -rf "/Applications/Claude.app"`，一次確認後全程自動執行。
3. **收到回覆 → 啟動自動衝刺 Batch 1（一路連續執行到 `CHECKPOINT 2`，中間不要停！）**：
   ```zsh
   # 若確認加入 3 維度建議規則（依勾選調整 --include，如加 legacy_direct）
   /usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history \
     --export-rules /tmp/extra-direct-rules.txt --include recommended,browser_cn

   # 生成標準三軌配置（必帶 --sub-url 與 --sub-categories；依選擇附加 --no-apple-direct / --no-docker-direct / --no-remote-direct）
   /usr/bin/python3 ./scripts/build_clash_profile.py \
     --front "<前置>" --landing "<落地>" \
     --sub-url "<普通機場訂閱網址>" \
     --sub-categories "dev_downloads,gaming,media,social_media" \
     --extra-direct-file /tmp/extra-direct-rules.txt \
     --output "$HOME/Downloads/us-tun-profile.yaml"
   rm -f /tmp/extra-direct-rules.txt
   ```
4. **Stage 1 門檻（全過立刻進 Stage 2）**：已執行 3 維度掃描並獲確認；已取得普通機場訂閱與省流分類（`airportSub.enabled: true`）；`build_clash_profile.py` 退出碼 `0` 且完整版 `routeguardCompatible: true`；`~/Downloads/us-tun-profile.yaml` 已生成（權限 `600`）。

### Stage 2 & Stage 3（Batch 1 續跑）：系統偽裝 ＋ 清舊 Claude ＋ 下載 Clash Verge Rev
1. 若未裝 Xcode CLT，觸發 `xcode-select --install`（於 `CHECKPOINT 2` 一併點完）。
2. 執行系統偽裝與全網卡關 IPv6／系統代理（依 `CHECKPOINT 1` 調整 `--tz` / `--no-disable-sleep`）：
   ```zsh
   ./scripts/harden_system.sh --system --tz "<TARGET_TZ>"
   ```
3. *(若選清理／卸載舊 Claude)* 確認無運行進程後執行：
   ```zsh
   ./scripts/claude_clean.sh --clean --yes --keep-skills   # 或 --uninstall-apps [--wipe-all]
   ```
4. 強制下載安裝 Clash Verge Rev（不可因其他代理跳過）：
   ```zsh
   ./scripts/download_deps.sh clash
   ```
5. **⛔ CHECKPOINT 2（合併 Stage 2 定位 ＋ Stage 3 Clash Verge 一次點完）**：
   先讀 [stage-playbooks.md 第 2 節](./references/stage-playbooks.md)，一次彈出定位視窗與 `Clash Verge`，請使用者關閉定位總開關、退衝突代理、匯入 `us-tun-profile.yaml` 並開服務＋TUN（Tier 1 可代點 Clash Verge）後回覆「好了」。
6. **收到回覆 → 啟動自動衝刺 Batch 2（先聯合驗收 Stage 2+3，全過立刻進 Stage 4+5，勿停頓！）**：
   - 驗收：`xcode-select -p` 为 `0`、`CoreLocation` 輸出 `false`、`scutil --nwi` 零 IPv6、`scutil --proxy` 全 `0`、`verge-mihomo.sock` 與 `198.18.0.1` 存在、`clash-verge.yaml` 不變量通過、*(若有清 Claude)* `claude_clean.sh --audit --strict` 歸零。
   - 實測 `curl -fsS --max-time 8 https://ipinfo.io/json`；若出口時區與本機不同，自動執行 `sudo systemsetup -settimezone "<IP_TZ>"` 對齊；驗證通過即 `rm -f "$HOME/Downloads/us-tun-profile.yaml"`。

### Stage 4（Batch 2 續跑）：走代理批量安裝 Chrome ＋ Santa ＋ RouteGuard
1. 基礎版執行 `./scripts/download_deps.sh chrome`；完整版執行：
   ```zsh
   ./scripts/download_deps.sh post-proxy
   sudo installer -pkg "$HOME/Downloads/santa-latest.pkg" -target /
   ```
2. **Stage 4 門檻（全過立刻進 Stage 5）**：`Google Chrome.app`、（完整版）`Santa.app` 與無 `source-root` 且簽名通過的 `线路保护.app` 皆存在。

### Stage 5（Batch 2 續跑）：Chrome 策略 ＋ Google / Meta 防家寬 IP 送中
1. 寫入 Chrome 系統層策略：
   ```zsh
   ./scripts/harden_system.sh --chrome
   ```
2. 依 [stage-playbooks.md 第 3 節](./references/stage-playbooks.md) 完成 5 項實作目標（`chrome://policy`、`chrome://settings/content/location` 真封鎖、Google 搜尋地區 `United States`、Google 活動與時間軸關閉、2026 Meta FB/IG 關閉「來自其他商企的動態」）：
   - **Tier 1**：直接操作主 Chrome 完成，不中斷直衝下一階段。
   - **Tier 2**：執行 `node ./scripts/chrome_antipoison.mjs --open-debug` → **`⛔ CHECKPOINT 2.5`**（請勾選遠端除錯）→ 執行 `node ./scripts/chrome_antipoison.mjs --apply --keep-login-tabs`（全過自動關閉並驗證釋放 `9222` 端口）。
3. **Stage 5 門檻**：`defaults read com.google.Chrome` 到位、5 項目標確認完成（或明確回報 Meta/Google 未登入）、`9222` 端口已關。*(基礎版直接跳 Stage 8 `--mode basic --strict` 驗收收官！)*

### Stage 6 & Stage 7：（完整版）合併一次完成 Santa 授權 ＋ RouteGuard 啟用
1. **⛔ CHECKPOINT 3（全流程最後 1 次人工操作）**：
   依 [stage-playbooks.md 第 4 節](./references/stage-playbooks.md) 一次彈出 Santa 端點安全擴展、完全磁碟取用權限與 `线路保护.app`，請使用者一次點完 Santa 授權、安裝後台服務、綁定 `前置节点 → 落地节点`、勾選受保護目標（切勿勾 Chrome）並點「檢查並啟用」至顯示保護中後回覆（Tier 1 可代點 App 內綁定與啟用）。
2. **收到回覆 → 啟動自動收官 Batch 3（連續驗收 Stage 6 → Stage 7 → Stage 8！）**：
   - 跑 `/usr/bin/python3 "/Applications/线路保护.app/Contents/Resources/tools/preflight.py" --json` 確認 5 項 `passed: true` 且 `clash_tun` 為 Clash Verge。
   - 查 `/var/run/local.routeguard/control.sock` 確認 `phase == "GUARDED"` 且 `failedChecks` 為空。

### Stage 8（Batch 3 總驗收交付）
1. 執行嚴格唯讀總驗收（退出碼必須為 `0` 且 `FAIL=0`；若有清 Claude 且未登新號追加 `--check-claude-clean`）：
   ```zsh
   ./scripts/audit_env.sh --mode full --strict --expected-tz "<TARGET_TZ>" --check-ip
   ```
2. 輸出完整驗收摘要與 3 項交付備忘（外測 4 連結、離線恢復指令 `emergency_recover.command`、日常維護規則，見 [stage-playbooks.md](./references/stage-playbooks.md) 與 [troubleshooting.md](./references/troubleshooting.md)）。
