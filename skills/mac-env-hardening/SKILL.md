---
name: mac-env-hardening
description: >-
  End-to-end guided setup and modular toolkit for hardening a macOS 14+ (Apple Silicon / Intel)
  machine: region/timezone lock, Location Services disablement, full-interface IPv6
  blocking, optional 7-layer local Claude Desktop/CLI credential wipe & app uninstall,
  5-layer local app/service/dev-mirror/browser split-routing scan with safe Clash rule
  injection, three-lane Clash Verge Rev TUN mode (US residential PROXY + mandatory
  regular airport high-traffic offload group + 864+ strict China whitelist rules with
  anti-leak DoH DNS), automated Chrome/Google/Meta anti-GeoIP-poisoning (防送中),
  and Santa + RouteGuard (线路保护) kill switch, plus lightweight iOS temporary Claude
  App Store subscription configs (free sing-box MT / Stash / Shadowrocket) with ephemeral
  LAN QR delivery. Use when configuring a new Mac proxy environment, preventing residential
  IP GeoIP poisoning (防送中), scanning installed apps/services/browser domains for Clash
  split-routing, wiping/uninstalling local Claude traces, auditing a Mac for
  IP/DNS/IPv6/WebRTC/location leaks, or generating an iOS config to subscribe to Claude.
---

# mac-env-hardening（macOS 防洩漏、三軌分流代理、防送中與 Claude 清理總控）

> **⚡ 自動生效執行指令（載入本 Skill 即自動生效，使用者只需說「使用 mac-env-hardening 執行流程」即可，無須額外交代）**
> 1. **每次回覆頂置 8 階段進度看板**（模式 A 啟動後，每輪必先印出 `✅ / ⏭️ / 🔧 / ⏳ / ⏸️ / ⬜ / 🚫` 看板，結尾註明下一步）。
> 2. **三軌與 3 維度必做**：Stage 1 必跑 `scan_split_routing.py --scan-browser-history` 並展開具體明細；必配普通機場高流量省流分組；系統時區必須對齊實測出口 IP 時區（嚴禁建議保留錯位時區）。
> 3. **連續推進不碎停**：只在 `CHECKPOINT 1 / 2 / 3`（Tier 2 另含 `2.5`）停下等使用者操作，其餘自動步驟同一回合一路執行到底，絕不中途問「要不要繼續」。
> 4. **唯一完工標準**：無論全新機或已裝部分軟體的舊機，未完成全部 8 階段補漏與 Stage 8 `audit_env.sh --strict --check-ip` 驗收前，絕不可中途擅自結束！

> **腳本與文件資源（一律使用相對路徑呼叫內建腳本）**
> - 全機體檢／驗收：[scripts/audit_env.sh](./scripts/audit_env.sh)
> - 3 維度全量分流掃描（靜態／歷史／實況）：[scripts/scan_split_routing.py](./scripts/scan_split_routing.py)
> - 節點解析與配置生成：[scripts/build_clash_profile.py](./scripts/build_clash_profile.py)
> - iOS 臨時訂閱 Claude 配置生成與區網 QR 傳檔：[scripts/build_ios_claude_sub.py](./scripts/build_ios_claude_sub.py)
> - 系統偽裝與 Chrome 策略封裝：[scripts/harden_system.sh](./scripts/harden_system.sh)
> - 本地 Claude 6 層清空與卸載：[scripts/claude_clean.sh](./scripts/claude_clean.sh)
> - 本機 Chrome/Google/Meta 防送中 CDP：[scripts/chrome_antipoison.mjs](./scripts/chrome_antipoison.mjs)
> - 分階段依賴下載安裝：[scripts/download_deps.sh](./scripts/download_deps.sh)
> - TUN + 三軌分流 + 864 條白名單模板：[resources/clash-tun-cn-whitelist.yaml](./resources/clash-tun-cn-whitelist.yaml)
> - 詳細介面操作與獨立模式手冊：[references/stage-playbooks.md](./references/stage-playbooks.md)
> - iOS 手機臨時訂閱 Claude 專項手冊：[references/ios-claude-subscription.md](./references/ios-claude-subscription.md)
> - 異常排查與緊急恢復：[references/troubleshooting.md](./references/troubleshooting.md)

---

## 0. 意圖直達路由 ＋ 模糊喚醒選單

- **明確意圖 → 直接跳轉執行，不要多問選單**：
  - 說「使用 `mac-env-hardening` 執行流程／走全流程」、配置新機／改造全套環境、或提供前置＋落地節點 → **模式 A（下方 Stage 1 → Stage 8）**
  - 只清／重置／卸載本地 Claude → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 B**
  - 只檢查現況／唯讀體檢 → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 C**
  - 只掃描本機軟體／服務／瀏覽器補分流建議 → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 D**
  - 只跑 Chrome / Google / Meta 防家寬 IP 送中 → 讀 [stage-playbooks.md](./references/stage-playbooks.md) **模式 E**
  - iOS 手機臨時下載並訂閱 Claude ／ 生成手機專屬美區家寬訂閱檔 → 讀 [ios-claude-subscription.md](./references/ios-claude-subscription.md) **模式 F**
- **寬泛喚醒**（使用者僅說「`mac-env-hardening`」「打開這個 skill」「看看有哪些功能」等未指明任務）→ **先展示 6 選 1 選單**（若當前 AI 環境具備原生選擇題工具如 `ask_question` / `AskUserQuestion`，優先使用卡片並把第 1 項標為推薦；否則輸出編號清單）：
  1. **全流程配置（模式 A · Stage 1 → 8）** *(推薦 — 新機開荒或舊機完整補漏加固)*
  2. **僅防家寬 IP 送中（模式 E）** *(Chrome 真封鎖定位 ＋ Google ＋ Meta 自動加固)*
  3. **僅 3 維度本機分流掃描（模式 D）** *(靜態軟體與服務 ＋ 歷史足跡與瀏覽器 ＋ 即時連線審計)*
  4. **僅清空／卸載本地 Claude（模式 B）** *(6 層憑證與裝置 ID 歸零，可選徹底卸載 App/CLI)*
  5. **僅全機唯讀體檢（模式 C）** *(零修改檢查 IP/DNS/IPv6/WebRTC/定位/衝突代理/Claude CLI 版本與高危額度監控/殘留)*
  6. **iOS 手機臨時訂閱 Claude 專項配置與引導（模式 F）** *(免費 `sing-box MT` / Stash / Shadowrocket 單檔生成、Apple+Claude 全走同條美區家寬、區網 QR 傳檔與訂完卸載＋日後充卡續費指引)*

---

## ⚠️ 6 條不可違反紅線（Hard Contract — 違反即任務失敗）

1. **禁止替代核心代理軟體**：標準代理為 **`Clash Verge Rev`**（`/Applications/Clash Verge.app`）。即使已安裝 `FlClash`、`Clash Party`、`ClashX` 等，未經使用者明確書面指示保留舊代理，嚴禁跳過安裝或以其頂替。
2. **每次回覆頂置「8 階段進度看板」＋ 禁止半途擅自收尾（最重要）**：
   - 模式 A 啟動後，**每次回覆最頂部必須先印出下方進度看板**，逐階標明狀態（`✅ 完成`、`⏭️ 已達標跳過`、`🔧 待修復`、`⏳ 進行中`、`⏸️ 等你確認`、`⬜ 待執行`、`🚫 使用者書面放棄`），並在結尾寫明「下一個動作／等待哪個確認」——**絕不讓使用者自己猜做到哪、有沒有結束！**
   - **唯一完工條件**：全部 8 階段皆為 `✅`／`⏭️`／`🚫`，且 **Stage 8 `audit_env.sh --strict --check-ip` 實測完成**。在完工前，只要非 `CHECKPOINT` 且無 `FAIL`／登入驗證阻擋，**必須同一輪連續推進至下一階段，嚴禁停下來問「要不要繼續？」或擅自只跑一半只讀檢查就結束！**
3. **強制使用內建腳本且必須具體展示掃描明細**：
   - Stage 1 必跑 `scan_split_routing.py --scan-browser-history`（3 維度全量免 root 掃描＋嚴格隱私隔離），**禁止只寫「掃描了 N 款應用」敷衍帶過**，必須逐類列出具體建議清單；**且必須向使用者收集普通機場訂閱連結與省流分類**，以 `build_clash_profile.py --sub-url ... --extra-direct-file ...` 生成三軌配置（嚴拒 `GEOIP,CN,DIRECT`、嚴禁把 AI／Google 帳號分流進機場；僅使用者明確書面放棄普通機場才允許 `--allow-single-group`）。
   - Stage 2／5 系統與 Chrome 策略必跑 `harden_system.sh`；清 Claude 必跑 `claude_clean.sh`；禁裝含 `source-root` 的開發版 `线路保护.app`。
4. **時區與出口 IP 必須一致（嚴禁誤導保留錯位時區）**：
   - 若系統時區（如 `Asia/Taipei`）與實測出口 IP 所在時區（如美國波士頓 `America/New_York` 或洛杉磯 `America/Los_Angeles`）不一致，屬嚴重指紋穿幫與防送中風險（`audit_env.sh --strict --check-ip` 會直接報 `FAIL`）。AI **必須預設建議將系統時區對齊實測出口 IP 時區**，嚴禁向使用者建議「保留台北／北京時區無妨」（除非使用者明確書面堅持放棄對齊並標記 `🚫`）。
5. **舊機已裝部分組件時，仍必須走完 8 階段補漏（禁止擅自降級成只讀模式）**：
   - 若目標 Mac 已裝好 Clash / Santa / RouteGuard，已達標階段標記 `⏭️ 已達標跳過`，**但所有未達標／未驗證項（如時區不符、網卡殘留國內靜態 DNS、分流規則未補寫、Google／Meta 防送中未做、Stage 8 `--strict` 未驗收）必須照 8 階段順序逐項修復或由使用者逐條書面標記放棄**，絕不可因「已有環境」就半途停止！
6. **通用能力適配、憑證保護與集中 `sudo`**：
   - 依 Tier 1 / 2 / 3 適配（詳見 [stage-playbooks.md](./references/stage-playbooks.md)）：Tier 1 直接操作介面免開 `9222`；Tier 2 走 `chrome_antipoison.mjs`；遇密碼／Touch ID／未登入／2FA／CAPTCHA 一律停手交由使用者。
   - 絕不回顯密碼／UUID／Token／訂閱網址／網址路徑與標題；全部 `sudo` 於 `CHECKPOINT 1` 以 `harden_system.sh --dry-run` 一次預先授權；終端受沙盒限制時須以完整權限實測。

### 📊 強制進度看板格式（模式 A 每次回覆頂部必附）
```markdown
| 階段 | 內容 | 狀態 | 實測說明／下一步 |
|---|---|---|---|
| Stage 1 | 三重掃描 ＋ 3 維度分流 ＋ 三軌配置 | ⏸️ / ✅ | 例：已掃 37 App，列出具體建議待確認 |
| Stage 2 | 系統偽裝（時區對齊出口 IP／IPv6／定位／清 Claude） | ⏭️ / 🔧 / ✅ | 例：時區 Asia/Taipei ≠ 出口 America/New_York，須對齊 |
| Stage 3 | Clash Verge Rev 純 TUN ＋ 三軌規則生效 | ⏭️ / ⬜ / ✅ | |
| Stage 4 | 安裝 Chrome ＋ Santa ＋ 獨立版 RouteGuard | ⏭️ / ⬜ / ✅ | |
| Stage 5 | 防送中（Chrome 定位 ＋ Google ＋ 2026 Meta） | ⬜ / ⏳ / ✅ | Google / Meta 尚未檢查即不可標 ✅ |
| Stage 6 | Santa 系統擴展 ＋ 完全磁碟取用授權 | ⏭️ / ⬜ / ✅ | |
| Stage 7 | 線路保護（RouteGuard）`GUARDED` | ⏭️ / ⬜ / ✅ | |
| Stage 8 | `audit_env.sh --strict --check-ip` 總驗收 | ⬜ / ✅ | **此欄未 ✅ 任務不算完成** |
```

---

## 模式 A：8 階段連續推進流程（嚴格順序 · 3 次批次斷點）

> **衝刺節奏**：`Stage 1 三重掃描` → **`⛔ CHECKPOINT 1`** → *Batch 1（生配置＋Stage 2＋裝 Clash）* → **`⛔ CHECKPOINT 2`** → *Batch 2（驗收 2+3＋對齊時區＋Stage 4＋Stage 5 防送中）* → **`⛔ CHECKPOINT 3`** → *Batch 3（驗收 6+7＋Stage 8 `--strict` 交付）*

### Stage 1：三重掃描（含 5 層分流）＋ 總確認 ＋ 生成配置
1. **立刻執行三重唯讀掃描**（同步用 `--dry-run` 預覽本次 `sudo` 清單）：
   ```zsh
   ./scripts/audit_env.sh --mode full --check-ip
   ./scripts/claude_clean.sh --audit
   /usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history
   ./scripts/harden_system.sh --all --tz America/Los_Angeles --dry-run
   ```
   *(若本機已有代理連網，`--check-ip` 會直接抓出實測出口 IP 所在時區，供 `CHECKPOINT 1` 立刻比對是否與系統時區錯位。)*
2. **⛔ CHECKPOINT 1（全流程唯一參數、5 層分流與 `sudo` 總確認）**：
   回報掃描摘要（衝突代理、舊 Claude 殘留、5 層軟體／常駐服務／雲盤與 CLI／開發鏡像／瀏覽器高頻站點結果），一次確認（未收到回覆不修改系統；已有選擇題工具優先用卡片）：
   - **① 前置 ＋ 落地節點**（分享連結或 YAML；單節點須明告不相容 RouteGuard）
   - **② 普通機場訂閱連結 ＋ 省流分類（必問必配，嚴禁跳過！）**：請使用者提供 **1 個（或 2+ 個，可自動合併單組高可用容災）** 普通機場訂閱連結（`http://` 或 `https://`），並確認要分流進 **`日常高流量`** 單一分組（預設 `fallback` 穩定優先，自動剔除剩餘流量／到期／免費等垃圾節點，可改 `--sub-strategy url-test`）替美國家寬省流量的分類（預設全開，可指定增減）：`dev_downloads`（GitHub/Docker/HuggingFace/CF Tunnel/Adobe/linux.do，自動補 CF Tunnel `fake-ip-filter` 與專屬 DoH）、`gaming`（Steam/Epic/Battle.net，自動補 Steam DoH）、`media`（YouTube/Netflix/Spotify/TikTok）、`social_media`（X/IG/FB/Telegram/Discord/Reddit）。**核心 AI（Claude/ChatGPT/Codex/Cursor）與 Google 帳號／reCAPTCHA／金融／RouteGuard 自檢站由腳本硬鎖定在美區家寬 `PROXY`，絕不分流！** *(僅使用者明確書面表示沒有普通機場才允許 `--allow-single-group`。)*
   - **③ 衝突代理處置**（僅偵測到 FlClash 等時必問：停用退出舊代理，統一裝 Clash Verge Rev）
   - **④ 舊 Claude 與風控加固處理**（0 殘留且未安裝自動跳過）：`A. 清痕跡留 App (--keep-skills)` / `B. 清痕跡＋徹底卸載 (--uninstall-apps，可加 --wipe-all)` / `C. 暫不清帳號`；若體檢 `[7]` 偵測到獨立 `claude` CLI `< 2.1.354`、殘留 `.oauth_refresh.lock` 或高危監控軟體（`CodexBar/OpenUsage/Orca/Magpie`），一併確認自動升級 CLI、停用／卸載監控、寫入 `Bash(security:*)` 拒絕規則，及清理時於 Stage 5 自動清除 Chrome 的 Anthropic／`portal.anthropic.com` 站點資料。
   - **⑤ 目標時區、防護等級與可選開關**（回覆「全部默認」即可）：時區預設 `America/Los_Angeles` ＋ **完整版**（Santa＋線路保護，可改基礎版）；Apple 直連（開）、Tailscale 進程/域名直連與 `fake-ip-filter`（開，防 DERP 偷跑家寬）、禁休眠 `disablesleep 1`（開）、遠控直連（開；無 Docker/OrbStack 時建議 `--no-docker-direct`）、安全國內兜底 `--cn-geo-fallback`（選配，需已下載 `geosite.dat`，加入 `GEOSITE,cn,DIRECT` ＋ `GEOIP,CN,DIRECT,no-resolve` 減少冷門國內 CDN 誤走家寬）
   - **⑥ 3 維度本機分流建議勾選**：列出 `[2]` 國內軟體／開發鏡像、`[5]` 背景服務／雲盤／雲端 CLI、`[8]` 歷史足跡（`HTTPStorages` 連網套件／網路 CLI／舊代理自訂 `DIRECT`）、`[9]` 即時外連進程與 Clash 誤走代理審計、`[10]` 瀏覽器近 60 天高頻國內網域、`[11]` 普通機場高流量分流建議、`[3]` 權衡項與 `[7]` 未分類第三方（確認全部採用 / 指定增刪，需繼承舊代理規則加 `legacy_direct` / 僅標準 864 條白名單）
   - **⑦ 全流程 `sudo` 預授權**：列出上方 `--dry-run` 之 `sudo` 指令 ＋（完整版）`sudo installer -pkg "$HOME/Downloads/santa-latest.pkg" -target /` ＋（若選卸載）`sudo rm -rf "/Applications/Claude.app"`，一次確認後全程自動執行。
3. **收到回覆 → 啟動自動衝刺 Batch 1（一路連續執行到 `CHECKPOINT 2`，中間不要停！）**：
   ```zsh
   # 若確認加入 3 維度建議規則（依勾選調整 --include，如加 legacy_direct）
   /usr/bin/python3 ./scripts/scan_split_routing.py --scan-browser-history \
     --export-rules /tmp/extra-direct-rules.txt --include recommended,browser_cn

   # 生成標準三軌配置（--sub-url 可重複傳入多條訂閱自動容災；依選擇附加 --sub-strategy url-test / --cn-geo-fallback / --no-apple-direct / --no-docker-direct / --no-remote-direct / --no-tailscale-direct）
   /usr/bin/python3 ./scripts/build_clash_profile.py \
     --front "<前置>" --landing "<落地>" \
     --sub-url "<主機場訂閱網址>" \
     --sub-categories "dev_downloads,gaming,media,social_media" \
     --extra-direct-file /tmp/extra-direct-rules.txt \
     --output "$HOME/Downloads/us-tun-profile.yaml"
   rm -f /tmp/extra-direct-rules.txt
   ```
4. **Stage 1 門檻（全過立刻進 Stage 2）**：已執行 3 維度掃描並獲確認；已取得普通機場訂閱與省流分類（`airportSub.enabled: true`）；`build_clash_profile.py` 退出碼 `0` 且完整版 `routeguardCompatible: true`；`~/Downloads/us-tun-profile.yaml` 已生成（權限 `600`）。

### Stage 2 & Stage 3（Batch 1 續跑）：系統偽裝 ＋ 清舊 Claude ＋ 下載 Clash Verge Rev
1. 若未裝 Xcode CLT，觸發 `xcode-select --install`（於 `CHECKPOINT 2` 一併點完）。
2. 執行系統偽裝（含關 Mail 遠端載圖防追蹤像素）、Claude 風控自動加固（清 `.oauth_refresh.lock`、寫入 `Bash(security:*)`；若偵測到高危監控軟體並經確認追加 `--stop-risk-monitors` 或 `--uninstall-risk-monitors`）與全網卡關 IPv6／系統代理：
   ```zsh
   ./scripts/harden_system.sh --system --claude-guard --tz "<TARGET_TZ>"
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
   - 實測 `curl -fsS --max-time 8 https://ipinfo.io/json`；若出口時區與本機不同，自動執行 `sudo systemsetup -settimezone "<IP_TZ>"` 對齊；若 Stage 1 偵測到獨立 `claude` CLI `< 2.1.354` 且獲確認，趁此刻代理已通且 RouteGuard 尚未鎖定，自動執行 `./scripts/harden_system.sh --claude-guard --upgrade-claude-cli` 升至安全版；驗證通過即 `rm -f "$HOME/Downloads/us-tun-profile.yaml"`。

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
   - **Tier 2**：執行 `node ./scripts/chrome_antipoison.mjs --open-debug` → **`⛔ CHECKPOINT 2.5`**（請勾選遠端除錯）→ 執行 `node ./scripts/chrome_antipoison.mjs --apply --keep-login-tabs`（若 Stage 2 有清舊 Claude，自動追加 `--clear-claude-site-data` 精準清零 Chrome 的 `claude.ai`／`.anthropic.com`／`portal.anthropic.com` Cookie 與 IndexedDB；全過自動關閉並驗證釋放 `9222` 端口）。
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
2. 輸出完整驗收摘要與交付備忘（外測 4 連結、離線恢復指令 `emergency_recover.command`、Claude 防封紅線：CLI `≥ 2.1.354`、停用 `CodexBar/OpenUsage/Orca` 等 OAuth 輪詢、禁 `claude --resume` 跨號、關 iCloud 私密中轉，詳見 [stage-playbooks.md](./references/stage-playbooks.md) 與 [troubleshooting.md](./references/troubleshooting.md)），並主動詢問是否順手沿用剛才的前置／落地美區家寬節點執行 **模式 F（`build_ios_claude_sub.py`）**，替 iPhone 產出一份臨時訂閱 Claude 專用的 `sing-box MT` / Stash / Shadowrocket 配置。
