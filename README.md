# mac-env-hardening

一套面向 **macOS 14+（Apple Silicon / Intel `x86_64` 雙架構通用）** 的端到端防洩漏、三軌智慧分流代理、3 維度本機分流掃描、防家寬 IP 送中、本地 Claude 憑證清理／風控自動加固、底層線路熔斷保護與 **iOS 臨時訂閱 Claude 專項護航** 的 **標準 AI Agent Skill（v2.5）**。

遵循業界標準 **Progressive Disclosure（主控精簡 ＋ 腳本封裝 ＋ 按需載入手冊）**、**意圖直達 ＋ 模糊喚醒 6 選 1 選單**、**斷點續跑感知**，以及 **Tier 1 / Tier 2 / Tier 3 通用能力適配**與 **3 次合併斷點連續推進（Stage 1 → Stage 8）**。

---

## 核心能力

1. **系統與網路防洩漏（Stage 2）**
   - 鎖定目標美國時區（預設 `America/Los_Angeles`）、關閉自動依位置設時區、統一語系地區（`en_US` / `US`）
   - 關閉定位服務、Siri、Apple 個人化廣告、診斷回傳、Apple Mail 遠端圖片自動載入（防郵件追蹤像素）與可選停用系統休眠（`disablesleep 1`）
   - 全網路介面禁用 IPv6、清空系統代理與國內靜態 DNS
2. **本地 Claude 6 層清空 ＋ 風控自動加固 ＋ Chrome 站點精準清理（Stage 1/2/3/5 或獨立模式 B）**
   - 唯讀掃描並安全清除：Keychain 憑證、Claude Desktop 資料與裝置指紋（`ant-did` / `ant-device-registry.json` / `ccd-ids.json` / `Crashpad` / `sentry`）、Claude Code CLI 狀態與失敗遙測（`telemetry` / `.oauth_refresh.lock`）、系統 `HTTPStorages`/`Caches`/`Preferences`/TCC、`Claude Switch` 與 Shell 憑證環境變數提醒；支援 `--fix-lock-only` 一鍵清除 401 死鎖檔
   - **Claude 風控自動落地（`harden_system.sh --claude-guard`）**：自動清除殘留 `.oauth_refresh.lock`、向 `~/.claude/settings.json` 冪等寫入 `Bash(security:*)` 防止 Agent 誤讀鑰匙圈、在代理連通且 RouteGuard 未鎖定時自動升級 `< 2.1.354` 獨立 `claude` CLI（`--upgrade-claude-cli`），並支援經確認自動退出／停用自啟／關閉 Orca 輪詢或卸載高危第三方額度監控軟體（`--stop-risk-monitors` / `--uninstall-risk-monitors`）
   - **Chrome 瀏覽器層精準自動清理（`chrome_antipoison.mjs --clear-claude-site-data` / `--clear-claude-only`）**：透過 CDP 僅清除 `claude.ai`、`.anthropic.com`（`ajs_anonymous_id`）、`portal.anthropic.com`（`anthropic-device-id` / IndexedDB / LocalStorage）與 `console.anthropic.com`，絕不影響其他網站登入態
   - 預設 `--keep-skills` 保留 `~/.claude/skills` 與 `CLAUDE.md`；支援 `--wipe-all` 全清空與 `--uninstall-apps` 徹底卸載 `Claude.app`、`Claude Switch.app` 及原生／Homebrew／npm／pnpm／bun 版 `claude` CLI
3. **Clash Verge Rev 純 TUN ＋ 標準三軌智慧分流（`DIRECT` / 必配 `日常高流量` 機場 / `PROXY` 美區家寬）＋ 864 條嚴格國內白名單（Stage 1/3）**
   - **強制標配普通機場省流分組（`--sub-url` 必傳，支援多條訂閱自動跨機場容災）**：Stage 1 必須向使用者收集 1 個（或 2+ 個）普通機場訂閱連結與省流分類，自動建立 `proxy-providers`（內建 `exclude-filter` 自動剔除剩餘流量／到期／免費等垃圾節點）並合併為**單一乾淨的 `日常高流量` 分組**（預設 `fallback` 穩定優先，可切換 `--sub-strategy url-test`），預設將開發大檔下載（GitHub/Docker/HuggingFace/CF Tunnel/Adobe/linux.do，自動補 CF Tunnel `fake-ip-filter` 與專屬 DoH）、遊戲平台（Steam/Epic，自動補 Steam DoH）、影音串流（YouTube/Netflix/Spotify/TikTok）、海外社群（X/IG/FB/Telegram/Discord）分流至普通機場替美國家寬省流量——**同時腳本硬鎖定 Claude / ChatGPT / Codex / Cursor / Google 帳號／reCAPTCHA 與 RouteGuard 自檢站點嚴禁分流至機場，100% 保留美區獨享家寬**！（另內建 `verge-mihomo -t` 離線內核語法驗證，且提供選配 `--cn-geo-fallback` 安全國內兜底；僅使用者明確書面放棄普通機場時才允許加 `--allow-single-group`。）
   - **3 維度全量分流掃描（`scan_split_routing.py`，免 `sudo`、零隱私洩漏）**：
     - *靜態層*：55+ 款常見國內軟體、`LaunchAgents/Daemons` 背景服務、`CloudStorage` 雲盤、雲端 CLI、Docker/npm/pip/uv/conda/cargo/Go/Flutter/Maven 國內鏡像源
     - *歷史足跡層*：`~/Library/HTTPStorages` 曾連網套件 Bundle ID（不碰 Cookie）、本機網路 CLI 工具（`cloudflared`/`frpc`/`ossutil`/`aria2c`/`rclone`/`ollama` 等）、既有舊代理（FlClash/Clash Party/ClashX/Clash Verge）自訂 `DIRECT` 規則遷移（不讀節點密碼與訂閱），以及（`--scan-browser-history`）瀏覽器近 60 天高頻一級網域與書籤（絕不讀路徑／標題）
     - *動態實況層*：`lsof -i -n -P` 即時外連進程快照 ＋ Clash Mihomo 本機 UNIX Socket（`GET /connections`）實況審計（直接抓正誤走 `MATCH → PROXY` 的國內網域，並反向告警誤命中 `DIRECT` 的海外／AI 網域）
     - 確認後透過 `--export-rules` ＋ `build_clash_profile.py --extra-direct-file` 安全注入（嚴拒全域 `GEOIP,CN,DIRECT`）
   - 零依賴節點解析腳本（`vless://`、`ss://`、`trojan://`、`vmess://`、`hy2://`、`socks5://`、`http://` 與 Clash YAML 片段），自動串接 `dialer-proxy` 雙跳鏈路並校驗 RouteGuard 相容性
   - `PROXY` 單組內同時顯示 `落地节点`（預設選中）與 `前置节点`（方便直接查看與測速）
   - 四層防洩漏 DoH + `fake-ip` + `dns-hijack` + **Tailscale 進程／網域直連、`fake-ip-filter` 與 `100.64.0.0/10` 完整放行（防 UDP 被攔後走 DERP 偷跑家寬）** + 864 條嚴格國內白名單直連（支援選配 `--cn-geo-fallback` 加 `GEOSITE,cn,DIRECT` ＋ `GEOIP,CN,DIRECT,no-resolve`）+ 規則層封鎖 IPv6、海外 UDP 與 Apple iCloud 私密中轉（`mask.icloud.com` / `mask-h2.icloud.com`）
4. **Chrome / Google / Meta 防家寬 IP 送中自動加固（Stage 5）**
   - 系統層封鎖 Chrome WebRTC 非代理 UDP、關閉內建 DoH
   - **針對非 MDM macOS 忽略 `DefaultGeolocationSetting` 策略的實測解法**：自動直接修改 `chrome://settings/content/location` 為全域封鎖位置並清除舊網站例外
   - 自動設定 Google 搜尋地區鎖定 `United States`、關閉 `Web & App Activity` 與 `Search Services Personalization`、複核 `Timeline` 關閉
   - 自動適配 2026 版 Meta 帳號管理中心（Facebook & Instagram），關閉「來自其他商企的動態（Activity from other businesses）」；遇未登入／2FA／reCAPTCHA 自動停手提醒不繞過；全部完成後自動嘗試關閉並驗證釋放 `127.0.0.1:9222` 除錯口
   - **通用能力適配**：具備桌面控制能力的 AI（Tier 1）直接操作介面免開除錯端口；終端型 AI（Tier 2）自動走內建零依賴 Node.js v22+ CDP 腳本
5. **底層熔斷保護與全機嚴格驗收（Stage 4/6/7/8）**
   - 分階段自動下載安裝 Clash Verge Rev、Google Chrome、Santa 與 Universal 2 雙架構獨立可攜版 [RouteGuard（线路保护）](https://github.com/CharloChan/RouteGuard)（`v1.0.10+` 原生支援 Apple Silicon 與 Intel `x86_64`）
   - `audit_env.sh --strict` 全機 45+ 項唯讀體檢（含衝突代理檢查、Clash `verge.yaml`/`clash-verge.yaml` 安全不變量與 iCloud 私密中轉封堵、Tailscale DNS 衝突偵測、Santa 與 RouteGuard `GUARDED` 狀態、**Claude Code CLI `< 2.1.354` 死鎖版本預警、高危第三方額度監控軟體（`CodexBar` / `OpenUsage` / `Orca` / `Magpie` 等）與 `.oauth_refresh.lock` 掃描**、出口 IP 與時區一致性）
6. **iOS 手機臨時訂閱 Claude 專項配置與護航（模式 F · `build_ios_claude_sub.py`）**
   - 專攻「iPhone 10 分鐘下載並透過美區 App Store 完成 Claude IAP 訂閱 → 訂完立即卸載 → 日後充美區禮品卡自動續費」場景
   - **預設首推免費開源 `sing-box MT`**（嚴格遵循 1.12–1.14+ 語法，單檔 JSON 預接 `"detour"` 雙跳零手動綁鏈），同時支援已有付費軟體的 **`Stash`**（單檔 YAML）與 **`Shadowrocket` 小火箭**（防漏 `.conf` 含 `close-if-proxy-chain-missing = true` ＋ 雙跳節點快速匯入）
   - **Apple App Store / iTunes / IAP ＋ Claude 100% 強制走與 Mac 相同的美區家寬**（絕不放 `apple.com DIRECT`），零 20MB Geo 檔避開 iOS 50MB 記憶體牆，硬封鎖 IPv6、`mask.icloud.com` 與外網 UDP/QUIC
   - 本機離線生成，支援 **AirDrop 直傳** 與 **零依賴終端 QR Code 本機區網一次性傳檔（`--serve-qr`，下載完成自動關服銷毀，絕不經公網轉換站）**

---

## 安裝方式

### 方式 1：使用 `npx skills` 一鍵安裝（推薦）

```zsh
npx skills add CharloChan/mac-env-hardening
```

### 方式 2：手動 `git clone` 安裝至本機 Skills 目錄

```zsh
git clone https://github.com/CharloChan/mac-env-hardening.git /tmp/mac-env-hardening-repo
mkdir -p ~/.agents/skills
cp -a /tmp/mac-env-hardening-repo/skills/mac-env-hardening ~/.agents/skills/
rm -rf /tmp/mac-env-hardening-repo
```

> 若使用的 AI 代理讀取 `~/.claude/skills/`，將上述 `~/.agents/skills/` 替換為 `~/.claude/skills/` 即可。

---

## 觸發與使用

所有嚴格執行規則（8 階段進度看板、3 維度分流掃描、必配普通機場省流分組、時區對齊出口 IP、連續推進不碎停、未過 Stage 8 `--strict` 不結束）皆**已內建在 `SKILL.md` 頂部自動生效**，無須背長口令，直接一句話即可：

- **直接啟動全流程（模式 A · 新機開荒或舊機補漏通用）**：
  > 「使用 `mac-env-hardening` 執行流程」
- **想看功能選單（自動彈出 6 選 1 選單）**：
  > 「打開 `mac-env-hardening`」
- **僅清理／卸載本地 Claude 痕跡（模式 B）**：
  > 「使用 `mac-env-hardening` 幫我掃描並清理／卸載本機 Claude 帳號與裝置殘留。」
- **僅做唯讀體檢（模式 C）**：
  > 「使用 `mac-env-hardening` 唯讀檢查這台 Mac 是否有 IP / DNS / IPv6 / WebRTC / 定位或舊 Claude 殘留洩漏。」
- **僅做 3 維度本機分流掃描（模式 D）**：
  > 「使用 `mac-env-hardening` 掃描我這台電腦的軟體、常駐服務、開發鏡像與瀏覽器紀錄，給我一份 Clash 分流建議。」
- **僅執行防家寬 IP 送中（模式 E）**：
  > 「使用 `mac-env-hardening` 幫我只跑 Chrome / Google / Meta 防家寬 IP 送中自動加固。」
- **iOS 手機臨時訂閱 Claude 專項配置與引導（模式 F）**：
  > 「使用 `mac-env-hardening` 幫我做一份 iPhone 臨時訂閱 Claude 的專用配置（sing-box MT / Stash / 小火箭）並引導我完成訂閱。」

---

## 倉庫結構

```text
skills/mac-env-hardening/
├── SKILL.md                                 # 精簡總控：意圖路由、6 選 1 選單、6 條紅線、8 階段進度看板與 3 斷點連續推進
├── scripts/
│   ├── audit_env.sh                         # 全機基線與 --strict 驗收腳本（45+ 項檢查）
│   ├── scan_split_routing.py                # 3 維度全量分流掃描（靜態軟體/服務 ＋ 歷史足跡/瀏覽器/舊代理 ＋ 即時連線審計）
│   ├── build_clash_profile.py               # 雙跳節點解析、三軌分流、自訂直連注入、RouteGuard/Mihomo 校驗與配置生成
│   ├── build_ios_claude_sub.py              # iOS 臨時訂閱 Claude 專用配置生成（sing-box MT / Stash / 小火箭）＋ 區網一次性 QR 傳檔
│   ├── harden_system.sh                     # Stage 2 系統偽裝／IPv6 ＋ Claude 風控加固 ＋ Stage 5 Chrome 策略冪等封裝
│   ├── chrome_antipoison.mjs                # 零依賴 Node.js v22+ 本機 Chrome/Google/2026 Meta 防送中與 Claude 站點清理 CDP 腳本
│   ├── claude_clean.sh                      # 6 層本地 Claude 殘留掃描、安全清空與 --uninstall-apps 卸載
│   └── download_deps.sh                     # 分階段依賴下載安裝器（含 GitHub 鏡像與 codesign 校驗）
├── resources/
│   └── clash-tun-cn-whitelist.yaml          # 去敏單組 TUN + 四層防漏 DoH + Tailscale 直連 + 864 條嚴格國內白名單模板
└── references/
    ├── stage-playbooks.md                   # 按需載入之詳細 GUI 步驟、Tier 1/2/3 矩陣與獨立模式 B/C/D/E 手冊
    ├── ios-claude-subscription.md           # 模式 F：iOS 臨時訂閱 Claude 全程護航、三軟體匯入、訂完卸載與日後充卡續費指引
    └── troubleshooting.md                   # 衝突代理、Tailscale DNS、Docker 防二次套娃、防送中拉回、CDP 排查與緊急斷網恢復
```

---

## 安全與合規原則

- 本倉庫**不含**任何節點憑證、私鑰、家寬 IP、個人帳號或私網規則。
- 所有 `sudo` 提權操作均要求 AI 先列出指令並取得使用者確認。
- 瀏覽器自動化腳本嚴格遵守安全邊界：絕不輸入密碼、絕不繞過登入牆、2FA、Passkey 或 CAPTCHA。
