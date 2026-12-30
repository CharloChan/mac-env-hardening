# 常見異常排查與緊急恢復指南

## 0. 本機已安裝 FlClash / Clash Party / ClashX 等其他代理軟體
- **問題**：如果同時開啟 FlClash 與 Clash Verge Rev，兩者都會搶佔 `198.18.0.1` TUN 路由與 DNS，導致斷網、分流混亂，或讓 RouteGuard 誤綁到非標準客戶端。
- **處理**：
  1. 打開原本的 FlClash / Clash Party / ClashX → 關閉 **TUN 模式**、關閉 **系統代理**、關閉 **開機自啟** → `Cmd+Q` 完全退出。
  2. 確認沒有殘留進程與系統代理：
     ```zsh
     pgrep -fi "FlClash|Clash Party|Mihomo Party|ClashX" || echo "已全部退出"
     scutil --proxy
     ```
  3. 再回到 Stage 3 正常安裝並啟用 **Clash Verge Rev**。

## 1. Stage 3 下載 Clash Verge 時 GitHub 連線逾時（尚未有代理）
- **現象**：新機在國內直連 `api.github.com` 或 `github.com` 逾時，導致 `download_deps.sh clash` 失敗。
- **處理**：
  1. 帶 `--mirror` 參數重試（腳本亦會在直連失敗時自動嘗試常見 GitHub 下載加速前綴）：
     ```zsh
     ./scripts/download_deps.sh clash --mirror https://gh-proxy.com/
     ```
  2. 或由使用者從手機／另一台已翻牆電腦下載對應架構的 DMG（M 晶片為 `Clash.Verge_*_aarch64.dmg`，Intel 為 `Clash.Verge_*_x64.dmg`）傳到新機後執行：
     ```zsh
     ./scripts/download_deps.sh clash --local-dmg /path/to/Clash.Verge.dmg
     ```

## 2. RouteGuard 節點校驗失敗
- **常見拒絕原因**：
  - `skip-cert-verify: true` → RouteGuard 強制憑證校驗，必須改為 `false` 並使用有效 TLS／Reality 節點。
  - `network: ws` 或 `grpc` → RouteGuard 僅支援純 `tcp` 傳輸層（前置額外支援固定單端口 `hysteria2`），不支援 WS / gRPC / smux / 插件。
  - 只有單一節點 → RouteGuard 強制需要「前置節點 → 落地節點」雙跳結構；若真的只有單節點，只能停留在 Stage 5（Clash TUN + 系統/Chrome 防漏），不啟用 RouteGuard。

## 3. Wi-Fi 系統 DNS 出現 `114.114.114.114`
- **成因**：部分 Clash Verge 版本在開啟 TUN 時會把 Wi-Fi DNS 設成佔位值，或原本手動填過 `114.114.114.114`。
- **風險**：平時 TUN 的 `dns-hijack` 會攔截 `:53`，但在 TUN 關閉或 PF 未鎖定時，scoped query 可能直接連去 `114.114.114.114`。
- **建議處理**：確認 Clash Verge 的「覆寫 DNS」（含全域 `enable_dns_settings` 與新版 v2.5+ 單一配置的 `profile_dns_settings`）皆維持關閉；若要清理 Wi-Fi 靜態 DNS，可執行：
  ```zsh
  networksetup -setdnsservers "Wi-Fi" Empty
  # 或指定為 1.1.1.1（由 TUN 攔截）
  networksetup -setdnsservers "Wi-Fi" 1.1.1.1
  ```

## 3.5 Tailscale 或其他第三方 VPN 接管系統 DNS（`100.100.100.100` / 非 Clash `utun*`）
- **現象**：開啟 Tailscale、Cloudflare WARP、WireGuard 或企業 VPN 後，`scutil --dns` 的主預設 `resolver #1` 被改寫成 `100.100.100.100` 或其他 `utun*` 網卡，導致受保護 App（如 `Claude.app`）載入失敗，或被 RouteGuard `v1.0.5+` 攔截並提示「系統 DNS 被第三方 VPN 接管」。
- **處理**：
  1. **Tailscale**：在選單列取消勾選 **「Use Tailscale DNS」**（或執行 `tailscale set --accept-dns=false`），並確認未啟用 **Exit Node**。
  2. **其他 VPN**：關閉該客戶端的系統 DNS 接管／全域接管功能，或在使用線路保護期間先中斷該 VPN。
  3. 驗證 `scutil --dns | head -n 15` 主預設 `resolver #1` 回到 `198.18.0.2`（且 `route -n get 198.18.0.2` 指向 Clash `utun`），再點「檢查並啟用」。

## 4. 線路保護（RouteGuard）常見異常與新版操作（v1.0.4～v1.0.10+ Universal 2）
- **支援架構**：`v1.0.10+` 為 Universal 2 通用包，原生支援 Apple Silicon（`arm64`）與 Intel（`x86_64`）macOS 14+，且已適配 Intel 獨立顯卡 Metal 渲染。
- **啟動中卡住想中止**：在啟用或復檢期間可直接點介面上的 **「取消」** 按鈕，立即中斷探測並安全退回待命狀態。
- **Clash 主核心意外退出導致斷網**：`v1.0.4+` 支援在 Clash 核心已退出時手動點 **「暫停保護」** 安全放行防火牆（不影響未手動暫停時的崩潰防漏熔斷）；如按鈕仍無法響應再使用第 6 節離線恢復指令。
- **Hysteria2 前置報 `301` 認證失敗或休眠喚醒後出口超時**：
  1. 確認 RouteGuard 已升級至 `v1.0.4+`（喚醒復檢會自動重啟側車清理僵死 QUIC 會話）。
  2. 若持續報 `301`，優先核對 Hysteria2 前置節點的密碼、端口與服務端存活狀態。
- **更新受保護 App（如 `Claude.app`）後報「應用完整性異常」**：先點「暫停保護」，重新核對配置後再啟用。
- **電腦同時存在 `/Applications/线路保护.app` 與 `~/Applications/线路保护.app`**：容易誤開舊版導致點「更新後台」時把後台降級；請完全退出後刪除 `~/Applications/线路保护.app`，全機僅保留 `/Applications/线路保护.app`。

## 5. 插上新網卡（USB 有線網卡 / iPhone USB 熱點）
- **注意 1（IPv6）**：新出現的網卡預設 `IPv6 = Automatic`，務必補跑：
  ```zsh
  networksetup -listallnetworkservices
  networksetup -setv6off "<新網卡名稱>"
  ```
- **注意 2（線路保護）**：保護中切換物理網卡會觸發斷網並凍結受保護目標（防止換網瞬間直連洩漏）；請在「线路保护」中先暫停再重新啟用，即可改綁新網卡。

## 6. 保護異常導致整機斷網：緊急恢復入口
1. **App 內一鍵恢復**：打開「线路保护」→ `偏好設定 → 通用 → 維護與恢復 → 緊急恢復網路`。
2. **終端離線恢復**（即使 App 打不開也有效）：
   ```zsh
   "/Applications/线路保护.app/Contents/Resources/tools/emergency_recover.command"
   ```
3. **完整卸載線路保護**：
   ```zsh
   "/Applications/线路保护.app/Contents/Resources/tools/uninstall.command"
   ```

## 7. 切勿從舊電腦直接複製開發版 `线路保护.app`
- 若 `线路保护.app/Contents/Resources/tools/source-root` 存在，代表它是開發機本地建置版；拷到新電腦會找不到舊機源碼路徑。
- 請一律使用 **GitHub Releases 獨立版 DMG**，或在源碼機以 `python3 scripts/build.py --dmg` 重新打包無 `source-root` 的可攜版 DMG。

## 8. 外部瀏覽器必測驗收網站（Stage 8）
完成全部設定後，在 **Google Chrome** 開啟以下檢測項目確認零洩漏：
- **Chrome 策略驗證**：網址列輸入 `chrome://policy`（確認 `WebRtcIPHandling`、`DnsOverHttpsMode`、`DefaultGeolocationSetting = 2` 三項皆生效）
- **出口 IP 與時區對比**：`https://whoer.net/` 或 `https://ipinfo.io/`（確認公網 IP、國家、時區與本機一致）
- **DNS 洩漏測試**：`https://browserleaks.com/dns` 或 `https://ipleak.net/`（不應出現任何中國大陸／本地運營商 DNS）
- **WebRTC 洩漏測試**：`https://browserleaks.com/webrtc`（不應出現真實公網或內網 IP）
- **IPv6 測試**：`https://test-ipv6.com/`（應顯示未偵測到 IPv6）

## 9. 防家寬 IP 送中自查 ＋ 輕微送中拉回方式
- **判斷是否送中**：訪問 `https://www.google.com/` 自動跳轉 `google.com.hk`、YouTube 提示所在地區不支援 Premium、或 Gemini / Google AI 報 `User location is not supported`。
- **最常見漏網來源**：
  1. Chrome 未設 `DefaultGeolocationSetting = 2` 或先前手動點過允許 `google.com` 定位。
  2. Google 帳號未關閉「時間軸（位置記錄）」（`https://myaccount.google.com/activitycontrols`）。
  3. 同一顆家寬 IP 被其他未關定位的設備共用，或國內 App 流量誤走家寬未直連。
- **拉回步驟**：
  1. 立刻斷開所有可能洩漏定位的設備與 App，確認四層定位（macOS 系統、Chrome 策略、Google 活動記錄、Meta 位置服務）皆關閉。
  2. 提交 Google 官方 IP 歸屬修正申請表單：
     `https://support.google.com/websearch/workflow/9308722`
  3. 在該家寬 IP 的乾淨電腦瀏覽器維持正常美區瀏覽與搜尋（必要時可搭配固定為家寬所在城市座標的虛擬定位，如 `Location Guard` Fixed Location 模式），一般 1～4 週逐步校正。

## 10. 清完本地 Claude 後重新登入仍跳回舊帳號
- **原因 1（最常見）**：雖然清了本機 6 層（Keychain、Desktop、CLI、HTTPStorages、Caches、Switch），但**系統預設瀏覽器**（Chrome / Safari / Edge）仍留著 `claude.ai`、`anthropic.com`、`console.anthropic.com` 的 Cookie 或舊 Google/Apple SSO 登入態，OAuth 跳轉時直接靜默帶回舊號。
  - **解法**：清空瀏覽器上述網域的全部 Cookie 與站點資料，或直接建立新的 Chrome Profile 作為專屬登入視窗。
- **原因 2**：`~/.zshrc` / `~/.zprofile` 裡寫死了舊的 `ANTHROPIC_API_KEY` 或 `CLAUDE_CODE_OAUTH_TOKEN`；重開終端前 `env` 仍會帶出舊值。
- **原因 3**：刪除 Keychain 後系統記憶體仍快取舊憑證，或先前有背景 Claude 進程沒關乾淨；務必在「所有 Claude 進程退出後」再執行 `claude_clean.sh --clean --yes`，必要時重啟一次 macOS 讓 `securityd` 完全釋放。

## 11. macOS Chrome `DefaultGeolocationSetting` 未出現在 `chrome://policy` 與本機 CDP 連線排查
- **為何 `WebRtcIPHandling` 與 `DnsOverHttpsMode` 生效，但 `DefaultGeolocationSetting` 在 `chrome://policy` 顯示空白？**
  - Chromium 在 macOS 透過 `PolicyLoaderMac` 檢查 `CFPreferencesAppValueIsForced`：用終端 `defaults write com.google.Chrome` 寫入的鍵因沒有企業 MDM `.mobileconfig` 描述檔，會被視為 `Recommended`（建議層級）。
  - `WebRtcIPHandling` 與 `DnsOverHttpsMode` 支援 `Recommended` 因此直接生效；但 `DefaultGeolocationSetting` 與 `GeolocationBlockedForUrls` 在 Chromium 裡屬於 **僅支援 Mandatory** 的策略，非 MDM 機台會被 Chrome 靜默忽略。
  - **正確解法**：執行 Stage 5 的 `node ./scripts/chrome_antipoison.mjs --apply`，直接透過本機 Chrome CDP 將 `chrome://settings/content/location` 設為「不允許網站查看你的位置」並刪除所有舊允許例外（無須 MDM、立即生效）。
- **為何 `curl http://127.0.0.1:9222/json/version` 返回 `404` 或讀取 `DevToolsActivePort` 報 `Operation not permitted`？**
  - 新版 Chrome 透過 `chrome://inspect/#remote-debugging` 開啟的除錯端點預設關閉 HTTP `/json/*` 列表，且 macOS TCC 會攔截終端讀取 `~/Library/Application Support/Google/Chrome/DevToolsActivePort`。
  - **正確連線方式**：直接用 Node.js v22+ 內建 `WebSocket` 連線 `ws://127.0.0.1:9222/devtools/browser`（`chrome_antipoison.mjs` 已內建此方式，且無須任何 npm 套件）。
- **本機同時開著測試用 Chrome（帶 `--user-data-dir`）與主 Chrome 怎麼辦？**
  - `chrome_antipoison.mjs --open-debug` 會自動從 `ps` 過濾掉 `--user-data-dir=` 與子進程，精準鎖定使用者日常登入帳號的主 Chrome PID 開啟除錯頁。
- **安全提醒**：全部防送中設定跑完後，務必回到 `chrome://inspect/#remote-debugging` **取消勾選**「Allow remote debugging for this browser instance」，關閉本機 `9222` 端口。

## 12. Claude Code / macOS 高頻防封避坑手冊（2026 年 12 月實證）
1. **Claude Code CLI 務必升級至 `v2.1.354+`（建議 `2.1.358+`）**：
   - 舊版（如 `2.1.332`～`2.1.348`）存在 macOS Keychain 併發刷新死鎖、休眠喚醒掉登、合蓋整夜重發長請求及殘留 `~/.claude/.oauth_refresh.lock` 引發持續 401 等問題；且 `2.1.354` 起新增發送 `anthropic-client-timezone` 請求頭，系統時區必須與出口 IP 一致。
   - **升級前先暫停 RouteGuard**：若 `claude` CLI 在 RouteGuard 受保護清單內，務必先在「线路保护」點「暫停保護」→ 執行 `claude update` → 再點「檢查並啟用」。
   - **掉登／401／429 急救紀律**：切勿恐慌連續狂點 `/login`！正確步驟：全退終端／IDE／桌面端 → `claude update` → 刪除殘留 `~/.claude/.oauth_refresh.lock` → 僅執行一次 `/login`。
2. **停用第三方 OAuth 額度監控與多開套殼（Anthropic 12/14 條款紅線）**：
   - 嚴禁讓 **`CodexBar`、`OpenUsage`、`Orca`** 等工具自動讀取 Keychain / `.credentials.json` 輪詢 `api.anthropic.com/api/oauth/usage`（`Orca` 預設開啟且走 Electron `net.fetch` 容易繞過終端代理，普通關閉不會停，必須點 **`Quit Completely`**）；查看額度一律改用官方內建 `/usage` 或 `/statusline`。
   - 嚴禁將個人 Pro / Max / Ultra 消費級訂閱 OAuth Token 接入 **`sub2api`、OpenClaw、OpenCode、Cline、Roo Code** 等第三方中轉或套殼工具（第三方工具僅限使用按量計費的官方 `ANTHROPIC_API_KEY`）。
   - 嚴禁透過腳本或讓模型自主在循環中批量呼叫 `claude` CLI / TUI。
3. **封堵蘋果生態與移動端漏點**：
   - 關閉系統 **iCloud 私密中轉（Private Relay）** 與 Safari/Mail「隱藏 IP 位址」，並在 Clash 規則封堵 `mask.icloud.com` / `mask-h2.icloud.com`（本 Skill 模板已內建），防止流量繞過家寬走 Cloudflare/Akamai 共享中繼 IP。
   - 日常避免在手機安裝或登入 Claude 官方 App（移動端內含 347 條設備／代理／GPU 採集器，遠重於 Mac CLI）；若為 App Store 訂閱必須使用 iPhone，務必關閉系統定位、iCloud 私密中轉與 Wi-Fi「限制 IP 位址追蹤」。
   - 所有關聯 Claude 的驗證／申訴郵件（含追蹤像素），**僅於已走美國家寬 TUN 的 Mac Chrome 中開啟**。
4. **換號防連坐與 Tailscale 隔離**：
   - 換新號前須完整執行 `claude_clean.sh --clean --yes` 清零 Keychain、`ant-did`、`ant-device-registry.json`、`~/.claude/telemetry`（防補發舊失敗遙測）與瀏覽器 `.anthropic.com`（`ajs_anonymous_id`）/`portal.anthropic.com`（`anthropic-device-id` / IndexedDB / LocalStorage）。
   - **換新號後嚴禁執行 `claude --resume`**，避免把舊被封號的 `session_id` 帶入新號觸發連坐；亦避免使用同機多號切換器在異常後直接互切。
   - 若多台機器以 **Tailscale** 互聯跑 Agent，除關閉 MagicDNS 與 Exit Node 外，應於 Tailscale 控制台配置 **ACL** 隔離測試機與存放憑證的主力機。

## 13. Tailscale 偷跑家寬、多機場容災與 Docker 容器代理防套娃（v2.4）
1. **為何 Tailscale 會突然偷跑數 GB 美國家寬流量？**
   - 僅設 `tun.route-exclude-address: [100.64.0.0/10]` 不夠！規則層的 `NETWORK,udp,REJECT` 會擋掉 Tailscale WireGuard UDP 打洞，逼迫 Tailscale 降級走 TCP 443 DERP 中繼並落入 `MATCH,PROXY` 燒光家寬流量。
   - **解法（v2.4 已內建）**：在 `NETWORK,udp,REJECT` 之前放行 `Tailscale.app`、`io.tailscale.ipn.macsys.network-extension`、`tailscaled` 及 `tailscale.com` / `tailscale.io` / `ts.net` 直連，並同步將這三個網域加入 `dns.fake-ip-filter`（避免拿到 `198.18.x.x` 破壞 STUN/P2P）與國內 DoH `nameserver-policy`。
2. **機場訂閱誤選「剩餘流量／套餐到期／免費節點」導致斷線**
   - 許多機場訂閱內含資訊節點，未過濾時會被 `fallback`/`url-test` 選中。v2.4 `build_clash_profile.py` 預設為所有 `--sub-url` 自動注入 `exclude-filter` 剔除資訊與免費節點，並支援重複傳入多個 `--sub-url` 合併為單一 `fallback` 高可用組。
3. **Docker 內獨立代理（`mihomo` / `sing-box` / `xray`）防二次套娃**
   - 容器內跑 REALITY（SNI 偽裝為其他網域）或 Hysteria2（UDP 無 TLS SNI）時，宿主機 Clash TUN 只看得到**純目的 IP**，光寫 `DOMAIN` 直連規則攔不住，會造成海外流量再繞一次宿主機家寬。
   - **解法**：針對容器對外的每個海外節點入口 IP，補上精準純 IP 規則：
     `AND,((PROCESS-NAME,com.docker.backend),(IP-CIDR,<入口IP>/32,no-resolve)),DIRECT`
4. **何時啟用 `--cn-geo-fallback`（安全國內兜底）？**
   - 全新電腦初次裝機建議維持預設 864 條零依賴白名單（不依賴 `geosite.dat`）；若已確認 `geosite.dat` 存在且日常使用大量冷門國內 OSS/CDN，可加 `--cn-geo-fallback` 啟用 `GEOSITE,cn,DIRECT` ＋ `GEOIP,CN,DIRECT,no-resolve` ＋ `nameserver-policy: geosite:cn`（**切忌省略 `,no-resolve`**，否則會觸發外網本地 DNS 解析洩漏）。
