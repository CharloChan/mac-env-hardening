# 模式 F：iOS 手機臨時訂閱 Claude 專項配置與護航手冊

> **定位**：專為「**iPhone 只做 10 分鐘一次性通道，完成 App Store 下載 Claude ＋ Apple IAP 訂閱，訂完立刻卸載，日後僅補美區禮品卡自動續費**」設計。  
> 不折騰複雜的 24 小時手機防送中、不掛普通機場、不載入 20 MB Geo 資料庫（避開 iOS 50 MB 記憶體牆），100% 聚焦在**同時通過 Apple 支付風控 ＋ Anthropic 帳號風控**。

---

## 一、為何不能照搬 Mac 配置？（4 條設計鐵律）

1. **Apple 流量 100% 走美區家寬（嚴禁 `apple.com DIRECT`）**
   - Mac 為了省流量會將 Apple 設為直連；但 iPhone 訂閱時若 Apple 直連，會導致「美區 Apple ID 在大陸 IP 兌換美金禮品卡／購買美區內購」，極易觸發 Apple **「無法完成購買（Your purchase could not be completed）」** 甚至鎖號凍結餘額。
   - 本模組所有配置皆強制將 App Store、iTunes、Apple ID、IAP 與 Claude 全數走與 Mac **完全相同的美區家寬雙跳節點**（全程下載 Claude ＋ 訂閱僅耗約 100 MB）。
2. **嚴禁用 Mac 開 Wi-Fi HTTP 代理湊合，也嚴禁用普通機場**
   - Mac 開局域網代理會破壞 `allow-lan: false` 安全紅線，且 iOS HTTP Proxy 無法接管 App Store 底層連線、UDP 與 DNS。
   - 普通機場高欺詐分 IP 會同時提高 Apple 拒付率與 Anthropic 跨 IP 割裂風控。
3. **硬核防漏底線**：鎖定純 IPv4（`::/0` 拒連）、封堵 `mask.icloud.com / mask-h2.icloud.com`（防 iCloud 私密中轉搶路）、阻斷外網 UDP/QUIC（防 SOCKS5 無 UDP 卡轉圈）、遠端 DoH 強制走家寬 `PROXY`。
4. **絕不經第三方公網訂閱轉換站**：全部由 `scripts/build_ios_claude_sub.py` 在 Mac 本機離線產出，透過 **AirDrop** 或 **本機區網一次性 QR Code（下載完成即自動關服銷毀）** 傳進 iPhone。

---

## 二、iOS 代理軟體選型（三選一）

| 軟體 | 費用 | 適用情況 | 特點 |
| :--- | :--- | :--- | :--- |
| **`sing-box MT`**（首推預設） | **\$0 免費**（美區 App Store） | 沒買過付費代理、想最省事免費搞定 | 官方新版（已取代舊版 `sing-box VT`）；單一 1.12–1.14+ JSON 檔內建 `"detour"` 雙跳零手動點；下載免費 App 本身還能替新美區 Apple ID 做熱身。 |
| **Stash** | \$3.99 | 手機原本已購買 Stash | 單一 YAML 檔內建 `dialer-proxy` 雙跳、修正版 `follow-rule: true` 防漏 DNS 與 QUIC 封鎖，匯入即用。 |
| **Shadowrocket（小火箭）** | \$2.99 | 手機原本已購買小火箭 | 輸出原生防漏 `.conf`（含 `close-if-proxy-chain-missing = true` 斷鏈拒連保護）＋雙跳節點快速匯入，手動 3 步點選「代理通過」即可。 |

---

## 三、Step 1：在 Mac 本機生成 iOS 訂閱專用配置

沿用 Mac 端相同的 `--front`（前置節點）與 `--landing`（美區家寬落地節點）：

```zsh
# 1. 首推：免費 sing-box MT 單檔 JSON（純美區家寬全局，僅放行區域網）
/usr/bin/python3 ./scripts/build_ios_claude_sub.py \
  --front "<前置節點>" --landing "<落地美區家寬>" \
  --client singbox \
  -o "$HOME/Downloads/ios-claude-sub-singbox.json"

# 2. 若想直接用 iPhone 相機同 Wi-Fi 掃碼匯入（不走公網，拉取完自動關服）
/usr/bin/python3 ./scripts/build_ios_claude_sub.py \
  --front "<前置節點>" --landing "<落地美區家寬>" \
  --client singbox --serve-qr

# 3. 選配：改產出 Stash 或 Shadowrocket（或 --client all 一次產全）
/usr/bin/python3 ./scripts/build_ios_claude_sub.py \
  --front "<前置節點>" --landing "<落地美區家寬>" \
  --client stash -o "$HOME/Downloads/ios-claude-sub-stash.yaml"

/usr/bin/python3 ./scripts/build_ios_claude_sub.py \
  --front "<前置節點>" --landing "<落地美區家寬>" \
  --client shadowrocket --serve-qr
```

> **主力機防背景耗流選配**：若這台 iPhone 背景常駐微信／百度網盤同步且擔心那 10 分鐘偷跑流量，可加上 `--keep-cn-bg-direct`（僅放行極少數國內背景 App，**Apple 與 Claude 仍 100% 強制走美區家寬**）。

---

## 四、Step 2：下載代理軟體並匯入配置

### 1. 只切換 App Store 美區帳號（不動系統 iCloud！）
- 打開 iPhone **App Store** → 點右上角頭像 → 滑到最底點 **「登出」** → 登入你的**獨享美區 Apple ID**（**嚴禁**從系統「設定」最頂部登出 iCloud，也**嚴禁使用共享號**）。
- 帳單地址請設為**美國免稅州**（例如 Oregon 奧勒岡 / Delaware 德拉瓦 / Montana 蒙大拿），省下 7%～10% 消費稅且合規不易觸發審核。
- 若選首推免費方案，直接在美區 App Store 搜尋並免費下載 **`sing-box MT`**（開發者：Metamerism LLC）。

### 2. 將配置傳入 iPhone（二選一）
- **方式 A（AirDrop 最穩）**：Mac 找到 `~/Downloads/ios-claude-sub-*` → 右鍵「分享 → AirDrop」傳到 iPhone。
- **方式 B（區網一次性 QR Code）**：在 Mac 執行上述帶 `--serve-qr` 指令 → iPhone 連同一個 Wi-Fi，用內建「相機」掃描終端 QR Code 在 Safari 開啟下載（下載完 Mac 端自動關閉銷毀）。

### 3. 各軟體匯入與啟動步驟
- **`sing-box MT`（0 手動綁鏈）**：
  1. AirDrop 傳送 `.json`（或 Safari 下載後點分享）→ 選「拷貝到 `sing-box MT`」或於 `sing-box MT` 內點 `Profiles → + → Create Manually → Type: Local → Import` 選取 `ios-claude-sub-singbox.json` 並儲存。
  2. 回到 `Dashboard` 選中該 Profile → 開啟 VPN 開關（首次需點「允許」加入 VPN 配置）。
- **Stash（0 手動綁鏈）**：
  1. AirDrop / Safari 下載 `ios-claude-sub-stash.yaml` → 選擇「用 Stash 開啟」覆寫匯入。
  2. 首頁確認選中該配置並開啟開關。
- **Shadowrocket 小火箭（固定 3 步綁鏈）**：
  1. 若用 `--serve-qr` 打開本機區網頁面，依序點頁面上的 **「一鍵匯入小火箭配置 (.conf)」**（並設為啟用）與 **「一鍵匯入小火箭雙跳節點」**（或手動匯入 `ios-claude-sub-shadowrocket.conf` 與兩個節點）。
  2. 回到首頁，點 **`落地节点` 右側 `ⓘ`** → 往下滑找到 **「代理通過（Proxy Through / 鏈式代理）」** → 選擇 **`前置节点`** → 右上角點 **「儲存」**。
  3. 首頁點選 **`落地节点`**（左側出現小圓點），確認「全域路由」設為 **「配置（Config）」** → 打開頂部連接開關。

---

## 五、Step 3：核對出口 IP ＋ 臨時環境對齊（必檢！）

在動手兌換禮品卡與下載 Claude **之前**，請先在 iPhone 確認以下 4 點：
1. **核對出口 IP 一致性**：用 iPhone Safari 打開 `https://ipinfo.io/json`，確認 `ip` 與你 Mac 上跑 `audit_env.sh --check-ip` 的**美區家寬 IP 一字不差**，且打開 `https://ipleak.net` 確認無 IPv6 洩漏、DNS 顯示美國（Cloudflare）。
2. **暫時對齊時區**：iPhone「設定 → 一般 → 日期與時間」→ 暫時關閉「自動設定」→ 手動選取與家寬出口一致的美國城市時區（例如 `Los Angeles`）。
3. **暫關 iCloud 私密中轉**：若有訂閱 iCloud+，請至「設定 → Apple 帳號 → iCloud → 私密中轉」確認已關閉（配置檔也會同步封堵 `mask.icloud.com` 雙重保險）。
4. **關閉 Wi-Fi 輔助**：「設定 → 行動服務」滑到最底關閉「Wi-Fi 輔助」，防止訊號波動瞬間切回大陸 5G 裸連。

---

## 六、Step 4：兌換禮品卡 → 下載 Claude → 完成訂閱

1. **掛著美區家寬兌換禮品卡**：
   - 僅使用正規通路購買的**美區正規白卡**（如 Apple 官網自購 / 正規外幣卡／美區 PayPal），**嚴禁廉價黑卡**（必封 Apple ID 連帶回收 Claude 訂閱）。
   - 打開 App Store → 右上角頭像 → **「兌換禮品卡或代碼」** → 確認帳戶餘額足夠（免稅州剛好覆蓋 \$20 Pro 或 \$100 / \$200 Max）。
   - *新註冊不滿 24 小時的美區 ID*：先免費下載 `sing-box MT` 與 `Claude` 作為正常熱身，避免剛建號一分鐘內就衝 \$100/\$200 大額內購觸發 Apple 人工風控。
2. **下載並登入 Claude**：
   - 在美區 App Store 搜尋下載 **Claude**（開發者：Anthropic PBC）。
   - 打開 Claude → 使用你 **Mac 上將要使用的同一個 Email／Google 帳號**登入。
   - **切勿點擊「使用 Apple 登入並隱藏電子郵件」**，避免與美區 Apple ID 郵箱綁死導致 Mac 端網頁與 Claude Code CLI 難以管理。
3. **完成 Apple IAP 訂閱**：
   - 選擇 Pro 或 Max 方案並以 Apple ID 餘額確認付款。
   - 若扣款成功但 App 介面未立刻變身，**只點一次「恢復購買（Restore Purchases）」靜候 1～2 分鐘**，切忌短時間重複狂點或反覆登出登入。
   - **一號一 ID 原則**：不要用同一個美區 Apple ID 給多個不同 Claude 帳號輪流開通訂閱（收據綁定 Apple ID，會互相頂掉並觸發關聯批發號風控）。

---

## 七、Step 5：回 Mac 驗收 ＋ 手機徹底卸載收尾

1. **先在 Mac（同美區家寬 IP）驗收**：開啟 `claude.ai` 或終端執行 `claude`，確認帳戶方案已正確顯示 `Pro` / `Max`。
2. **立即卸載 iPhone 上的 Claude App**：長按桌面 Claude 圖示直接刪除，杜絕日後在日常國內網路誤點打開或背景刷新 Token 造成「美區剛訂、隔天大陸直連」的異常特徵。
3. **關閉手機代理與恢復日常設定**：
   - 關閉 `sing-box MT` / `Stash` / `Shadowrocket` 開關（**保留該軟體與配置不要刪**，留待日後充禮品卡續費時開啟 1 分鐘即可）。
   - 將 iPhone「日期與時間」恢復自動設定。
   - 回到 App Store 登出美區 ID、切回日常帳號（**切回國區 App Store 不會取消已開通的訂閱**，自動續費在 Apple 伺服器端照常運行）。
4. **清理 Mac 暫存檔**：
   ```zsh
   rm -f "$HOME"/Downloads/ios-claude-sub-*
   ```

---

## 八、Step 6：日後補充禮品卡自動續費鐵律（1 分鐘防封操作）

往後每逢帳單扣款日前，需要替這個美區 Apple ID 補充美區禮品卡餘額時：
1. **切勿直接連中國大陸網路裸兌換美區禮品卡！**
2. 打開 iPhone 裡保留的 **`sing-box MT`**（或 Stash / 小火箭）→ 打開開關連上這條**美區家寬**（約 1 分鐘）。
3. App Store 暫切回該美區 Apple ID → 兌換正規美區禮品卡 → 確認餘額已入帳。
4. **立刻關閉代理**、App Store 切回日常帳號——**全程無須重新下載或打開 Claude App**，扣款日 Apple 會直接從餘額自動續費。
