#!/bin/zsh
# Read-only baseline & final verification audit for mac-env-hardening.
# Makes ZERO system modifications.
#
# Usage:
#   audit_env.sh [--mode full|basic] [--expected-tz America/Los_Angeles] [--check-ip] [--check-claude-clean] [--strict]

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MODE="full"
EXPECTED_TZ="America/Los_Angeles"
CHECK_IP=0
CHECK_CLAUDE_CLEAN=0
STRICT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)               MODE="${2:-full}"; shift 2 ;;
    --expected-tz)        EXPECTED_TZ="${2:-America/Los_Angeles}"; shift 2 ;;
    --check-ip)           CHECK_IP=1; shift ;;
    --check-claude-clean) CHECK_CLAUDE_CLEAN=1; shift ;;
    --strict)             STRICT=1; shift ;;
    -h|--help)
      echo "用法: audit_env.sh [--mode full|basic] [--expected-tz America/Los_Angeles] [--check-ip] [--check-claude-clean] [--strict]"
      exit 0
      ;;
    *) echo "未知參數: $1" >&2; exit 2 ;;
  esac
done

if [[ "$MODE" != "full" && "$MODE" != "basic" ]]; then
  echo "錯誤: --mode 必須為 full 或 basic" >&2
  exit 2
fi

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

ok()   { echo "  [PASS] $*"; PASS_COUNT=$((PASS_COUNT + 1)); }
warn() { echo "  [WARN] $*"; WARN_COUNT=$((WARN_COUNT + 1)); }
fail() { echo "  [FAIL] $*"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
info() { echo "  [INFO] $*"; }

# Parse tagged output lines ("PASS|msg", "WARN|msg", "FAIL|msg", "INFO|msg") from Python helpers
consume_tagged() {
  local line tag msg
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    tag="${line%%|*}"
    msg="${line#*|}"
    case "$tag" in
      PASS) ok "$msg" ;;
      WARN) warn "$msg" ;;
      FAIL) fail "$msg" ;;
      INFO) info "$msg" ;;
      *)    info "$line" ;;
    esac
  done
}

echo "================================================================"
echo " macOS 防洩漏與代理環境體檢報告 ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
echo " 模式: ${MODE} | 預期時區: ${EXPECTED_TZ} | 嚴格模式: ${STRICT}"
echo "================================================================"

echo ""
echo "[1] 硬體、系統與基礎依賴"
ARCH="$(uname -m)"
MACOS_VER="$(sw_vers -productVersion 2>/dev/null || echo unknown)"
if [[ "$ARCH" == "arm64" ]]; then
  ok "晶片架構: Apple Silicon ($ARCH)"
elif [[ "$ARCH" == "x86_64" ]]; then
  ok "晶片架構: Intel ($ARCH)（RouteGuard v1.0.10+ Universal 2 原生支援）"
elif [[ "$MODE" == "full" ]]; then
  fail "晶片架構: $ARCH（完整版 RouteGuard 支援 Apple Silicon arm64 與 Intel x86_64）"
else
  warn "晶片架構: $ARCH（僅適用基礎版）"
fi

MAJOR_VER="${MACOS_VER%%.*}"
if [[ "$MAJOR_VER" =~ ^[0-9]+$ && "$MAJOR_VER" -ge 14 ]]; then
  ok "macOS 版本: $MACOS_VER (>= 14)"
elif [[ "$MODE" == "full" ]]; then
  fail "macOS 版本: $MACOS_VER（完整版 RouteGuard 需 macOS 14+）"
else
  warn "macOS 版本: $MACOS_VER"
fi

if id -Gn | tr ' ' '\n' | grep -qx "admin"; then
  ok "目前帳號 ($(whoami)) 具備本機管理員權限"
else
  fail "目前帳號 ($(whoami)) 非管理員，無法安裝 Clash 服務模式或 RouteGuard"
fi

if xcode-select -p >/dev/null 2>&1; then
  PY_VER="$(/usr/bin/python3 --version 2>&1 || echo unknown)"
  ok "Xcode 命令行工具已安裝 ($PY_VER)"
else
  fail "Xcode 命令行工具未安裝（請執行: xcode-select --install）"
fi

echo ""
echo "[2] 地區、時區、定位、隱私與電源"
LOCALTIME_LINK="$(readlink /etc/localtime 2>/dev/null || echo unknown)"
CUR_TZ="${LOCALTIME_LINK#*zoneinfo/}"
if [[ "$CUR_TZ" == "$EXPECTED_TZ" ]]; then
  ok "系統時區: $CUR_TZ（符合預期 $EXPECTED_TZ）"
else
  fail "系統時區: $CUR_TZ（預期: $EXPECTED_TZ）"
fi

AUTO_TZ="$(defaults read /Library/Preferences/com.apple.timezone.auto Active 2>/dev/null || echo unknown)"
if [[ "$AUTO_TZ" == "0" ]]; then
  ok "自動依位置設定時區: 已關閉 (Active=0)"
else
  fail "自動依位置設定時區: $AUTO_TZ（必須關閉）"
fi

USER_LOCALE="$(defaults read -g AppleLocale 2>/dev/null || echo unknown)"
GLOBAL_COUNTRY="$(defaults read /Library/Preferences/.GlobalPreferences Country 2>/dev/null || echo unknown)"
if [[ "$GLOBAL_COUNTRY" == "US" && "$USER_LOCALE" == *"_US"* ]]; then
  ok "地區與語系: AppleLocale=$USER_LOCALE | Country=$GLOBAL_COUNTRY"
else
  warn "地區與語系: AppleLocale=$USER_LOCALE | Country=$GLOBAL_COUNTRY（若目標為美國，建議統一為 *_US / US）"
fi

if command -v swift >/dev/null 2>&1; then
  LOC_ENABLED="$(swift -e 'import CoreLocation; print(CLLocationManager.locationServicesEnabled())' 2>/dev/null || echo error)"
  if [[ "$LOC_ENABLED" == "false" ]]; then
    ok "系統定位服務 (CoreLocation): 已關閉 (false)"
  elif [[ "$LOC_ENABLED" == "true" ]]; then
    fail "系統定位服務 (CoreLocation): 仍開啟 (true)，請至「系統設定 → 隱私權與安全性 → 定位服務」關閉"
  else
    warn "無法透過 CoreLocation 讀取定位狀態（可能受終端沙盒限制）"
  fi
else
  warn "尚未安裝 swift/Xcode CLT，略過 CoreLocation 實測"
fi

FMM="$(defaults read /Library/Preferences/com.apple.FindMyMac FMMEnabled 2>/dev/null || echo unknown)"
SIRI="$(defaults read com.apple.assistant.support "Assistant Enabled" 2>/dev/null || echo unknown)"
ADS="$(defaults read com.apple.AdLib allowApplePersonalizedAdvertising 2>/dev/null || echo unknown)"
DIAG="$(defaults read "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory" AutoSubmit 2>/dev/null || echo unknown)"
SLEEP_DIS="$(pmset -g 2>/dev/null | awk '/SleepDisabled/{print $2}' || echo unknown)"
MAIL_NO_REMOTE="$(defaults read com.apple.mail-shared DisableURLLoading 2>/dev/null || echo unset)"
info "FindMyMac=$FMM | Siri=$SIRI | Apple個人化廣告=$ADS | 診斷回傳=$DIAG | Mail禁載遠圖=$MAIL_NO_REMOTE | SleepDisabled=$SLEEP_DIS"

echo ""
echo "[3] 網路介面、IPv6、系統代理與系統 DNS"
SERVICES_OUT="$(networksetup -listallnetworkservices 2>&1 || true)"
IN_SANDBOX=0
if echo "$SERVICES_OUT" | grep -qi "AuthorizationCreate"; then
  IN_SANDBOX=1
  warn "networksetup 受終端沙盒限制，改讀 preferences.plist 檢查 IPv6（完整驗收請於非沙盒執行）"
  consume_tagged <<< "$(/usr/bin/python3 - <<'PY'
import plistlib
from pathlib import Path
p = Path("/Library/Preferences/SystemConfiguration/preferences.plist")
if not p.is_file():
    print("WARN|無法讀取 preferences.plist")
else:
    data = plistlib.loads(p.read_bytes())
    for sid, svc in (data.get("NetworkServices") or {}).items():
        name = svc.get("UserDefinedName") or sid
        iface = (svc.get("Interface") or {}).get("DeviceName", "?")
        if (svc.get("Interface") or {}).get("HiddenConfiguration"):
            continue
        v6 = svc.get("IPv6") or {}
        if v6.get("__INACTIVE__"):
            print(f"PASS|介面 {name} ({iface}): IPv6 已停用")
        else:
            print(f"WARN|介面 {name} ({iface}): IPv6 為 {v6.get('ConfigMethod', 'Automatic')}（建議 -setv6off）")
PY
)"
else
  while IFS= read -r svc; do
    [[ -z "$svc" || "$svc" == \** ]] && continue
    v6_line="$(networksetup -getinfo "$svc" 2>/dev/null | grep -i '^IPv6:' || echo 'IPv6: unknown')"
    if echo "$v6_line" | grep -qi 'Off'; then
      ok "介面 ${svc}: ${v6_line}"
    else
      warn "介面 ${svc}: ${v6_line}（建議執行: networksetup -setv6off \"${svc}\"）"
    fi
  done <<< "$(echo "$SERVICES_OUT" | tail -n +2)"
fi

NWI_OUT="$(scutil --nwi 2>/dev/null || true)"
if echo "$NWI_OUT" | grep -q "No IPv6 states found"; then
  ok "系統即時 IPv6 狀態 (scutil --nwi): No IPv6 states found"
elif [[ "$IN_SANDBOX" -eq 1 || -z "$NWI_OUT" || "$NWI_OUT" == *"No network information"* ]]; then
  warn "無法讀取 scutil --nwi（受沙盒限制，請於非沙盒執行驗收）"
else
  fail "偵測到活躍的 IPv6 網路狀態，請檢查 scutil --nwi"
fi

PROXY_OUT="$(scutil --proxy 2>/dev/null || true)"
if echo "$PROXY_OUT" | grep -Eq '(HTTP|HTTPS|SOCKS|ProxyAutoConfig)Enable : 1'; then
  fail "系統代理仍為啟用狀態（純 TUN 模式必須關閉所有系統代理）"
elif [[ "$PROXY_OUT" == *"HTTPEnable : 0"* ]]; then
  ok "系統代理 (HTTP/HTTPS/SOCKS/PAC): 皆已關閉"
else
  warn "無法確認 scutil --proxy（受沙盒限制）"
fi

CLASH_UTUN="$(ifconfig -a 2>/dev/null | awk '/^utun[0-9]+:/{dev=$1} /198\.18\.0\.1/{print dev; exit}' | tr -d ':' || true)"

DNS_OUT="$(scutil --dns 2>/dev/null || true)"
if [[ -n "$DNS_OUT" && "$DNS_OUT" != *"No DNS configuration"* ]]; then
  consume_tagged <<< "$(DNS_OUT="$DNS_OUT" /usr/bin/python3 - "$CLASH_UTUN" <<'PY'
import ipaddress, os, re, subprocess, sys

clash_tun = (sys.argv[1] or "").strip()
raw = os.environ.get("DNS_OUT", "")
domestic_dns = {"114.114.114.114", "223.5.5.5", "223.6.6.6", "119.29.29.29", "180.76.76.76"}

main_section = raw.split("DNS configuration (for scoped queries)", 1)[0]
scoped_section = raw.split("DNS configuration (for scoped queries)", 1)[1] if "DNS configuration (for scoped queries)" in raw else ""

primary_ns = []
had_fail = False
had_warn = False

for block in re.split(r"(?m)^resolver #", main_section)[1:]:
    lines = block.splitlines()
    if not lines or not lines[0].strip().startswith("1"):
        continue
    if any(re.match(r"^\s*domain\s*:", ln) for ln in lines):
        continue
    nameservers = re.findall(r"^\s*nameserver\[\d+\]\s*:\s*(\S+)", block, re.M)
    if_match = re.search(r"^\s*if_index\s*:\s*\d+\s*\(([^)]+)\)", block, re.M)
    ifname = if_match.group(1).strip() if if_match else ""

    for ns in nameservers:
        primary_ns.append(ns)
        if ns == "100.100.100.100":
            print("FAIL|系統主預設 DNS（100.100.100.100）被 Tailscale MagicDNS 接管！請關閉「Use Tailscale DNS」（tailscale set --accept-dns=false）")
            had_fail = True
            continue
        if ifname.startswith("utun") and clash_tun and ifname != clash_tun:
            print(f"FAIL|系統主預設 DNS（{ns}）綁定至第三方 VPN 網卡 {ifname}，與 Clash TUN（{clash_tun}）衝突；請關閉該 VPN 的系統 DNS 接管")
            had_fail = True
            continue
        try:
            ip = ipaddress.ip_address(ns.split("%", 1)[0])
        except ValueError:
            continue
        if not ip.is_loopback and clash_tun:
            rcmd = ["/sbin/route", "-n", "get", "-inet6", str(ip)] if ip.version == 6 else ["/sbin/route", "-n", "get", str(ip)]
            try:
                rout = subprocess.run(rcmd, capture_output=True, text=True, timeout=3).stdout
            except Exception:
                rout = ""
            m_rif = re.search(r"^\s*interface:\s*(\S+)", rout, re.M)
            rif = m_rif.group(1) if m_rif else ""
            if rif.startswith("utun") and rif != clash_tun:
                print(f"FAIL|系統主預設 DNS（{ns}）正路由至第三方 VPN 網卡 {rif}，與 Clash TUN（{clash_tun}）衝突；請關閉該 VPN 的系統 DNS 接管")
                had_fail = True
                continue
        if ns in domestic_dns:
            print(f"WARN|系統主預設 DNS 含有國內公共 DNS（{ns}）；請確認未在網卡手動寫死國內 DNS 且 Clash TUN 已接管")
            had_warn = True

scoped_domestic = sorted({ns for ns in re.findall(r"^\s*nameserver\[\d+\]\s*:\s*(\S+)", scoped_section, re.M) if ns in domestic_dns})
if not had_fail and not had_warn:
    ns_desc = ", ".join(primary_ns) if primary_ns else "未列出"
    if clash_tun and "198.18.0.2" in primary_ns:
        print(f"PASS|系統主預設 DNS（{ns_desc} -> {clash_tun}）歸屬正常，未見第三方 VPN 接管或國內公共 DNS")
    else:
        print(f"PASS|系統主預設 DNS（{ns_desc}）未見第三方 VPN 接管或國內公共 DNS")
if scoped_domestic:
    print(f"INFO|物理網卡 scoped resolver 含國內 DHCP/靜態 DNS（{', '.join(scoped_domestic)}）；保護中由 PF 封鎖，平時建議設為 Empty")
PY
)"
else
  warn "無法讀取 scutil --dns（受沙盒限制）"
fi

echo ""
echo "[4] 衝突代理檢查 ＋ Clash Verge Rev 與 TUN 狀態"
CONFLICT_APPS=(
  "FlClash.app"
  "Clash Party.app"
  "Mihomo Party.app"
  "Clash Nyanpasu.app"
  "ClashX.app"
  "ClashX Pro.app"
  "Surge.app"
  "Shadowrocket.app"
  "V2RayU.app"
  "v2rayN.app"
)
FOUND_CONFLICT=0
for capp in "${CONFLICT_APPS[@]}"; do
  if [[ -d "/Applications/$capp" || -d "$HOME/Applications/$capp" ]]; then
    FOUND_CONFLICT=1
    cname="${capp%.app}"
    if pgrep -fi "$cname" >/dev/null 2>&1; then
      fail "衝突代理軟體正在運行: $capp（嚴禁以 $cname 替代 Clash Verge Rev；請先關閉其 TUN 與開機自啟並退出！）"
    else
      warn "本機安裝有其他代理軟體: $capp（目前未運行；切勿誤開造成雙 TUN 衝突，且不可替代 Clash Verge Rev）"
    fi
  fi
done
if [[ "$FOUND_CONFLICT" -eq 0 ]]; then
  ok "未偵測到衝突的第三方代理軟體（FlClash / Clash Party / ClashX 等）"
fi

VPN_COEXIST_APPS=(
  "Tailscale.app"
  "Cloudflare WARP.app"
  "WireGuard.app"
  "ZeroTier.app"
  "OpenVPN Connect.app"
)
for vapp in "${VPN_COEXIST_APPS[@]}"; do
  if [[ -d "/Applications/$vapp" || -d "$HOME/Applications/$vapp" ]]; then
    info "本機安裝有 VPN 軟體: $vapp（可與 Clash 共存，但務必關閉其系統 DNS 接管與 Exit Node）"
  fi
done

if [[ -d "/Applications/Clash Verge.app" ]]; then
  ok "Clash Verge.app 已安裝"
else
  fail "尚未安裝 /Applications/Clash Verge.app（不可用 FlClash 等其他代理跳過）"
fi

CLASH_SOCK="/var/run/clash-verge-service/users/$(id -u)/verge-mihomo.sock"
SOCK_OK=0
if [[ -S "$CLASH_SOCK" ]]; then
  SOCK_OK=1
  ok "Clash Verge 服務模式 socket 就緒 ($CLASH_SOCK)"
else
  fail "未偵測到 Clash Verge 服務模式 socket（請在 Clash Verge 設定中開啟服務模式）"
fi

if ifconfig -a 2>/dev/null | grep -q '198\.18\.0\.1'; then
  UTUN_DEV="$(ifconfig -a 2>/dev/null | awk '/^utun[0-9]+:/{dev=$1} /198\.18\.0\.1/{print dev; exit}' | tr -d ':')"
  if [[ "$SOCK_OK" -eq 1 ]]; then
    ok "Clash Verge TUN 虛擬網卡運行中: ${UTUN_DEV:-utun} (198.18.0.1)"
  else
    fail "偵測到 198.18.0.1 (${UTUN_DEV:-utun}) 但非 Clash Verge 服務模式建立（疑似被 FlClash 或其他代理佔用！）"
  fi
else
  fail "未偵測到 198.18.0.1 TUN 虛擬網卡（請確認 Clash Verge TUN 模式已開啟）"
fi

CLASH_DIR="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
if [[ -f "$CLASH_DIR/verge.yaml" ]]; then
  TUN_FLAG="$(grep -E '^enable_tun_mode:' "$CLASH_DIR/verge.yaml" | awk '{print $2}' || true)"
  SYSPROXY_FLAG="$(grep -E '^enable_system_proxy:' "$CLASH_DIR/verge.yaml" | awk '{print $2}' || true)"
  DNSOVR_FLAG="$(grep -E '^enable_dns_settings:' "$CLASH_DIR/verge.yaml" | awk '{print $2}' || true)"
  EXTCTRL_FLAG="$(grep -E '^enable_external_controller:' "$CLASH_DIR/verge.yaml" | awk '{print $2}' || true)"
  AUTOCLOSE_FLAG="$(grep -E '^auto_close_connection:' "$CLASH_DIR/verge.yaml" | awk '{print $2}' || true)"
  [[ "$TUN_FLAG" == "true" ]] && ok "verge.yaml: enable_tun_mode=true" || fail "verge.yaml: enable_tun_mode=${TUN_FLAG:-?}（應為 true）"
  [[ "$SYSPROXY_FLAG" == "false" ]] && ok "verge.yaml: enable_system_proxy=false" || fail "verge.yaml: enable_system_proxy=${SYSPROXY_FLAG:-?}（純 TUN 應為 false）"
  [[ "$DNSOVR_FLAG" == "false" ]] && ok "verge.yaml: enable_dns_settings=false（使用配置檔防漏 DNS）" || warn "verge.yaml: enable_dns_settings=${DNSOVR_FLAG:-?}（建議 false，避免蓋掉配置檔四層 DNS）"
  if [[ "$EXTCTRL_FLAG" == "false" || -z "$EXTCTRL_FLAG" ]]; then
    ok "verge.yaml: enable_external_controller=${EXTCTRL_FLAG:-default-off}（未開放外部 HTTP 控制口）"
  else
    warn "verge.yaml: enable_external_controller=$EXTCTRL_FLAG（建議關閉以防止本機網頁跨站操控 Clash）"
  fi
  if [[ "$AUTOCLOSE_FLAG" == "true" ]]; then
    ok "verge.yaml: auto_close_connection=true（切換節點自動斷開舊連線）"
  else
    warn "verge.yaml: auto_close_connection=${AUTOCLOSE_FLAG:-?}（建議開啟 true，避免切節點後殘留舊連線）"
  fi
else
  warn "無法讀取 verge.yaml（可能尚未初始化 Clash Verge 或受沙盒限制）"
fi

if [[ -f "$CLASH_DIR/clash-verge.yaml" ]]; then
  consume_tagged <<< "$(/usr/bin/python3 - "$CLASH_DIR/clash-verge.yaml" <<'PY'
import re, sys
from pathlib import Path
try:
    text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="ignore")
except OSError:
    print("WARN|無法讀取 clash-verge.yaml（可能受沙盒限制）")
    sys.exit(0)

def check(cond, ok_msg, bad_msg, sev="FAIL"):
    print(f"{'PASS' if cond else sev}|{ok_msg if cond else bad_msg}")

check(bool(re.search(r"(?m)^ipv6:\s*false\s*$", text)),
      "clash-verge.yaml: ipv6=false", "clash-verge.yaml: 未設 ipv6: false")
check(bool(re.search(r"(?m)^allow-lan:\s*false\s*$", text)),
      "clash-verge.yaml: allow-lan=false", "clash-verge.yaml: 未設 allow-lan: false")
check(bool(re.search(r"(?m)^find-process-mode:\s*always\s*$", text)),
      "clash-verge.yaml: find-process-mode=always", "clash-verge.yaml: 未設 find-process-mode: always（國內 App 進程分流將失效）")
check("enhanced-mode: fake-ip" in text and "dns-hijack:" in text,
      "clash-verge.yaml: fake-ip + dns-hijack 已啟用", "clash-verge.yaml: 缺少 fake-ip 或 dns-hijack")
check("IP-CIDR6,::/0,REJECT" in text,
      "clash-verge.yaml: 規則層 IP-CIDR6 ::/0 REJECT 已啟用", "clash-verge.yaml: 缺少規則層 IP-CIDR6,::/0,REJECT")
check("NETWORK,udp,REJECT" in text,
      "clash-verge.yaml: 海外 UDP 阻斷 (NETWORK,udp,REJECT) 已啟用", "clash-verge.yaml: 缺少 NETWORK,udp,REJECT")
has_bare_geoip = bool(re.search(r"(?m)^\s*-\s*['\"]?GEOIP,CN,DIRECT['\"]?\s*$", text))
has_nores_geoip = bool(re.search(r"(?m)^\s*-\s*['\"]?GEOIP,CN,DIRECT,no-resolve['\"]?\s*$", text))
if has_bare_geoip:
    print("WARN|clash-verge.yaml: 偵測到未帶 no-resolve 的 GEOIP,CN,DIRECT（會觸發外網本地 DNS 解析洩漏，請改為 GEOIP,CN,DIRECT,no-resolve 或嚴格白名單）")
elif has_nores_geoip:
    print("PASS|clash-verge.yaml: 使用安全國內兜底 (GEOIP,CN,DIRECT,no-resolve，不觸發外網本地解析)")
else:
    print("PASS|clash-verge.yaml: 無全域 GEOIP,CN,DIRECT 兜底（嚴格白名單模式）")
has_icloud_relay_blk = ("DOMAIN,mask.icloud.com,REJECT" in text and "DOMAIN,mask-h2.icloud.com,REJECT" in text)
check(has_icloud_relay_blk,
      "clash-verge.yaml: 已封堵 iCloud 私密中轉 (mask.icloud.com / mask-h2.icloud.com REJECT)",
      "clash-verge.yaml: 尚未封堵 mask.icloud.com / mask-h2.icloud.com（建議加入 REJECT 並關閉系統 iCloud 私密中轉，避免 Safari/Mail 繞過家寬）", sev="WARN")
if Path("/Applications/Tailscale.app").exists() or (Path.home() / "Applications/Tailscale.app").exists():
    has_ts_direct = ("io.tailscale.ipn.macsys.network-extension" in text or "DOMAIN-SUFFIX,tailscale.com,DIRECT" in text)
    check(has_ts_direct,
          "clash-verge.yaml: 已設定 Tailscale 進程／網域直連（防 UDP 被攔後走 DERP 偷跑家寬流量）",
          "clash-verge.yaml: 本機裝有 Tailscale 但未設直連規則（NETWORK,udp,REJECT 會迫使 Tailscale 改走 DERP 中繼偷跑家寬，請升級配置補齊直連與 fake-ip-filter）", sev="WARN")
PY
)"
else
  warn "無法讀取 clash-verge.yaml（可能尚未啟用配置或受沙盒限制）"
fi

echo ""
echo "[5] 瀏覽器防洩漏（Google Chrome）"
if [[ -d "/Applications/Google Chrome.app" ]]; then
  ok "Google Chrome.app 已安裝"
else
  fail "尚未安裝 /Applications/Google Chrome.app"
fi

CHROME_WEBRTC="$(defaults read com.google.Chrome WebRtcIPHandling 2>/dev/null || echo unset)"
CHROME_DOH="$(defaults read com.google.Chrome DnsOverHttpsMode 2>/dev/null || echo unset)"
CHROME_GEO="$(defaults read com.google.Chrome DefaultGeolocationSetting 2>/dev/null || echo unset)"
if [[ "$CHROME_WEBRTC" == "disable_non_proxied_udp" ]]; then
  ok "Chrome WebRtcIPHandling = disable_non_proxied_udp"
else
  fail "Chrome WebRtcIPHandling = $CHROME_WEBRTC（應設為 disable_non_proxied_udp）"
fi
if [[ "$CHROME_DOH" == "off" ]]; then
  ok "Chrome DnsOverHttpsMode = off"
else
  fail "Chrome DnsOverHttpsMode = $CHROME_DOH（應設為 off）"
fi
if [[ "$CHROME_GEO" == "2" ]]; then
  ok "Chrome defaults DefaultGeolocationSetting = 2（已寫入 plist；非 MDM Mac 須搭配 Stage 5 chrome_antipoison.mjs 設定 chrome://settings/content/location 才會真正封鎖）"
else
  fail "Chrome DefaultGeolocationSetting = $CHROME_GEO（應設為 2 並於 Stage 5 鎖定 chrome://settings/content/location 以防家寬 IP 送中）"
fi
CHROME_GEO_BLK="$(defaults read com.google.Chrome GeolocationBlockedForUrls 2>/dev/null || true)"
if echo "$CHROME_GEO_BLK" | grep -q 'google\.com' && echo "$CHROME_GEO_BLK" | grep -q 'facebook\.com'; then
  ok "Chrome defaults GeolocationBlockedForUrls 已寫入 Google / Meta 清單"
else
  warn "Chrome GeolocationBlockedForUrls 未完整設定（建議補寫並搭配 chrome_antipoison.mjs 清空網站定位允許清單）"
fi

echo ""
echo "[6] Santa 與 線路保護（RouteGuard）"
if [[ -d "/Applications/Santa.app" ]]; then
  ok "Santa.app 已安裝"
  SE_OUT="$(systemextensionsctl list 2>&1 || true)"
  if echo "$SE_OUT" | grep -q 'com\.northpolesec\.santa\.daemon.*\[activated enabled\]'; then
    ok "Santa 端點安全系統擴展: activated enabled"
  elif [[ "$IN_SANDBOX" -eq 1 ]] && plutil -p /Library/SystemExtensions/db.plist 2>/dev/null | grep -q 'com.northpolesec.santa.daemon'; then
    ok "Santa 端點安全系統擴展: activated_enabled（由 db.plist 讀取）"
  elif [[ "$IN_SANDBOX" -eq 1 ]] || echo "$SE_OUT" | grep -qiE 'operation not permitted|sandbox|not permitted|could not connect' || [[ -z "$SE_OUT" ]]; then
    warn "無法透過 systemextensionsctl 查詢 Santa 擴展（受沙盒限制，請於非沙盒終端複檢）"
  else
    fail "Santa 系統擴展未啟用（請至「一般 → 登入項目與延伸功能」開啟）"
  fi
  SANTA_OUT="$(/Applications/Santa.app/Contents/MacOS/santactl status --json 2>&1 || true)"
  if echo "$SANTA_OUT" | grep -q '"daemon"'; then
    ok "Santa 完全磁碟取用權限 (FDA): 已授權且 daemon 正常回應"
  elif [[ "$IN_SANDBOX" -eq 1 ]]; then
    warn "無法透過 santactl 查詢 Santa daemon（受沙盒限制，請以非沙盒執行複檢）"
  else
    fail "Santa 無法回應 santactl（請檢查「完全磁碟取用權限」是否開啟）"
  fi
else
  if [[ "$MODE" == "full" ]]; then
    fail "未安裝 /Applications/Santa.app（完整版必裝）"
  else
    info "未安裝 Santa.app（基礎版可略過）"
  fi
fi

RG_SYS="/Applications/线路保护.app"
RG_USR="$HOME/Applications/线路保护.app"
RG_APP=""
if [[ -d "$RG_SYS" && -d "$RG_USR" ]]; then
  fail "同時存在兩份 线路保护.app（$RG_SYS 與 $RG_USR）！極易誤開舊版導致後台降級，請退出後刪除 $RG_USR 僅留系統應用程式一份"
  RG_APP="$RG_SYS"
elif [[ -d "$RG_SYS" ]]; then
  RG_APP="$RG_SYS"
elif [[ -d "$RG_USR" ]]; then
  RG_APP="$RG_USR"
  warn "线路保护.app 位於 $RG_USR 而非 /Applications，建議統一移至 /Applications/线路保护.app 避免重複副本"
fi

if [[ -n "$RG_APP" ]]; then
  RG_VER="$(defaults read "$RG_APP/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown)"
  RG_BUILD="$(defaults read "$RG_APP/Contents/Info" CFBundleVersion 2>/dev/null || echo unknown)"
  ok "线路保护.app 已安裝: $RG_APP (v${RG_VER} / build ${RG_BUILD})"
  if [[ -f "$RG_APP/Contents/Resources/tools/source-root" ]]; then
    warn "偵測到開發版標記 source-root（若為新機請改用獨立 DMG 安裝）"
  fi
  if [[ -S "/var/run/local.routeguard/control.sock" ]]; then
    consume_tagged <<< "$(/usr/bin/python3 - "$MODE" <<'PY'
import json, socket, sys
mode = sys.argv[1]
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect("/var/run/local.routeguard/control.sock")
    s.sendall(b'{"action":"status"}\n')
    data = b""
    while b"\n" not in data:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    st = json.loads(data)
    phase = st.get("phase", "UNKNOWN")
    rev = st.get("recoveryRevision")
    rev_txt = f"REV {rev}" if rev is not None else "REV ?"
    apps = len(st.get("protectedApps") or [])
    expected_ip = st.get("expectedIP") or "未設定"
    client_id = (st.get("proxyClient") or {}).get("id") or "unknown"
    failed = [c.get("id") for c in (st.get("checks") or []) if c.get("status") == "failed"]
    if client_id not in ("clash-verge", "unknown"):
        print(f"FAIL|RouteGuard 綁定的代理端是 {client_id} 而非 clash-verge！")
    if phase == "GUARDED":
        print(f"PASS|RouteGuard 運行狀態: {phase} ({rev_txt}) | 代理端: {client_id} | 預期出口: {expected_ip} | 受保護目標數: {apps}")
    else:
        last_reason = (st.get("lastFault") or {}).get("reason") or "無"
        sev = "FAIL" if mode == "full" else "WARN"
        print(f"{sev}|RouteGuard 目前狀態: {phase} ({rev_txt}，非 GUARDED) | 預期出口: {expected_ip} | 受保護目標數: {apps} | 最近故障: {last_reason}")
    if isinstance(rev, int) and rev < 64:
        print(f"WARN|RouteGuard 後台版本偏舊（REV {rev} < 64 / v1.0.10）；建議更新至 v1.0.10+ 以啟用 Universal 2 雙架構、高負載防誤殺續租、通用虛擬組網放行與全網段 VPN DNS 偵測")
    if failed:
        print(f"FAIL|RouteGuard 失敗檢查項: {', '.join(failed)}")
except PermissionError as e:
    print(f"WARN|無法查詢 RouteGuard control.sock（受沙盒限制）: {e}")
except Exception as e:
    print(f"WARN|無法查詢 RouteGuard control.sock: {e}")
PY
)"
  else
    if [[ "$MODE" == "full" ]]; then
      fail "尚未安裝或啟動 RouteGuard 後台服務（請在 App 內點擊「安裝後台保護服務」）"
    else
      info "未啟動 RouteGuard 後台服務（基礎版可略過）"
    fi
  fi
else
  if [[ "$MODE" == "full" ]]; then
    fail "未安裝 /Applications/线路保护.app（完整版必裝）"
  else
    info "未安裝 线路保护.app（基礎版可略過）"
  fi
fi

echo ""
echo "[7] Claude 風控專項檢查（CLI 版本 / 高危額度監控 / 鎖檔）"
consume_tagged <<< "$(/usr/bin/python3 - <<'PY'
import os, re, subprocess
from pathlib import Path

MIN_SAFE_CC = (2, 1, 354)

def parse_ver(s: str):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(int(x) for x in m.groups()) if m else None

def safe_exists(p: Path) -> bool:
    try:
        return p.exists()
    except OSError:
        return False

def safe_is_dir(p: Path) -> bool:
    try:
        return p.is_dir()
    except OSError:
        return False

def safe_is_file(p: Path) -> bool:
    try:
        return p.is_file()
    except OSError:
        return False

home = Path.home()
found_cli = False

# 1a. Standalone Claude Code CLI
cli_candidates = []
for p in [home / ".local/bin/claude", Path("/opt/homebrew/bin/claude"), Path("/usr/local/bin/claude")]:
    if safe_exists(p):
        cli_candidates.append(p)
seen_real = set()
for cli in cli_candidates:
    try:
        rp = str(cli.resolve())
    except Exception:
        rp = str(cli)
    if rp in seen_real:
        continue
    seen_real.add(rp)
    found_cli = True
    try:
        out = subprocess.run([str(cli), "--version"], capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        out = ""
    ver = parse_ver(out) or parse_ver(rp)
    if ver is None:
        print(f"INFO|偵測到獨立 Claude Code CLI ({cli})，未能解析版本號")
    elif ver >= MIN_SAFE_CC:
        print(f"PASS|獨立 Claude Code CLI 版本安全: {'.'.join(map(str, ver))} (>= 2.1.354)")
    else:
        print(f"WARN|獨立 Claude Code CLI 版本偏舊: {'.'.join(map(str, ver))} (< 2.1.354，舊版存在 macOS Keychain 併發刷新與休眠鎖死風險；升級前請先暫停 RouteGuard 再執行 claude update)")

# 1b. Claude Desktop embedded Claude Code CLI
desk_cc_dir = home / "Library/Application Support/Claude/claude-code"
try:
    if desk_cc_dir.is_dir():
        vers = []
        for d in desk_cc_dir.iterdir():
            v = parse_ver(d.name)
            if v and d.is_dir():
                vers.append(v)
        if vers:
            found_cli = True
            latest = max(vers)
            if latest >= MIN_SAFE_CC:
                print(f"PASS|Claude Desktop 內建 CLI 版本安全: {'.'.join(map(str, latest))} (>= 2.1.354)")
            else:
                print(f"WARN|Claude Desktop 內建 CLI 版本偏舊: {'.'.join(map(str, latest))} (< 2.1.354，請更新 Claude.app)")
except PermissionError:
    print("INFO|受沙盒限制無法讀取 ~/Library/Application Support/Claude/claude-code（請於非沙盒複檢）")

if not found_cli:
    print("INFO|本機未偵測到 Claude Code CLI（略過版本比對）")

# 2. High-risk third-party OAuth quota monitors / polling wrappers
risk_apps = [
    ("CodexBar", "CodexBar.app"),
    ("OpenUsage", "OpenUsage.app"),
    ("Orca", "Orca.app"),
    ("ClaudeBar", "ClaudeBar.app"),
    ("ClaudeMeter", "ClaudeMeter.app"),
    ("UsageBar", "UsageBar.app"),
    ("CodeQuota", "CodeQuota.app"),
    ("QuotaBar", "QuotaBar.app"),
    ("LimitBar", "LimitBar.app"),
    ("Throttle", "Throttle.app"),
    ("Magpie", "Magpie.app"),
]
try:
    ps_txt = subprocess.run(["ps", "-axo", "comm="], capture_output=True, text=True, timeout=4).stdout
except Exception:
    ps_txt = ""

hit_risk = 0
for label, bundle in risk_apps:
    installed = safe_exists(Path("/Applications") / bundle) or safe_exists(home / "Applications" / bundle)
    running = bool(re.search(rf"(^|/){re.escape(label)}(\.app|$|\s)", ps_txt, re.I | re.M))
    if running:
        hit_risk += 1
        print(f"WARN|偵測到高危第三方額度監控／多開工具運行中: {bundle}（Anthropic 12/14 條款禁止第三方讀取 OAuth 輪詢；請關閉其 Claude 整合並點 Quit Completely 徹底退出，改用官方 /usage）")
    elif installed:
        hit_risk += 1
        print(f"WARN|本機安裝有高危第三方額度監控／多開工具: {bundle}（目前未運行；切勿啟用其 Claude OAuth 自動輪詢）")

if hit_risk == 0:
    print("PASS|未偵測到高危第三方 Claude 額度監控工具（CodexBar / OpenUsage / Orca / Magpie 等）")

# 3. Claude Switch multi-account sharing caution
cs_profiles = home / ".claude-switch/profiles"
try:
    if cs_profiles.is_dir():
        profs = [p.name for p in cs_profiles.iterdir() if p.is_dir() and not p.name.startswith(".")]
        if len(profs) >= 2:
            print(f"WARN|偵測到 Claude Switch 存有 {len(profs)} 個帳號快照（同機多號共用 Keychain 與設備指紋具連坐風險；任一號異常切勿直接互切，須跑 claude_clean.sh）")
except PermissionError:
    pass

# 4. Stale .oauth_refresh.lock deadlock check
oauth_lock = home / ".claude/.oauth_refresh.lock"
if safe_exists(oauth_lock):
    print("WARN|偵測到殘留鎖檔 ~/.claude/.oauth_refresh.lock（易導致所有請求持續 401 死鎖；請全退 Claude 進程後刪除該鎖檔再單次 /login，切勿連續狂點）")
else:
    print("PASS|無殘留 ~/.claude/.oauth_refresh.lock 認證鎖檔")

# 5. Claude Code Bash(security:*) Keychain deny-rule check
settings_file = home / ".claude/settings.json"
if found_cli or safe_is_file(settings_file):
    try:
        import json
        sdata = json.loads(settings_file.read_text(encoding="utf-8")) if settings_file.is_file() else {}
        deny_list = ((sdata.get("permissions") or {}).get("deny") or []) if isinstance(sdata, dict) else []
        if "Bash(security:*)" in deny_list:
            print("PASS|~/.claude/settings.json 已設定鑰匙圈防越權規則: Bash(security:*)")
        else:
            print("INFO|~/.claude/settings.json 尚未設定 Bash(security:*) 拒絕規則（可執行 harden_system.sh --claude-guard 自動寫入，防止 Agent 誤讀鑰匙圈）")
    except Exception:
        pass

# 6. ANTHROPIC_BASE_URL telemetry split check
if os.environ.get("ANTHROPIC_BASE_URL") and os.environ.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") != "1":
    print("WARN|偵測到 ANTHROPIC_BASE_URL 但未設 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1（背景遙測與更新流量仍會直連官方導致特徵割裂）")
PY
)"

if [[ "$CHECK_IP" -eq 1 ]]; then
  echo ""
  echo "[8] 即時外網出口 IP 與時區一致性檢查"
  IP_JSON="$(curl -fsS --max-time 8 https://ipinfo.io/json 2>/dev/null || true)"
  if [[ -n "$IP_JSON" ]]; then
    consume_tagged <<< "$(/usr/bin/python3 - "$IP_JSON" "$CUR_TZ" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
local_tz = sys.argv[2]
ip = data.get("ip", "?")
city = data.get("city", "?")
region = data.get("region", "?")
country = data.get("country", "?")
org = data.get("org", "?")
ip_tz = data.get("timezone", "?")
print(f"INFO|公網出口 IP: {ip} | 地區: {city}, {region}, {country} | 營運商: {org}")
if ip_tz == local_tz:
    print(f"PASS|出口 IP 時區 ({ip_tz}) 與系統時區 ({local_tz}) 完全一致")
else:
    print(f"FAIL|出口 IP 時區 ({ip_tz}) 與系統時區 ({local_tz}) 不一致！請將系統時區對齊為 {ip_tz}")
PY
)"
  else
    IP_FALLBACK="$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)"
    if [[ -n "$IP_FALLBACK" ]]; then
      info "公網出口 IP: $IP_FALLBACK（ipinfo.io 無法取得地理資訊）"
    else
      fail "無法連網查詢目前公網出口 IP"
    fi
  fi
fi

if [[ "$CHECK_CLAUDE_CLEAN" -eq 1 ]]; then
  echo ""
  echo "[9] 本地 Claude 殘留歸零檢查"
  if [[ -x "$SCRIPT_DIR/claude_clean.sh" ]]; then
    if "$SCRIPT_DIR/claude_clean.sh" --audit --strict >/dev/null 2>&1; then
      ok "本地 6 層 Claude 殘留掃描已歸零（Keychain / Desktop / CLI / 系統快取 / Switch / 環境變數）"
    else
      fail "偵測到尚未清除的本地 Claude 殘留，請執行 ./scripts/claude_clean.sh --audit 檢視明細"
    fi
  else
    warn "找不到 $SCRIPT_DIR/claude_clean.sh"
  fi
fi

echo ""
echo "================================================================"
echo " 彙總: PASS=${PASS_COUNT} | WARN=${WARN_COUNT} | FAIL=${FAIL_COUNT}"
echo "================================================================"

if [[ "$STRICT" -eq 1 && "$FAIL_COUNT" -gt 0 ]]; then
  exit 1
fi
exit 0
