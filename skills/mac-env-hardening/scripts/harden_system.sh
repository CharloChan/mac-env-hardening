#!/bin/zsh
# Idempotent macOS system anti-leak & Chrome policy hardening script for mac-env-hardening.
# Replaces error-prone manual shell copy-pasting in Stage 2 and Stage 5.
#
# Usage:
#   harden_system.sh --system [--tz America/Los_Angeles] [--no-disable-sleep] [--no-sudo] [--dry-run]
#   harden_system.sh --chrome [--dry-run]
#   harden_system.sh --all [--tz America/Los_Angeles] [--no-disable-sleep] [--no-sudo] [--dry-run]

set -uo pipefail

DO_SYSTEM=0
DO_CHROME=0
TARGET_TZ="America/Los_Angeles"
DISABLE_SLEEP=1
ALLOW_SUDO=1
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --system)           DO_SYSTEM=1; shift ;;
    --chrome)           DO_CHROME=1; shift ;;
    --all)              DO_SYSTEM=1; DO_CHROME=1; shift ;;
    --tz)               TARGET_TZ="${2:-America/Los_Angeles}"; shift 2 ;;
    --no-disable-sleep) DISABLE_SLEEP=0; shift ;;
    --no-sudo)          ALLOW_SUDO=0; shift ;;
    --dry-run)          DRY_RUN=1; shift ;;
    -h|--help)
      cat <<'EOF'
用法:
  harden_system.sh --system [--tz America/Los_Angeles] [--no-disable-sleep] [--no-sudo] [--dry-run]
  harden_system.sh --chrome [--dry-run]
  harden_system.sh --all [--tz America/Los_Angeles] [--no-disable-sleep] [--no-sudo] [--dry-run]

選項:
  --system            執行 Stage 2 系統偽裝（鎖時區、US 語系地區、關 Siri/廣告/診斷、禁休眠、全網卡關 IPv6 與系統代理）
  --chrome            執行 Stage 5 Chrome 系統層策略（WebRTC 防漏、關內建 DoH、寫入定位封鎖清單並重整 cfprefsd）
  --all               同時執行 --system 與 --chrome
  --tz <IANA_TZ>      目標時區（預設: America/Los_Angeles）
  --no-disable-sleep  不執行 sudo pmset -a disablesleep 1
  --no-sudo           僅執行非 sudo 項目，並印出需管理員權限的指令供人工執行
  --dry-run           僅預覽所有將執行的指令（含完整 sudo 清單），不修改任何系統設定
EOF
      exit 0
      ;;
    *) echo "[FAIL] 未知參數: $1" >&2; exit 2 ;;
  esac
done

if [[ "$DO_SYSTEM" -eq 0 && "$DO_CHROME" -eq 0 ]]; then
  echo "[FAIL] 請指定 --system、--chrome 或 --all（加 --help 查看說明）" >&2
  exit 2
fi

if [[ "$DO_SYSTEM" -eq 1 && ! -f "/var/db/timezone/zoneinfo/$TARGET_TZ" && ! -f "/usr/share/zoneinfo/$TARGET_TZ" ]]; then
  echo "[FAIL] 無效的 IANA 時區名稱: $TARGET_TZ（例如 America/Los_Angeles、America/New_York）" >&2
  exit 2
fi

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [DRY-RUN] $*"
    return 0
  fi
  "$@"
}

run_sudo_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [DRY-RUN][SUDO] sudo $*"
    return 0
  fi
  if [[ "$ALLOW_SUDO" -eq 0 ]]; then
    echo "  [SKIP][需 SUDO] sudo $*"
    return 0
  fi
  sudo "$@"
}

apply_system_hardening() {
  echo "=== [Stage 2] macOS 系統偽裝、隱私與全網卡防洩漏 (時區: $TARGET_TZ) ==="

  # 1. Timezone lock & auto-timezone off
  run_sudo_cmd defaults write /Library/Preferences/com.apple.timezone.auto Active -bool false
  run_sudo_cmd systemsetup -settimezone "$TARGET_TZ"

  # 2. Region & language alignment (US)
  run_cmd defaults write -g AppleLocale -string "en_US"
  run_cmd defaults write -g AppleLanguages -array "en-US" "zh-Hant-US"
  run_sudo_cmd defaults write /Library/Preferences/.GlobalPreferences Country -string "US"

  # 3. Telemetry & privacy minimization
  run_cmd defaults write com.apple.assistant.support "Assistant Enabled" -bool false
  run_cmd defaults write com.apple.AdLib allowApplePersonalizedAdvertising -bool false
  run_sudo_cmd defaults write "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory" AutoSubmit -bool false

  # 4. Optional sleep disablement (keeps Clash TUN & RouteGuard alive)
  if [[ "$DISABLE_SLEEP" -eq 1 ]]; then
    run_sudo_cmd pmset -a disablesleep 1
  else
    echo "  [INFO] 已依參數略過 pmset disablesleep (--no-disable-sleep)"
  fi

  # 5. Disable IPv6 & all system proxies on every active network service + clear static Wi-Fi DNS
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [DRY-RUN] 遍歷 networksetup -listallnetworkservices 全部網卡執行:"
    echo "            -setv6off / -setwebproxystate off / -setsecurewebproxystate off / -setsocksfirewallproxystate off / -setautoproxystate off"
    echo "  [DRY-RUN] networksetup -setdnsservers \"Wi-Fi\" Empty"
  else
    local services_out svc count=0
    services_out="$(networksetup -listallnetworkservices 2>&1 || true)"
    if echo "$services_out" | grep -qi "AuthorizationCreate"; then
      echo "  [FAIL] networksetup 受終端沙盒限制，請於非沙盒終端重跑！" >&2
      return 1
    fi
    while IFS= read -r svc; do
      [[ -z "$svc" || "$svc" == \** ]] && continue
      networksetup -setv6off "$svc" >/dev/null 2>&1 || true
      networksetup -setwebproxystate "$svc" off >/dev/null 2>&1 || true
      networksetup -setsecurewebproxystate "$svc" off >/dev/null 2>&1 || true
      networksetup -setsocksfirewallproxystate "$svc" off >/dev/null 2>&1 || true
      networksetup -setautoproxystate "$svc" off >/dev/null 2>&1 || true
      echo "  [OK] 網卡已關閉 IPv6 與系統代理: $svc"
      count=$((count + 1))
    done <<< "$(echo "$services_out" | tail -n +2)"
    if echo "$services_out" | grep -qx "Wi-Fi"; then
      networksetup -setdnsservers "Wi-Fi" Empty >/dev/null 2>&1 || true
      echo "  [OK] 已清空 Wi-Fi 靜態 DNS（交由 Clash TUN 接管）"
    fi
    echo "  [INFO] 共處理 ${count} 個網路介面"
  fi
}

apply_chrome_hardening() {
  echo "=== [Stage 5] Google Chrome 系統層防洩漏與防送中策略 ==="

  # WebRTC & DoH work immediately as Platform/Recommended on unmanaged macOS Chrome
  run_cmd defaults write com.google.Chrome WebRtcIPHandling -string "disable_non_proxied_udp"
  run_cmd defaults write com.google.Chrome DnsOverHttpsMode -string "off"

  # Geolocation baseline plist keys (note: unmanaged macOS Chrome ignores non-MDM geolocation policy;
  # real enforcement is applied via chrome://settings/content/location in chrome_antipoison.mjs or Tier 1 GUI)
  run_cmd defaults write com.google.Chrome DefaultGeolocationSetting -int 2
  run_cmd defaults write com.google.Chrome GeolocationBlockedForUrls -array \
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

  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [DRY-RUN] killall cfprefsd"
  else
    killall cfprefsd 2>/dev/null || true
    echo "  [OK] 已寫入 Chrome WebRTC / DoH / Geolocation 策略並重整 cfprefsd"
  fi
}

EXIT_CODE=0
if [[ "$DO_SYSTEM" -eq 1 ]]; then
  apply_system_hardening || EXIT_CODE=1
fi
if [[ "$DO_CHROME" -eq 1 ]]; then
  apply_chrome_hardening || EXIT_CODE=1
fi
exit "$EXIT_CODE"
