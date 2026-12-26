#!/bin/zsh
# Idempotent macOS system anti-leak, Chrome policy & Claude risk-guard hardening script
# for mac-env-hardening (v2.3).
#
# Usage:
#   harden_system.sh --system [--tz America/Los_Angeles] [--no-disable-sleep] [--no-sudo] [--dry-run]
#   harden_system.sh --chrome [--dry-run]
#   harden_system.sh --claude-guard [--upgrade-claude-cli] [--stop-risk-monitors] [--uninstall-risk-monitors] [--no-claude-deny-security] [--no-sudo] [--dry-run]
#   harden_system.sh --all [--tz America/Los_Angeles] [--no-disable-sleep] [--upgrade-claude-cli] [--stop-risk-monitors] [--no-sudo] [--dry-run]

set -uo pipefail
setopt nullglob

DO_SYSTEM=0
DO_CHROME=0
DO_CLAUDE_GUARD=0
UPGRADE_CLAUDE_CLI=0
STOP_RISK_MONITORS=0
UNINSTALL_RISK_MONITORS=0
CLAUDE_DENY_SECURITY=1
TARGET_TZ="America/Los_Angeles"
DISABLE_SLEEP=1
ALLOW_SUDO=1
DRY_RUN=0
APPS_DIR="${HARDEN_APPS_DIR:-/Applications}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --system)                  DO_SYSTEM=1; shift ;;
    --chrome)                  DO_CHROME=1; shift ;;
    --claude-guard)            DO_CLAUDE_GUARD=1; shift ;;
    --all)                     DO_SYSTEM=1; DO_CHROME=1; DO_CLAUDE_GUARD=1; shift ;;
    --upgrade-claude-cli)      DO_CLAUDE_GUARD=1; UPGRADE_CLAUDE_CLI=1; shift ;;
    --stop-risk-monitors)      DO_CLAUDE_GUARD=1; STOP_RISK_MONITORS=1; shift ;;
    --uninstall-risk-monitors) DO_CLAUDE_GUARD=1; STOP_RISK_MONITORS=1; UNINSTALL_RISK_MONITORS=1; shift ;;
    --no-claude-deny-security) CLAUDE_DENY_SECURITY=0; shift ;;
    --tz)                      TARGET_TZ="${2:-America/Los_Angeles}"; shift 2 ;;
    --no-disable-sleep)        DISABLE_SLEEP=0; shift ;;
    --no-sudo)                 ALLOW_SUDO=0; shift ;;
    --dry-run)                 DRY_RUN=1; shift ;;
    -h|--help)
      cat <<'EOF'
用法:
  harden_system.sh --system [--tz America/Los_Angeles] [--no-disable-sleep] [--no-sudo] [--dry-run]
  harden_system.sh --chrome [--dry-run]
  harden_system.sh --claude-guard [--upgrade-claude-cli] [--stop-risk-monitors] [--uninstall-risk-monitors] [--no-claude-deny-security] [--no-sudo] [--dry-run]
  harden_system.sh --all [--tz America/Los_Angeles] [--no-disable-sleep] [--upgrade-claude-cli] [--stop-risk-monitors] [--no-sudo] [--dry-run]

選項:
  --system                   執行 Stage 2 系統偽裝（鎖時區、US 語系地區、關 Siri/廣告/診斷/Mail 遠端載圖、禁休眠、全網卡關 IPv6 與系統代理）
  --chrome                   執行 Stage 5 Chrome 系統層策略（WebRTC 防漏、關內建 DoH、寫入定位封鎖清單並重整 cfprefsd）
  --claude-guard             執行 Claude 風控自動加固（清理殘留 .oauth_refresh.lock、寫入 Bash(security:*) 拒絕規則）
  --upgrade-claude-cli       （搭配 --claude-guard）偵測獨立 claude CLI < 2.1.354 且 RouteGuard 非鎖定時自動執行 claude update
  --stop-risk-monitors       （搭配 --claude-guard）自動退出 CodexBar/OpenUsage/Orca/Magpie 等高危額度監控軟體並停用其開機自啟
  --uninstall-risk-monitors  （搭配 --claude-guard）退出並移出上述高危額度監控 App 本體（需使用者明確確認）
  --no-claude-deny-security  不向 ~/.claude/settings.json 寫入 Bash(security:*) 拒絕規則
  --all                      同時執行 --system、--chrome 與 --claude-guard
  --tz <IANA_TZ>             目標時區（預設: America/Los_Angeles）
  --no-disable-sleep         不執行 sudo pmset -a disablesleep 1
  --no-sudo                  僅執行非 sudo 項目，並印出需管理員權限的指令供人工執行
  --dry-run                  僅預覽所有將執行的指令（含完整 sudo 清單），不修改任何系統設定
EOF
      exit 0
      ;;
    *) echo "[FAIL] 未知參數: $1" >&2; exit 2 ;;
  esac
done

if [[ "$DO_SYSTEM" -eq 0 && "$DO_CHROME" -eq 0 && "$DO_CLAUDE_GUARD" -eq 0 ]]; then
  echo "[FAIL] 請指定 --system、--chrome、--claude-guard 或 --all（加 --help 查看說明）" >&2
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

check_routeguard_guarded() {
  [[ ! -S "/var/run/local.routeguard/control.sock" ]] && return 1
  local phase
  phase="$(/usr/bin/python3 - <<'PY' 2>/dev/null || true
import json, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
s.connect("/var/run/local.routeguard/control.sock")
s.sendall(b'{"action":"status"}\n')
data = b""
while b"\n" not in data:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
s.close()
print(json.loads(data).get("phase", ""))
PY
)"
  [[ "$phase" == "GUARDED" || "$phase" == *"LOCKED"* || "$phase" == "ACTIVATING" || "$phase" == "RECHECKING" ]]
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

  # 3. Telemetry, Mail tracking-pixel protection & privacy minimization
  run_cmd defaults write com.apple.assistant.support "Assistant Enabled" -bool false
  run_cmd defaults write com.apple.AdLib allowApplePersonalizedAdvertising -bool false
  run_cmd defaults write com.apple.mail-shared DisableURLLoading -bool true
  run_sudo_cmd defaults write "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory" AutoSubmit -bool false

  # 4. Optional sleep disablement (keeps Clash TUN & RouteGuard alive)
  if [[ "$DISABLE_SLEEP" -eq 1 ]]; then
    run_sudo_cmd pmset -a disablesleep 1
  else
    echo "  [INFO] 已依參數略過 pmset disablesleep (--no-disable-sleep)"
  fi

  # 5. Disable IPv6, all system proxies, and clear domestic static DNS on EVERY active network service (Wi-Fi + wired Ethernet/USB LAN)
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [DRY-RUN] 遍歷 networksetup -listallnetworkservices 全部網卡（含 Wi-Fi 與有線／USB 網卡）執行:"
    echo "            -setv6off / -setwebproxystate off / -setsecurewebproxystate off / -setsocksfirewallproxystate off / -setautoproxystate off / -setdnsservers Empty"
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
      networksetup -setdnsservers "$svc" Empty >/dev/null 2>&1 || true
      echo "  [OK] 網卡已關閉 IPv6／系統代理並清空靜態 DNS: $svc"
      count=$((count + 1))
    done <<< "$(echo "$services_out" | tail -n +2)"
    echo "  [INFO] 共處理 ${count} 個網路介面（Wi-Fi ＋ 有線網卡）"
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

apply_claude_guard() {
  echo "=== [Claude Guard] Claude Code 防死鎖、防越權與高危監控軟體自動處置 ==="

  # 1. Remove stale ~/.claude/.oauth_refresh.lock (only when no active claude CLI is running)
  local lock_path="$HOME/.claude/.oauth_refresh.lock"
  if [[ -e "$lock_path" ]]; then
    if pgrep -fi '(^|/)claude(\s|$)|/\.local/share/claude/versions/' >/dev/null 2>&1; then
      echo "  [WARN] 偵測到殘留鎖檔 $lock_path，但目前仍有運行中的 claude 進程；請先完全退出終端再重跑以安全移除"
    elif [[ "$DRY_RUN" -eq 1 ]]; then
      echo "  [DRY-RUN] rm -rf \"$lock_path\""
    else
      rm -rf "$lock_path"
      echo "  [OK] 已清除殘留 OAuth 鎖檔: $lock_path"
    fi
  else
    echo "  [OK] 無殘留 ~/.claude/.oauth_refresh.lock 鎖檔"
  fi

  # 2. Inject Bash(security:*) deny rule into ~/.claude/settings.json (prevents accidental Keychain reads)
  if [[ "$CLAUDE_DENY_SECURITY" -eq 1 ]]; then
    local settings_path="$HOME/.claude/settings.json"
    if [[ -d "$HOME/.claude" || -x "$HOME/.local/bin/claude" || -d "$APPS_DIR/Claude.app" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "  [DRY-RUN] 檢查並向 $settings_path 的 permissions.deny 冪等注入 \"Bash(security:*)\""
      else
        /usr/bin/python3 - "$settings_path" <<'PY'
import json, os, sys
from pathlib import Path

p = Path(sys.argv[1])
p.parent.mkdir(parents=True, exist_ok=True)
data = {}
if p.is_file():
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
    except Exception as e:
        print(f"  [WARN] {p} 非合法 JSON（已略過未修改）: {e}")
        sys.exit(0)

perms = data.get("permissions")
if not isinstance(perms, dict):
    perms = {}
    data["permissions"] = perms
deny = perms.get("deny")
if not isinstance(deny, list):
    deny = []
    perms["deny"] = deny

rule = "Bash(security:*)"
if rule in deny:
    print(f"  [OK] {p} 已包含鑰匙圈防越權規則: {rule}")
else:
    deny.append(rule)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    print(f"  [OK] 已向 {p} 注入鑰匙圈防越權規則: {rule}")
PY
      fi
    else
      echo "  [INFO] 本機尚未安裝 Claude，略過 ~/.claude/settings.json 權限規則注入"
    fi
  else
    echo "  [INFO] 已略過 Bash(security:*) 拒絕規則注入 (--no-claude-deny-security)"
  fi

  # 3. Optional: auto-upgrade standalone Claude Code CLI if < 2.1.354 (respecting RouteGuard!)
  if [[ "$UPGRADE_CLAUDE_CLI" -eq 1 ]]; then
    local cli_bin=""
    for cand in "$HOME/.local/bin/claude" "/opt/homebrew/bin/claude" "/usr/local/bin/claude"; do
      if [[ -x "$cand" ]]; then
        cli_bin="$cand"
        break
      fi
    done
    if [[ -z "$cli_bin" ]]; then
      echo "  [INFO] 本機未找到獨立 claude CLI，略過升級"
    else
      local ver_out real_cli needs_upgrade
      ver_out="$("$cli_bin" --version 2>/dev/null || true)"
      real_cli="$(readlink "$cli_bin" 2>/dev/null || true)"
      needs_upgrade="$(/usr/bin/python3 - "$ver_out" "$real_cli" <<'PY'
import re, sys
m = re.search(r"(\d+)\.(\d+)\.(\d+)", sys.argv[1] or "") or re.search(r"(\d+)\.(\d+)\.(\d+)", sys.argv[2] or "")
if not m:
    print("unknown|")
else:
    v = tuple(int(x) for x in m.groups())
    vstr = ".".join(map(str, v))
    print(f"{'yes' if v < (2, 1, 354) else 'no'}|{vstr}")
PY
)"
      local up_flag="${needs_upgrade%%|*}"
      local up_ver="${needs_upgrade#*|}"
      if [[ "$up_flag" == "no" ]]; then
        echo "  [OK] 獨立 claude CLI 已達安全版本 (${up_ver} >= 2.1.354)，無須升級"
      elif [[ "$up_flag" == "unknown" ]]; then
        echo "  [WARN] 偵測到獨立 claude CLI ($cli_bin) 但無法解析版本號，請手動執行 $cli_bin --version 確認"
      elif check_routeguard_guarded; then
        echo "  [WARN] 獨立 claude CLI 版本偏舊 (${up_ver} < 2.1.354)，但 RouteGuard 目前處於 GUARDED！"
        echo "         為避免觸發應用完整性攔截，已自動略過升級；請先在「线路保护」點「暫停保護」後再重跑 --upgrade-claude-cli"
      elif [[ "$DRY_RUN" -eq 1 ]]; then
        echo "  [DRY-RUN] \"$cli_bin\" update   # 目前版本: ${up_ver} (< 2.1.354)"
      else
        echo "  [INFO] 正在自動升級獨立 claude CLI (${up_ver} -> 2.1.354+)..."
        if "$cli_bin" update; then
          local new_ver
          new_ver="$("$cli_bin" --version 2>/dev/null || echo unknown)"
          echo "  [OK] 獨立 claude CLI 升級完成: $new_ver"
        else
          echo "  [WARN] claude update 執行失敗（請確認代理已連網，或手動執行 $cli_bin update）" >&2
        fi
      fi
    fi
  fi

  # 4. Optional: stop/disable autostart (and optionally uninstall) high-risk third-party quota monitors
  if [[ "$STOP_RISK_MONITORS" -eq 1 ]]; then
    local -a risk_names=(
      "CodexBar" "OpenUsage" "Orca" "ClaudeBar" "ClaudeMeter"
      "UsageBar" "CodeQuota" "QuotaBar" "LimitBar" "Throttle" "Magpie"
    )
    local hit_any=0
    for rname in "${risk_names[@]}"; do
      local app_sys="$APPS_DIR/${rname}.app"
      local app_usr="$HOME/Applications/${rname}.app"
      local is_running=0
      pgrep -fi "(^|/)${rname}(\.app|$|\s)" >/dev/null 2>&1 && is_running=1
      local has_la=0
      for la in "$HOME"/Library/LaunchAgents/*; do
        [[ ! -f "$la" ]] && continue
        if echo "$(basename "$la")" | grep -qi "$rname"; then
          has_la=1
          break
        fi
      done
      if [[ "$is_running" -eq 1 || -d "$app_sys" || -d "$app_usr" || "$has_la" -eq 1 ]]; then
        hit_any=1
        if [[ "$is_running" -eq 1 ]]; then
          if [[ "$DRY_RUN" -eq 1 ]]; then
            echo "  [DRY-RUN] osascript -e 'tell application \"${rname}\" to quit' && pkill -fi \"${rname}\""
          else
            osascript -e "tell application \"${rname}\" to quit" >/dev/null 2>&1 || true
            sleep 1
            pkill -fi "(^|/)${rname}(\.app|$|\s)" >/dev/null 2>&1 || true
            echo "  [OK] 已退出高危額度監控／多開工具: ${rname}"
          fi
        fi

        # Disable matching user LaunchAgents (move to backup dir so reversible)
        for la in "$HOME"/Library/LaunchAgents/*; do
          [[ ! -f "$la" ]] && continue
          if echo "$(basename "$la")" | grep -qi "$rname"; then
            if [[ "$DRY_RUN" -eq 1 ]]; then
              echo "  [DRY-RUN] launchctl unload \"$la\" && mv \"$la\" \"$HOME/.mac-env-hardening-disabled-agents/\""
            else
              launchctl unload "$la" >/dev/null 2>&1 || true
              mkdir -p "$HOME/.mac-env-hardening-disabled-agents"
              mv "$la" "$HOME/.mac-env-hardening-disabled-agents/"
              echo "  [OK] 已停用並移出開機自啟項目: $(basename "$la")"
            fi
          fi
        done

        # Disable Orca Claude usage polling in local JSON config if present
        if [[ "$rname" == "Orca" ]]; then
          for ocfg in "$HOME/Library/Application Support/Orca/settings.json" "$HOME/Library/Application Support/orca/settings.json" "$HOME/.config/orca/settings.json"; do
            [[ ! -f "$ocfg" ]] && continue
            if [[ "$DRY_RUN" -eq 1 ]]; then
              echo "  [DRY-RUN] 關閉 $ocfg 中的 Claude usage polling 開關"
            else
              /usr/bin/python3 - "$ocfg" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
try:
    d = json.loads(p.read_text(encoding="utf-8"))
except Exception:
    sys.exit(0)
changed = False
def walk(obj):
    global changed
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower()
            if ("usage" in kl and "poll" in kl) or kl in ("claudeusagepolling", "enableclaudeusagepolling"):
                if v is True:
                    obj[k] = False
                    changed = True
            else:
                walk(v)
    elif isinstance(obj, list):
        for x in obj:
            walk(x)
walk(d)
if changed:
    p.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"  [OK] 已自動關閉 Orca Claude usage polling: {p}")
PY
            fi
          done
        fi

        # Optional uninstall (explicit --uninstall-risk-monitors only)
        if [[ "$UNINSTALL_RISK_MONITORS" -eq 1 ]]; then
          for ap in "$app_usr" "$app_sys"; do
            [[ ! -e "$ap" ]] && continue
            if [[ "$ap" == "$app_sys" ]]; then
              if [[ "$DRY_RUN" -eq 1 ]]; then
                echo "  [DRY-RUN][SUDO] sudo rm -rf \"$ap\""
              elif rm -rf "$ap" 2>/dev/null; then
                echo "  [OK] 已卸載高危監控軟體: $ap"
              else
                run_sudo_cmd rm -rf "$ap"
              fi
            else
              run_cmd rm -rf "$ap"
              [[ "$DRY_RUN" -eq 0 ]] && echo "  [OK] 已卸載高危監控軟體: $ap"
            fi
          done
        fi
      fi
    done
    if [[ "$hit_any" -eq 0 ]]; then
      echo "  [OK] 未發現需處置的高危第三方額度監控軟體"
    fi
  fi
}

EXIT_CODE=0
if [[ "$DO_SYSTEM" -eq 1 ]]; then
  apply_system_hardening || EXIT_CODE=1
fi
if [[ "$DO_CHROME" -eq 1 ]]; then
  apply_chrome_hardening || EXIT_CODE=1
fi
if [[ "$DO_CLAUDE_GUARD" -eq 1 ]]; then
  apply_claude_guard || EXIT_CODE=1
fi
exit "$EXIT_CODE"
