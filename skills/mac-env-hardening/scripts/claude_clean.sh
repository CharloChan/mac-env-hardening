#!/bin/zsh
# Audit and safely wipe local Claude Desktop & Claude Code CLI traces on macOS.
# Covers: running processes, Keychain items (names only, NEVER prints secrets),
# Claude Desktop AppSupport + Claude-3p, Claude Code CLI + XDG caches,
# macOS Caches/HTTPStorages/Preferences/Logs/TCC, Claude Switch backups, and shell env vars.
#
# Usage:
#   claude_clean.sh --audit [--strict] [--uninstall-apps]
#   claude_clean.sh --fix-lock-only
#   claude_clean.sh --clean --yes [--keep-skills | --wipe-all] [--keep-switch] [--include-cli-binary] [--uninstall-apps] [--no-reset-tcc]

set -uo pipefail
setopt nullglob

ACTION="audit"
STRICT=0
CONFIRMED=0
KEEP_SKILLS=1
KEEP_SWITCH=0
INCLUDE_CLI_BIN=0
UNINSTALL_APPS=0
RESET_TCC=1
SKIP_KEYCHAIN=0
SKIP_CFPREFSD=0
SKIP_PKG_MGR="${CLAUDE_CLEAN_SKIP_PKG_MGR:-0}"
SYS_APPS_DIR="${CLAUDE_CLEAN_APPS_DIR:-/Applications}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --audit)              ACTION="audit"; shift ;;
    --clean)              ACTION="clean"; shift ;;
    --fix-lock-only)      ACTION="fix-lock"; shift ;;
    --yes)                CONFIRMED=1; shift ;;
    --strict)             STRICT=1; shift ;;
    --keep-skills)        KEEP_SKILLS=1; shift ;;
    --wipe-all)           KEEP_SKILLS=0; shift ;;
    --keep-switch)        KEEP_SWITCH=1; shift ;;
    --include-cli-binary) INCLUDE_CLI_BIN=1; shift ;;
    --uninstall-apps)     UNINSTALL_APPS=1; INCLUDE_CLI_BIN=1; shift ;;
    --reset-tcc)          RESET_TCC=1; shift ;;
    --no-reset-tcc)       RESET_TCC=0; shift ;;
    --skip-keychain)      SKIP_KEYCHAIN=1; shift ;;
    --no-cfprefsd)        SKIP_CFPREFSD=1; shift ;;
    -h|--help)
      cat <<'EOF'
用法:
  claude_clean.sh --audit [--strict] [--uninstall-apps]
  claude_clean.sh --fix-lock-only
  claude_clean.sh --clean --yes [選項]

選項:
  --audit               唯讀掃描本機 6 層 Claude 殘留與已安裝本體（預設，不修改任何檔案）
  --fix-lock-only       僅安全清除殘留死鎖檔 ~/.claude/.oauth_refresh.lock（不動帳號資料與對話）
  --clean --yes         執行安全清理（需加 --yes 二次確認；會先檢查進程與線路保護狀態）
  --keep-skills         清理 ~/.claude 時保留 skills/ 與 CLAUDE.md（預設開啟）
  --wipe-all            連同 ~/.claude/skills 與 CLAUDE.md 一起徹底清空
  --keep-switch         保留 ~/.claude-switch、Claude Switch.app 及其偏好設定
  --include-cli-binary  連同 ~/.local/share/claude 與 ~/.local/bin/claude 執行檔一併移除
  --uninstall-apps      徹底卸載 Claude.app、Claude Switch.app 與全部 claude CLI 本體（含原生 / Homebrew / npm / pnpm / bun）
  --no-reset-tcc        不重置 com.anthropic.claudefordesktop 的 TCC 隱私授權
  --strict              （搭配 --audit）若偵測到任何殘留則退出碼為 1
EOF
      exit 0
      ;;
    *) echo "[FAIL] 未知參數: $1" >&2; exit 2 ;;
  esac
done

KEYCHAIN_DB="$HOME/Library/Keychains/login.keychain-db"

# Collect live Claude-related Keychain service names (metadata only; NEVER passes -d)
list_keychain_services() {
  [[ "$SKIP_KEYCHAIN" -eq 1 ]] && return 0
  if ! command -v security >/dev/null 2>&1; then
    return 0
  fi
  local dump_out
  dump_out="$(security dump-keychain "$KEYCHAIN_DB" 2>/dev/null || security dump-keychain 2>/dev/null || true)"
  [[ -z "$dump_out" ]] && return 0
  /usr/bin/python3 - "$dump_out" <<'PY'
import re, sys
text = sys.argv[1]
services = set()
for line in text.splitlines():
    m = re.search(r'"svce"<blob>="([^"]+)"', line)
    if m:
        svce = m.group(1)
        if any(tok in svce.lower() for tok in ("claude", "anthropic")):
            services.add(svce)
for s in sorted(services):
    print(s)
PY
}

# Check running Claude-related processes (excluding this script; UTF-8 & pipefail safe)
list_running_claude_procs() {
  local self_pid="$$"
  local parent_pid="$PPID"
  local ps_out
  ps_out="$(ps -axo pid=,comm= 2>/dev/null || true)"
  [[ -z "$ps_out" ]] && return 0
  printf '%s\n' "$ps_out" | /usr/bin/python3 - "$self_pid" "$parent_pid" <<'PY' 2>/dev/null || true
import re, sys
skip = {sys.argv[1], sys.argv[2]}
pat = re.compile(r"(^|/)(Claude|Claude Helper|ClaudeSwitch|claude|claude-switch)(-zh)?(\s|$)|/\.local/share/claude/versions/|/Application Support/Claude/claude-code")
for raw in sys.stdin.buffer:
    line = raw.decode("utf-8", errors="replace").strip()
    parts = line.split(None, 1)
    if len(parts) < 2:
        continue
    pid, comm = parts
    if pid in skip:
        continue
    if pat.search(comm) and "claude_clean" not in comm:
        print(f"{pid} {comm}")
PY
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

# Build target lists dynamically using nullglob
collect_paths() {
  DESKTOP_PATHS=(
    "$HOME/Library/Application Support/Claude"
    "$HOME/Library/Application Support/Claude-3p"
  )
  CLI_PATHS=(
    "$HOME/.claude.json"
    "$HOME/.claude.json.backup"
    "$HOME"/.claude.json.bak*
    "$HOME/.claude"
    "$HOME/.cache/claude"
    "$HOME"/.cache/claude-*
    "$HOME/.local/state/claude"
  )
  if [[ "$INCLUDE_CLI_BIN" -eq 1 ]]; then
    CLI_PATHS+=(
      "$HOME/.local/share/claude"
      "$HOME/.local/bin/claude"
    )
  fi
  SYSTEM_PATHS=(
    "$HOME"/Library/HTTPStorages/com.anthropic.claudefordesktop*
    "$HOME"/Library/Caches/com.anthropic.claudefordesktop*
    "$HOME"/Library/Caches/claude-*
    "$HOME"/Library/Preferences/com.anthropic.claudefordesktop*.plist
    "$HOME"/Library/Saved\ Application\ State/com.anthropic.claudefordesktop*.savedState
    "$HOME"/Library/WebKit/com.anthropic.claudefordesktop*
    "$HOME/Library/Logs/Claude"
  )
  SWITCH_PATHS=()
  if [[ "$KEEP_SWITCH" -eq 0 ]]; then
    SWITCH_PATHS=(
      "$HOME/.claude-switch"
      "$HOME"/Library/Preferences/io.github.qxlies.claude-switch*.plist
    )
    if [[ "$UNINSTALL_APPS" -eq 1 ]]; then
      SWITCH_PATHS+=("$HOME/.local/bin/claude-switch")
    fi
  fi

  APP_BUNDLES=(
    "$SYS_APPS_DIR/Claude.app"
    "$HOME/Applications/Claude.app"
  )
  if [[ "$KEEP_SWITCH" -eq 0 ]]; then
    APP_BUNDLES+=(
      "$SYS_APPS_DIR/Claude Switch.app"
      "$HOME/Applications/Claude Switch.app"
    )
  fi
}

detect_pkg_installs() {
  PKG_INSTALLS=()
  [[ "$SKIP_PKG_MGR" -eq 1 ]] && return 0

  if command -v brew >/dev/null 2>&1; then
    local brew_casks brew_formulae
    brew_casks="$(brew list --cask 2>/dev/null || true)"
    brew_formulae="$(brew list --formula 2>/dev/null || true)"
    for c in claude claude-code; do
      echo "$brew_casks" | grep -qx "$c" && PKG_INSTALLS+=("brew-cask:$c")
      echo "$brew_formulae" | grep -qx "$c" && PKG_INSTALLS+=("brew-formula:$c")
    done
  fi

  if command -v npm >/dev/null 2>&1; then
    local npm_root
    npm_root="$(npm root -g 2>/dev/null || true)"
    if [[ -n "$npm_root" && -d "$npm_root/@anthropic-ai/claude-code" ]]; then
      PKG_INSTALLS+=("npm:@anthropic-ai/claude-code")
    fi
  fi

  if command -v pnpm >/dev/null 2>&1; then
    local pnpm_root
    pnpm_root="$(pnpm root -g 2>/dev/null || true)"
    if [[ -n "$pnpm_root" && -d "$pnpm_root/@anthropic-ai/claude-code" ]]; then
      PKG_INSTALLS+=("pnpm:@anthropic-ai/claude-code")
    fi
  fi

  if command -v bun >/dev/null 2>&1; then
    if [[ -d "$HOME/.bun/install/global/node_modules/@anthropic-ai/claude-code" ]]; then
      PKG_INSTALLS+=("bun:@anthropic-ai/claude-code")
    fi
  fi
}

run_audit() {
  collect_paths
  local found_total=0

  echo "================================================================"
  echo " macOS 本地 Claude 殘留掃描報告 (唯讀 · $(date '+%Y-%m-%d %H:%M:%S %Z'))"
  echo "================================================================"

  echo ""
  echo "[1] 進程與線路保護狀態"
  local procs
  procs="$(list_running_claude_procs)"
  if [[ -n "$procs" ]]; then
    echo "  [WARN] 偵測到運行中的 Claude 進程（清理前必須先全部退出）："
    echo "$procs" | sed 's/^/         /'
    found_total=$((found_total + 1))
  else
    echo "  [PASS] 無運行中的 Claude 相關進程"
  fi
  if check_routeguard_guarded; then
    echo "  [WARN] 線路保護 (RouteGuard) 目前處於 GUARDED，清理 Claude 前請先暫停保護"
  else
    echo "  [PASS] 線路保護未處於鎖定狀態"
  fi

  echo ""
  echo "[2] macOS 鑰匙圈 (Keychain) 憑證項目（僅列服務名，不讀密碼）"
  if [[ "$SKIP_KEYCHAIN" -eq 1 ]]; then
    echo "  [INFO] 已略過 Keychain 檢查 (--skip-keychain)"
  else
    local kc_list
    kc_list="$(list_keychain_services)"
    if [[ -n "$kc_list" ]]; then
      while IFS= read -r svce; do
        [[ -z "$svce" ]] && continue
        echo "  [FOUND] Keychain 服務: $svce"
        found_total=$((found_total + 1))
      done <<< "$kc_list"
    else
      echo "  [CLEAN] 未偵測到含 claude / anthropic 的 Keychain 項目（若於受限沙盒內請於非沙盒複檢）"
    fi
  fi

  echo ""
  echo "[3] Claude Desktop 本地資料與裝置識別"
  local d_hit=0
  for p in "${DESKTOP_PATHS[@]}"; do
    if [[ -e "$p" || -L "$p" ]]; then
      echo "  [FOUND] $p"
      # Highlight key fingerprint/token files inside Application Support/Claude
      if [[ "$p" == *"/Application Support/Claude" && -d "$p" ]]; then
        for sub in "Cookies" "config.json" "config.json.journal" "ccd-ids.json" "cli-session-handles.key" "ant-did" "ant-device-registry.json" "Crashpad" "sentry" "claude-code-sessions" "local-agent-mode-sessions"; do
          [[ -e "$p/$sub" ]] && echo "          └─ 含關鍵殘留: $sub"
        done
      fi
      d_hit=$((d_hit + 1))
      found_total=$((found_total + 1))
    fi
  done
  [[ "$d_hit" -eq 0 ]] && echo "  [CLEAN] 無 Claude Desktop 本地資料殘留"

  echo ""
  echo "[4] Claude Code CLI 設定、userID 與 XDG 快取"
  local c_hit=0
  for p in "${CLI_PATHS[@]}"; do
    if [[ -e "$p" || -L "$p" ]]; then
      # If --keep-skills left ONLY skills/ and CLAUDE.md inside ~/.claude, treat ~/.claude as clean!
      if [[ "$p" == "$HOME/.claude" && -d "$p" && "$KEEP_SKILLS" -eq 1 ]]; then
        local leftover
        leftover="$(find "$p" -mindepth 1 -maxdepth 1 ! -name "skills" ! -name "CLAUDE.md" ! -name ".DS_Store" 2>/dev/null || true)"
        if [[ -z "$leftover" ]]; then
          echo "  [CLEAN] $p（僅保留自訂 skills/ 與 CLAUDE.md，無帳號殘留）"
          continue
        fi
      fi
      echo "  [FOUND] $p"
      if [[ "$p" == "$HOME/.claude" && -d "$p" ]]; then
        for sub in ".claude.json" ".credentials.json" ".oauth_refresh.lock" "backups" "telemetry" "statsig" "stats-cache.json" "projects" "history.jsonl"; do
          [[ -e "$p/$sub" ]] && echo "          └─ 含關鍵殘留: $sub"
        done
      fi
      c_hit=$((c_hit + 1))
      found_total=$((found_total + 1))
    fi
  done
  [[ "$c_hit" -eq 0 ]] && echo "  [CLEAN] 無 Claude Code CLI 帳號與快取殘留"

  echo ""
  echo "[5] macOS 系統快取、HTTPStorages、偏好設定與日誌"
  local s_hit=0
  for p in "${SYSTEM_PATHS[@]}"; do
    if [[ -e "$p" || -L "$p" ]]; then
      echo "  [FOUND] $p"
      s_hit=$((s_hit + 1))
      found_total=$((found_total + 1))
    fi
  done
  [[ "$s_hit" -eq 0 ]] && echo "  [CLEAN] 無 macOS 系統層 Claude 殘留"

  echo ""
  echo "[6] 第三方切換器殘留與 Shell 環境變數"
  local sw_hit=0
  for p in "${SWITCH_PATHS[@]}"; do
    if [[ -e "$p" || -L "$p" ]]; then
      echo "  [FOUND] $p"
      sw_hit=$((sw_hit + 1))
      found_total=$((found_total + 1))
    fi
  done
  [[ "$sw_hit" -eq 0 ]] && echo "  [CLEAN] 無 Claude Switch 殘留"

  local env_hit=0
  for var in ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CONFIG_DIR; do
    if [[ -n "${(P)var:-}" ]]; then
      echo "  [WARN] 目前 Shell 環境變數已設定: $var（值已隱藏）"
      env_hit=$((env_hit + 1))
      found_total=$((found_total + 1))
    fi
  done
  local matches=""
  for rc in "$HOME/.zshrc" "$HOME/.zprofile" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshenv"; do
    [[ ! -f "$rc" ]] && continue
    matches="$(grep -nE '(^|[[:space:]])(export[[:space:]]+)?(ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|CLAUDE_CODE_OAUTH_TOKEN|CLAUDE_CONFIG_DIR)=' "$rc" 2>/dev/null | cut -d= -f1 || true)"
    if [[ -n "$matches" ]]; then
      echo "  [WARN] Shell 設定檔含 Claude 憑證環境變數 ($rc)："
      echo "$matches" | sed 's/^/         line /'
      env_hit=$((env_hit + 1))
      found_total=$((found_total + 1))
    fi
  done
  [[ "$env_hit" -eq 0 ]] && echo "  [CLEAN] Shell 設定檔與當前環境未見舊 Claude 憑證變數"

  echo ""
  echo "[7] 已安裝的 Claude 應用程式與 CLI 本體"
  detect_pkg_installs
  local app_hit=0
  for app in "${APP_BUNDLES[@]}"; do
    if [[ -e "$app" || -L "$app" ]]; then
      if [[ "$UNINSTALL_APPS" -eq 1 ]]; then
        echo "  [FOUND] 應用程式本體: $app"
        found_total=$((found_total + 1))
      else
        echo "  [INFO]  已安裝應用程式: $app（預設保留；加 --uninstall-apps 可一併卸載）"
      fi
      app_hit=$((app_hit + 1))
    fi
  done
  for nat in "$HOME/.local/share/claude" "$HOME/.local/bin/claude"; do
    if [[ -e "$nat" || -L "$nat" ]]; then
      if [[ "$INCLUDE_CLI_BIN" -eq 0 ]]; then
        echo "  [INFO]  已安裝原生 CLI: $nat（預設保留；加 --uninstall-apps 或 --include-cli-binary 可卸載）"
      fi
      app_hit=$((app_hit + 1))
    fi
  done
  for pkg in "${PKG_INSTALLS[@]}"; do
    if [[ "$UNINSTALL_APPS" -eq 1 ]]; then
      echo "  [FOUND] 套件管理器安裝: $pkg"
      found_total=$((found_total + 1))
    else
      echo "  [INFO]  套件管理器安裝: $pkg（預設保留；加 --uninstall-apps 可一併卸載）"
    fi
    app_hit=$((app_hit + 1))
  done
  if [[ "$app_hit" -eq 0 ]]; then
    echo "  [CLEAN] 未偵測到已安裝的 Claude App 或 CLI 本體"
  fi

  echo ""
  echo "================================================================"
  echo " 掃描彙總: 偵測到殘留項目數 = ${found_total}"
  echo " 提醒 [瀏覽器層]: 可執行 node ./scripts/chrome_antipoison.mjs --clear-claude-only 精準自動清除 Chrome 中 claude.ai、.anthropic.com（ajs_anonymous_id）、portal.anthropic.com（anthropic-device-id / IndexedDB / LocalStorage）與 console.anthropic.com，不影響其他網站"
  echo " 提醒 [換號防連坐]: 換新號後嚴禁執行 claude --resume（會帶入舊被封號 session_id）；遇 401/429 切勿連續狂點 /login"
  echo "================================================================"

  if [[ "$STRICT" -eq 1 && "$found_total" -gt 0 ]]; then
    return 1
  fi
  return 0
}

run_clean() {
  if [[ "$CONFIRMED" -ne 1 ]]; then
    echo "[FAIL] 安全防護：執行 --clean 必須同時加上 --yes（請先跑 --audit 確認將清除的項目）" >&2
    return 2
  fi

  local procs
  procs="$(list_running_claude_procs)"
  if [[ -n "$procs" ]]; then
    echo "[FAIL] 偵測到仍有運行中的 Claude 進程，請先完全退出 (Cmd+Q / 關閉終端) 後重試：" >&2
    echo "$procs" >&2
    return 1
  fi

  if check_routeguard_guarded; then
    echo "[FAIL] 線路保護 (RouteGuard) 目前處於 GUARDED，請先在「线路保护」中暫停保護再執行清理！" >&2
    return 1
  fi

  collect_paths

  # 1. Backup skills/ & CLAUDE.md if --keep-skills is active
  local preserve_tmp=""
  if [[ "$KEEP_SKILLS" -eq 1 && -d "$HOME/.claude" ]]; then
    if [[ -d "$HOME/.claude/skills" || -f "$HOME/.claude/CLAUDE.md" ]]; then
      preserve_tmp="$(mktemp -d /tmp/claude-preserve.XXXXXX)"
      chmod 700 "$preserve_tmp"
      [[ -d "$HOME/.claude/skills" ]] && cp -a "$HOME/.claude/skills" "$preserve_tmp/skills"
      [[ -f "$HOME/.claude/CLAUDE.md" ]] && cp -a "$HOME/.claude/CLAUDE.md" "$preserve_tmp/CLAUDE.md"
      echo "[INFO] 已暫存自訂檔案（skills/ 與 CLAUDE.md）以便清理後還原"
    fi
  fi

  # 2. Delete Claude/Anthropic Keychain items (all discovered + known fallback names)
  if [[ "$SKIP_KEYCHAIN" -eq 0 ]] && command -v security >/dev/null 2>&1; then
    local -a kc_targets=(
      "Claude Safe Storage"
      "Claude Code-credentials"
      "Claude Code-write-check"
      "Claude Code"
      "Claude"
      "claude.ai"
      "Anthropic"
    )
    local discovered
    discovered="$(list_keychain_services)"
    if [[ -n "$discovered" ]]; then
      while IFS= read -r svce; do
        [[ -n "$svce" ]] && kc_targets+=("$svce")
      done <<< "$discovered"
    fi
    # Deduplicate and delete every matching entry (loop handles duplicate records)
    local -a uniq_kc=("${(@u)kc_targets}")
    for svce in "${uniq_kc[@]}"; do
      local count=0
      while [[ "$count" -lt 20 ]]; do
        if security delete-generic-password -s "$svce" "$KEYCHAIN_DB" >/dev/null 2>&1 || \
           security delete-generic-password -s "$svce" >/dev/null 2>&1; then
          count=$((count + 1))
        else
          break
        fi
      done
      if [[ "$count" -gt 0 ]]; then
        echo "[OK]   已清除 Keychain 項目: $svce (共 ${count} 筆)"
      fi
    done
  fi

  # 3. Remove all filesystem layers
  local -a all_paths=(
    "${DESKTOP_PATHS[@]}"
    "${CLI_PATHS[@]}"
    "${SYSTEM_PATHS[@]}"
    "${SWITCH_PATHS[@]}"
  )
  for p in "${all_paths[@]}"; do
    if [[ -e "$p" || -L "$p" ]]; then
      rm -rf "$p"
      echo "[OK]   已刪除: $p"
    fi
  done

  # 3.5 Optional: uninstall Claude Desktop / Claude Switch apps & package-managed CLIs
  local -a sudo_needed=()
  if [[ "$UNINSTALL_APPS" -eq 1 ]]; then
    detect_pkg_installs
    for pkg in "${PKG_INSTALLS[@]}"; do
      case "$pkg" in
        brew-cask:*)
          local cname="${pkg#brew-cask:}"
          if brew uninstall --cask "$cname" >/dev/null 2>&1; then
            echo "[OK]   已透過 Homebrew Cask 卸載: $cname"
          else
            echo "[WARN] Homebrew Cask 卸載 $cname 失敗，請手動執行: brew uninstall --cask $cname" >&2
          fi
          ;;
        brew-formula:*)
          local fname="${pkg#brew-formula:}"
          if brew uninstall "$fname" >/dev/null 2>&1; then
            echo "[OK]   已透過 Homebrew 卸載: $fname"
          else
            echo "[WARN] Homebrew 卸載 $fname 失敗，請手動執行: brew uninstall $fname" >&2
          fi
          ;;
        npm:*)
          if npm uninstall -g @anthropic-ai/claude-code >/dev/null 2>&1; then
            echo "[OK]   已透過 npm 卸載全域套件: @anthropic-ai/claude-code"
          else
            echo "[WARN] npm 卸載失敗，請手動執行: npm uninstall -g @anthropic-ai/claude-code" >&2
          fi
          ;;
        pnpm:*)
          if pnpm remove -g @anthropic-ai/claude-code >/dev/null 2>&1; then
            echo "[OK]   已透過 pnpm 卸載全域套件: @anthropic-ai/claude-code"
          else
            echo "[WARN] pnpm 卸載失敗，請手動執行: pnpm remove -g @anthropic-ai/claude-code" >&2
          fi
          ;;
        bun:*)
          if bun remove -g @anthropic-ai/claude-code >/dev/null 2>&1; then
            echo "[OK]   已透過 bun 卸載全域套件: @anthropic-ai/claude-code"
          else
            echo "[WARN] bun 卸載失敗，請手動執行: bun remove -g @anthropic-ai/claude-code" >&2
          fi
          ;;
      esac
    done

    for app in "${APP_BUNDLES[@]}"; do
      if [[ -e "$app" || -L "$app" ]]; then
        if rm -rf "$app" 2>/dev/null; then
          echo "[OK]   已卸載應用程式: $app"
        else
          echo "[WARN] 權限不足，無法直接移除 $app（需管理員權限）" >&2
          sudo_needed+=("$app")
        fi
      fi
    done

    if [[ "${#sudo_needed[@]}" -gt 0 ]]; then
      echo ""
      echo "[ACTION] 下列系統目錄 App 需經你同意後以 sudo 移除："
      for s_app in "${sudo_needed[@]}"; do
        echo "         sudo rm -rf \"$s_app\""
      done
    fi
  fi

  # 4. Restore preserved skills/ & CLAUDE.md
  if [[ -n "$preserve_tmp" && -d "$preserve_tmp" ]]; then
    mkdir -p "$HOME/.claude"
    [[ -d "$preserve_tmp/skills" ]] && mv "$preserve_tmp/skills" "$HOME/.claude/skills"
    [[ -f "$preserve_tmp/CLAUDE.md" ]] && mv "$preserve_tmp/CLAUDE.md" "$HOME/.claude/CLAUDE.md"
    rm -rf "$preserve_tmp"
    echo "[OK]   已還原自訂 ~/.claude/skills 與 ~/.claude/CLAUDE.md"
  fi

  # 5. Reset TCC & flush preference cache
  if [[ "$RESET_TCC" -eq 1 ]] && command -v tccutil >/dev/null 2>&1; then
    tccutil reset All com.anthropic.claudefordesktop >/dev/null 2>&1 || true
    echo "[OK]   已重置 com.anthropic.claudefordesktop 的系統隱私授權 (TCC)"
  fi
  if [[ "$SKIP_CFPREFSD" -eq 0 ]]; then
    killall cfprefsd >/dev/null 2>&1 || true
    echo "[OK]   已重新整理系統偏好快取 (cfprefsd)"
  fi

  echo ""
  echo "[INFO] 清理完成，立即自動執行複檢驗證歸零："
  echo ""
  STRICT=1
  run_audit
}

run_fix_lock_only() {
  local lock_path="$HOME/.claude/.oauth_refresh.lock"
  local procs
  procs="$(list_running_claude_procs)"
  if [[ -n "$procs" ]]; then
    echo "[FAIL] 偵測到仍有運行中的 Claude 進程，請先完全退出後再清除鎖檔：" >&2
    echo "$procs" >&2
    return 1
  fi
  if [[ -e "$lock_path" ]]; then
    rm -rf "$lock_path"
    echo "[OK] 已安全移除殘留 OAuth 鎖檔: $lock_path（未影響任何帳號憑證與對話；請再單次執行 /login，切勿連點）"
  else
    echo "[CLEAN] 未發現殘留鎖檔: $lock_path"
  fi
}

if [[ "$ACTION" == "audit" ]]; then
  run_audit
elif [[ "$ACTION" == "fix-lock" ]]; then
  run_fix_lock_only
else
  run_clean
fi
