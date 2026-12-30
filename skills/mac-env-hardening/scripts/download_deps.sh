#!/bin/zsh
# Stage-aware downloader & installer for mac-env-hardening dependencies (macOS).
# Subcommands:
#   clash       - Stage 3 (before proxy): download & install Clash Verge Rev
#   chrome      - Stage 4 (after proxy):  download & install Google Chrome
#   santa       - Stage 4 (after proxy):  download North Pole Security Santa (.pkg/.dmg)
#   routeguard  - Stage 4 (after proxy):  download & install RouteGuard (线路保护.app)
#   post-proxy  - Stage 4 shortcut:       run chrome + santa + routeguard
#
# Options:
#   --force                 Reinstall even if app already exists in /Applications
#   --mirror <prefix>       GitHub download mirror prefix (e.g. https://gh-proxy.com/)
#   --local-dmg <path>      Install from a local .dmg file instead of downloading
#   --install-pkg           For santa: run `sudo installer -pkg ... -target /` automatically

set -euo pipefail

SUBCMD="${1:-}"
if [[ -z "$SUBCMD" || "$SUBCMD" == "-h" || "$SUBCMD" == "--help" ]]; then
  cat <<'EOF'
用法:
  download_deps.sh <clash|chrome|santa|routeguard|post-proxy> [選項]

選項:
  --force                 即使 /Applications 已存在也強制重裝
  --mirror <prefix>       GitHub 加速鏡像前綴（例如 https://gh-proxy.com/）
  --local-dmg <path>      使用本機已下載的 .dmg 安裝（適用 clash / routeguard / chrome / santa）
  --install-pkg           安裝 Santa 時自動執行 sudo installer（否則下載至 ~/Downloads 並印出指令）
EOF
  exit 0
fi
shift || true

FORCE=0
MIRROR=""
LOCAL_DMG=""
INSTALL_PKG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    --mirror) MIRROR="${2:-}"; shift 2 ;;
    --local-dmg) LOCAL_DMG="${2:-}"; shift 2 ;;
    --install-pkg) INSTALL_PKG=1; shift ;;
    *) echo "[FAIL] 未知參數: $1" >&2; exit 2 ;;
  esac
done

ARCH="$(uname -m)"
TMP_ROOT="$(mktemp -d /tmp/mac-env-hardening.XXXXXX)"
MOUNTED_DIRS=()

cleanup() {
  for mnt in "${MOUNTED_DIRS[@]:-}"; do
    if [[ -n "$mnt" && -d "$mnt" ]]; then
      hdiutil detach "$mnt" -quiet 2>/dev/null || hdiutil detach "$mnt" -force -quiet 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

log_info() { echo "[INFO] $*"; }
log_ok()   { echo "[OK]   $*"; }
log_skip() { echo "[SKIP] $*"; }
log_warn() { echo "[WARN] $*"; }
log_fail() { echo "[FAIL] $*" >&2; }

fetch_url() {
  local url="$1"
  local dest="$2"
  local allow_mirror="${3:-0}"

  if [[ -n "$MIRROR" && "$allow_mirror" == "1" && "$url" == https://github.com/* ]]; then
    local murl="${MIRROR%/}/${url}"
    log_info "透過鏡像下載: $murl"
    if curl -fL --retry 2 --connect-timeout 15 --max-time 600 -o "$dest" "$murl"; then
      return 0
    fi
    log_warn "指定鏡像下載失敗，改試直連..."
  fi

  log_info "下載: $url"
  if curl -fL --retry 2 --connect-timeout 15 --max-time 600 -o "$dest" "$url"; then
    return 0
  fi

  if [[ "$allow_mirror" == "1" && "$url" == https://github.com/* ]]; then
    for prefix in "https://gh-proxy.com/" "https://ghfast.top/"; do
      local murl="${prefix}${url}"
      log_warn "直連失敗，嘗試備用鏡像: $murl"
      if curl -fL --retry 1 --connect-timeout 15 --max-time 600 -o "$dest" "$murl"; then
        return 0
      fi
    done
  fi
  return 1
}

github_latest_asset_url() {
  local repo="$1"
  local regex="$2"
  /usr/bin/python3 - "$repo" "$regex" "$MIRROR" <<'PY'
import json, re, sys, urllib.request

repo, pattern, mirror = sys.argv[1], sys.argv[2], sys.argv[3]
rx = re.compile(pattern, re.I)

api_url = f"https://api.github.com/repos/{repo}/releases/latest"
api_candidates = [api_url]
if mirror:
    api_candidates.insert(0, mirror.rstrip("/") + "/" + api_url)
for prefix in ("https://gh-proxy.com/", "https://ghfast.top/"):
    m_url = prefix + api_url
    if m_url not in api_candidates:
        api_candidates.append(m_url)

last_err = None
data = None
for url in api_candidates:
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "mac-env-hardening/1.0", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict) and data.get("assets"):
            break
    except Exception as e:
        last_err = e
        data = None

if data:
    for asset in data.get("assets", []):
        name = asset.get("name", "")
        if rx.search(name):
            print(asset.get("browser_download_url", ""))
            sys.exit(0)

# Fallback: parse GitHub releases/expanded_assets HTML (handles API rate limits)
latest_url = f"https://github.com/{repo}/releases/latest"
try:
    req = urllib.request.Request(latest_url, headers={"User-Agent": "mac-env-hardening/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        final_url = resp.geturl()
    if "/releases/tag/" in final_url:
        tag = final_url.rsplit("/releases/tag/", 1)[1].split("?", 1)[0]
        exp_url = f"https://github.com/{repo}/releases/expanded_assets/{tag}"
        req2 = urllib.request.Request(exp_url, headers={"User-Agent": "mac-env-hardening/1.0"})
        with urllib.request.urlopen(req2, timeout=20) as resp2:
            html = resp2.read().decode("utf-8", errors="ignore")
        for href in re.findall(r'href="(/' + re.escape(repo) + r'/releases/download/[^"]+)"', html):
            fname = href.rsplit("/", 1)[-1]
            if rx.search(fname):
                print("https://github.com" + href)
                sys.exit(0)
except Exception as e:
    last_err = e

sys.stderr.write(f"在 {repo} 最新 Release 中找不到符合 {pattern} 的檔案 ({last_err})\n")
sys.exit(1)
PY
}

install_app_from_dmg() {
  local dmg="$1"
  local expected_app="$2"
  local target="/Applications/${expected_app}"
  local mnt="$TMP_ROOT/mnt_$(date +%s)_$RANDOM"
  mkdir -p "$mnt"

  log_info "掛載 DMG: $dmg"
  hdiutil attach -nobrowse -readonly -mountpoint "$mnt" "$dmg" -quiet
  MOUNTED_DIRS+=("$mnt")

  local src_app="$mnt/${expected_app}"
  if [[ ! -d "$src_app" ]]; then
    src_app="$(find "$mnt" -maxdepth 2 -name "*.app" -type d | head -n 1 || true)"
  fi
  if [[ -z "$src_app" || ! -d "$src_app" ]]; then
    log_fail "DMG 內找不到 .app 應用程式"
    return 1
  fi

  local app_basename="$(basename "$src_app")"
  target="/Applications/${app_basename}"
  log_info "安裝 ${app_basename} 到 /Applications/ ..."
  if [[ -d "$target" ]]; then
    rm -rf "$target"
  fi
  ditto "$src_app" "$target"
  xattr -dr com.apple.quarantine "$target" 2>/dev/null || true

  hdiutil detach "$mnt" -quiet 2>/dev/null || true
  log_ok "已安裝: $target"
}

install_clash() {
  if [[ -d "/Applications/Clash Verge.app" && "$FORCE" -eq 0 ]]; then
    log_skip "Clash Verge.app 已存在（加 --force 可重裝）"
    return 0
  fi
  local dmg="$TMP_ROOT/clash-verge.dmg"
  if [[ -n "$LOCAL_DMG" ]]; then
    dmg="$LOCAL_DMG"
  else
    local pattern='(aarch64|arm64)\.dmg$'
    [[ "$ARCH" != "arm64" ]] && pattern='(x64|x86_64)\.dmg$'
    local url
    url="$(github_latest_asset_url "clash-verge-rev/clash-verge-rev" "$pattern")" || {
      log_fail "無法取得 Clash Verge Rev 最新下載網址。可手動下載 DMG 後執行: download_deps.sh clash --local-dmg <路徑>"
      return 1
    }
    fetch_url "$url" "$dmg" 1 || {
      log_fail "下載 Clash Verge Rev 失敗，請改用 --mirror 或 --local-dmg"
      return 1
    }
  fi
  install_app_from_dmg "$dmg" "Clash Verge.app"
}

install_chrome() {
  if [[ -d "/Applications/Google Chrome.app" && "$FORCE" -eq 0 ]]; then
    log_skip "Google Chrome.app 已存在（加 --force 可重裝）"
    return 0
  fi
  local dmg="$TMP_ROOT/googlechrome.dmg"
  if [[ -n "$LOCAL_DMG" ]]; then
    dmg="$LOCAL_DMG"
  else
    fetch_url "https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg" "$dmg" 0 || {
      log_fail "下載 Google Chrome 失敗，請確認代理已連通"
      return 1
    }
  fi
  install_app_from_dmg "$dmg" "Google Chrome.app"
}

install_santa() {
  if [[ -d "/Applications/Santa.app" && "$FORCE" -eq 0 ]]; then
    log_skip "Santa.app 已存在（加 --force 可重裝）"
    return 0
  fi
  local asset_file="$TMP_ROOT/santa_download"
  local pkg_path="$HOME/Downloads/santa-latest.pkg"

  if [[ -n "$LOCAL_DMG" ]]; then
    asset_file="$LOCAL_DMG"
  else
    local url
    url="$(github_latest_asset_url "northpolesec/santa" '^santa-[^/]*\.(dmg|pkg)$')" || {
      log_fail "無法取得 Santa 最新下載網址（https://github.com/northpolesec/santa/releases）"
      return 1
    }
    if [[ "$url" == *.pkg ]]; then
      asset_file="$TMP_ROOT/santa.pkg"
    else
      asset_file="$TMP_ROOT/santa.dmg"
    fi
    fetch_url "$url" "$asset_file" 1 || {
      log_fail "下載 Santa 失敗"
      return 1
    }
  fi

  if [[ "$asset_file" == *.pkg ]]; then
    cp -f "$asset_file" "$pkg_path"
  else
    local mnt="$TMP_ROOT/mnt_santa"
    mkdir -p "$mnt"
    hdiutil attach -nobrowse -readonly -mountpoint "$mnt" "$asset_file" -quiet
    MOUNTED_DIRS+=("$mnt")
    local inner_pkg
    inner_pkg="$(find "$mnt" -maxdepth 2 -name "*.pkg" | head -n 1 || true)"
    if [[ -z "$inner_pkg" ]]; then
      log_fail "Santa DMG 內找不到 .pkg 安裝包"
      return 1
    fi
    cp -f "$inner_pkg" "$pkg_path"
    hdiutil detach "$mnt" -quiet 2>/dev/null || true
  fi

  xattr -dr com.apple.quarantine "$pkg_path" 2>/dev/null || true
  log_ok "Santa 安裝包已備妥: $pkg_path"

  if [[ "$INSTALL_PKG" -eq 1 ]]; then
    log_info "以管理員權限安裝 Santa.pkg..."
    sudo installer -pkg "$pkg_path" -target /
    log_ok "Santa 已安裝完成"
  else
    echo "[MANUAL] 請執行以下指令安裝 Santa（需要管理員密碼），或雙擊該 .pkg 檔案："
    echo "         sudo installer -pkg \"$pkg_path\" -target /"
  fi
}

install_routeguard() {
  if [[ "$ARCH" != "arm64" && "$ARCH" != "x86_64" ]]; then
    log_fail "線路保護（RouteGuard）僅支援 Apple Silicon (arm64) 與 Intel (x86_64)，目前晶片為 $ARCH"
    return 1
  fi
  if [[ -d "/Applications/线路保护.app" && "$FORCE" -eq 0 ]]; then
    log_skip "线路保护.app 已存在（加 --force 可重裝）"
    return 0
  fi
  local dmg="$TMP_ROOT/routeguard.dmg"
  if [[ -n "$LOCAL_DMG" ]]; then
    dmg="$LOCAL_DMG"
  else
    local pattern='(universal|arm64)\.dmg$'
    [[ "$ARCH" == "x86_64" ]] && pattern='(universal|x86_64|x64)\.dmg$'
    local url
    url="$(github_latest_asset_url "CharloChan/RouteGuard" "$pattern")" || {
      log_fail "無法取得 RouteGuard 最新 DMG（https://github.com/CharloChan/RouteGuard/releases/latest），可改用 --local-dmg"
      return 1
    }
    fetch_url "$url" "$dmg" 1 || {
      log_fail "下載 RouteGuard DMG 失敗"
      return 1
    }
  fi
  install_app_from_dmg "$dmg" "线路保护.app"

  if [[ -f "/Applications/线路保护.app/Contents/Resources/tools/source-root" ]]; then
    log_warn "偵測到 source-root 檔案！這似乎是開發機打包版，不適合直接用於新機，請改用 --dmg 產出的獨立可攜版 DMG。"
    return 1
  fi
  if codesign --verify --deep --strict "/Applications/线路保护.app" 2>/dev/null; then
    local rg_ver rg_build
    rg_ver="$(defaults read "/Applications/线路保护.app/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown)"
    rg_build="$(defaults read "/Applications/线路保护.app/Contents/Info" CFBundleVersion 2>/dev/null || echo unknown)"
    log_ok "线路保护.app 簽名校驗通過（獨立可攜版 v${rg_ver} / build ${rg_build}）"
  else
    log_warn "线路保护.app 簽名校驗未通過，請確認 DMG 來源完整"
  fi
  if [[ -d "$HOME/Applications/线路保护.app" ]]; then
    log_warn "偵測到重複副本 $HOME/Applications/线路保护.app！請退出後刪除該副本，避免誤開舊版導致後台降級。"
  fi
}

case "$SUBCMD" in
  clash)      install_clash ;;
  chrome)     install_chrome ;;
  santa)      install_santa ;;
  routeguard) install_routeguard ;;
  post-proxy)
    install_chrome
    install_santa
    install_routeguard
    ;;
  *)
    log_fail "不支援的子指令: $SUBCMD（可用：clash / chrome / santa / routeguard / post-proxy）"
    exit 2
    ;;
esac
