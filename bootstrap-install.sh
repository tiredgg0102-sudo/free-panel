#!/usr/bin/env bash
# ============================================================
#  free-panel bootstrap installer
#  Clones the panel, applies the fix patch (idempotent), then
#  runs the normal installer.
#
#  Usage:
#    curl -fsSL <this-script> | bash
#    curl -fsSL <this-script> | bash -s -- --install
#
#  Env overrides:
#    PANEL_DIR        install directory        (default /opt/free-panel)
#    PANEL_REPO_URL   git remote               (default upstream)
#    PANEL_PATCH_URL  fix patch                (default vendored)
#    PANEL_PREPARE_ONLY=1  only clone+patch, skip installer (testing)
# ============================================================
set -euo pipefail

PANEL_DIR="${PANEL_DIR:-/opt/free-panel}"
PANEL_REPO_URL="${PANEL_REPO_URL:-https://github.com/tiredgg0102-sudo/free-panel.git}"
PANEL_PATCH_URL="${PANEL_PATCH_URL:-https://files.catbox.moe/in635k.patch}"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[OK]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# ---- root -------------------------------------------------------
if [ "$(id -u)" -ne 0 ] && [ "${PANEL_ALLOW_NONROOT:-0}" != "1" ]; then
  die "This installer needs root. Re-run as: curl -fsSL <url> | sudo bash"
fi

# ---- basics -----------------------------------------------------
need_pkgs=()
command -v git  >/dev/null 2>&1 || need_pkgs+=(git)
command -v curl >/dev/null 2>&1 || need_pkgs+=(curl)

if [ "${#need_pkgs[@]}" -gt 0 ]; then
  info "Installing: ${need_pkgs[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq ca-certificates "${need_pkgs[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "${need_pkgs[@]}"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "${need_pkgs[@]}"
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache "${need_pkgs[@]}"
  else
    die "Install git and curl manually, then re-run."
  fi
fi

# ---- clone ------------------------------------------------------
if [ -d "$PANEL_DIR/.git" ]; then
  info "Repository already exists at $PANEL_DIR"
elif [ -e "$PANEL_DIR" ]; then
  die "$PANEL_DIR exists but is not a git repo. Move it away or set PANEL_DIR."
else
  info "Cloning panel into $PANEL_DIR"
  mkdir -p "$(dirname "$PANEL_DIR")"
  git clone "$PANEL_REPO_URL" "$PANEL_DIR"
fi

cd "$PANEL_DIR"

# Keep commits working even on a bare server.
git config user.name  >/dev/null 2>&1 || git config user.name  "free-panel-installer"
git config user.email >/dev/null 2>&1 || git config user.email "installer@localhost"

# ---- fixes (patch only when this branch predates them) ----------
fixes_present() {
  [ -f "$PANEL_DIR/anti-mine-sentinel.sh" ] \
    && grep -q "enforce_no_qemu" "$PANEL_DIR/vps.py" 2>/dev/null
}

if fixes_present; then
  ok "Fixes already present in this branch — no patch needed"
elif [ -z "${PANEL_PATCH_URL:-}" ]; then
  warn "PANEL_PATCH_URL is empty and fixes are missing — continuing with upstream code"
else
  patch_file="$(mktemp -t free-panel.XXXXXX.patch)"
  trap 'rm -f "$patch_file"' EXIT
  info "Downloading fix patch"
  curl -fsSL "$PANEL_PATCH_URL" -o "$patch_file"
  head -n 1 "$patch_file" | grep -q '^From ' \
    || die "Patch download looks wrong (not a git patch). Check $PANEL_PATCH_URL"

  # Idempotent apply: skip if already applied, else git am with apply fallback.
  if git apply --reverse --check "$patch_file" >/dev/null 2>&1; then
    ok "Fixes already applied — skipping patch"
  else
    info "Applying fixes"
    if git am --3way "$patch_file" >/tmp/free-panel-am.log 2>&1; then
      ok "Fixes applied via git am"
    else
      warn "git am hit a conflict; trying git apply --3way"
      git am --abort >/dev/null 2>&1 || true
      if git apply --3way "$patch_file" >/tmp/free-panel-apply.log 2>&1; then
        git add -A
        git commit -q -m "Apply free-panel fix patch"
        ok "Fixes applied via git apply"
      else
        warn "Could not apply automatically. Patch left at: $patch_file"
        warn "See /tmp/free-panel-am.log and /tmp/free-panel-apply.log"
        die "Manual patch needed (upstream may have moved past c85aab1)."
      fi
    fi
  fi
fi

# ---- sanity -----------------------------------------------------
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)' 2>/dev/null \
  || warn "Python 3.8+ not found yet; install.sh will try to install it."
[ -f installer.py ] || die "installer.py missing — wrong directory?"
python3 -m py_compile vps.py app.py monitor.py installer.py 2>/dev/null \
  && ok "Python modules compile" || warn "Compile check reported an issue"

if [ "${PANEL_PREPARE_ONLY:-0}" = "1" ]; then
  ok "Prepare-only mode: clone + patch done, not running installer."
  exit 0
fi

# ---- install ----------------------------------------------------
info "Launching panel installer"
exec bash "$PANEL_DIR/install.sh" "$@"
