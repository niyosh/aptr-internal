#!/usr/bin/env bash
# ==========================================================================
# 00-setup.sh  -  Verify (and optionally install) the tooling the kit uses.
#
# Mode-aware: the internal and external recon chains use different tools, so
# the inventory follows KIT_MODE (set by run.sh; defaults to internal here).
#   KIT_MODE=external ./00-setup.sh   # check the external attack-surface tools
# ==========================================================================
set -euo pipefail
cd "$(dirname "$0")"
source ./config.sh
source ./lib/common.sh

phase "Tool inventory (${KIT_MODE} mode)"

# Tool list comes from the single source of truth (lib/tools.sh, via kit_tools)
# so 00-setup and the prep-phase checks can never drift. Entries are
# "bin:apt:hint:flag" — see lib/tools.sh.
mapfile -t TOOLS < <(kit_tools)

MISSING=()
for entry in "${TOOLS[@]}"; do
  [[ -n "$entry" ]] || continue
  IFS=':' read -r bin apt hint flag <<<"$entry"
  if have "$bin"; then ok "$bin"; else warn "MISSING: $bin${hint:+   ($hint)}"; MISSING+=("$entry"); fi
done

# httpx handled separately: the binary name clashes with the python httpx CLI,
# so resolve the ProjectDiscovery build via httpx_bin (prefers httpx-toolkit).
if httpx_bin >/dev/null 2>&1; then
  ok "$(httpx_bin) (ProjectDiscovery httpx)"
else
  warn "MISSING: ProjectDiscovery httpx   (install httpx-toolkit — the python 'httpx' CLI will NOT work)"
  MISSING+=("httpx-toolkit:httpx-toolkit:")
fi

# netexec family handled separately (internal only)
if [[ "$KIT_MODE" != "external" ]]; then
  if nxc_bin >/dev/null; then ok "$(nxc_bin) (netexec/cme)"; else warn "MISSING: netexec/crackmapexec"; fi
fi

if [[ ${#MISSING[@]} -eq 0 ]]; then ok "All tools present."; exit 0; fi

echo
warn "${#MISSING[@]} tool(s) missing — modules that need them degrade gracefully."

# Installing is OPT-IN and must never block a non-interactive run (piped, CI,
# IDE terminal). Drive it with AUTO_INSTALL=1, or answer the prompt 'y' when
# run from a real terminal. The `|| ans=...` keeps `set -e` from killing us if
# read hits EOF (closed stdin), which would otherwise abort before the check.
ans="${AUTO_INSTALL:-}"
if [[ -z "$ans" ]]; then
  if [[ -t 0 ]]; then
    read -rp "Attempt to install missing tools via apt/pipx? [y/N] " ans || ans=""
  else
    log "Non-interactive shell — not installing. Re-run with AUTO_INSTALL=1 (or from a terminal) to install."
    exit 0
  fi
fi
[[ "$ans" =~ ^([Yy]|yes|1)$ ]] || { warn "Skipping install. Some modules will degrade gracefully."; exit 0; }

# ==========================================================================
# Smart installer. For each missing "bin:apt:hint:flag" entry it picks the right
# method and ACTS on it: apt first (fast, signed); then, driven by the hint,
# either a Go build (`go install` + copy the compiled binary onto PATH) or a
# Python install (pipx, then pip --user). Go and pipx are bootstrapped on demand
# so a bare box can still self-provision. Every step re-checks `have "$bin"` so
# we only report success when the tool actually resolves afterwards.
# ==========================================================================
PY="${PYTHON:-python3}"
# Where compiled Go binaries are placed so the engine (and your shell) find them.
# /usr/local/bin is the correct home for manually-installed tools and is on PATH
# by default on Kali. Override with INSTALL_BIN=/usr/bin if you prefer.
INSTALL_BIN="${INSTALL_BIN:-/usr/local/bin}"

# Run privileged: directly when root, else via sudo.
_sudo() { if [[ "$(id -u)" == "0" ]]; then "$@"; else sudo "$@"; fi; }

# Ensure a Go toolchain (needed to build the go-install tools). Best-effort.
ensure_go() {
  have go && return 0
  log "Go toolchain missing — installing (needed for go-based tools: katana/gau/gf/…)"
  _sudo apt-get install -y golang-go >/dev/null 2>&1 \
    || _sudo apt-get install -y golang >/dev/null 2>&1 || true
  if have go; then ok "go present: $(go version 2>/dev/null | awk '{print $3}')"; return 0; fi
  warn "Could not install Go automatically — 'apt install golang-go', then re-run to get the Go tools."
  return 1
}

# Ensure pipx for Python-tool installs. Best-effort.
ensure_pipx() {
  have pipx && return 0
  _sudo apt-get install -y pipx >/dev/null 2>&1 \
    || "$PY" -m pip install --user -q pipx >/dev/null 2>&1 || true
  have pipx
}

# Build a Go tool and place it on PATH. <bin> <module@version>
# Locates the compiled binary in GOBIN / GOPATH/bin / ~/go/bin / /root/go/bin
# (covers running as the user or under sudo) and copies it to INSTALL_BIN.
go_install_link() {
  local bin="$1" pkg="$2" gobin src
  ensure_go || return 1
  log "go install $pkg"
  go install "$pkg" >/dev/null 2>&1 || { warn "go install failed for $pkg"; return 1; }
  gobin="$(go env GOBIN 2>/dev/null)"
  [[ -z "$gobin" ]] && gobin="$(go env GOPATH 2>/dev/null)/bin"
  for src in "$gobin/$bin" "$HOME/go/bin/$bin" "/root/go/bin/$bin" "$HOME/go/bin/${bin}.exe"; do
    [[ -x "$src" ]] || continue
    _sudo install -m 0755 "$src" "$INSTALL_BIN/$bin" 2>/dev/null \
      || { _sudo cp -f "$src" "$INSTALL_BIN/$bin" && _sudo chmod 0755 "$INSTALL_BIN/$bin"; } 2>/dev/null || true
    have "$bin" && { ok "$bin -> $INSTALL_BIN/$bin"; return 0; }
  done
  warn "built $bin but could not copy it onto PATH (looked in: $gobin, ~/go/bin, /root/go/bin)."
  return 1
}

# Smart per-tool installer. <bin> <apt-pkg> <hint>
install_tool() {
  local bin="$1" apt="$2" hint="$3"
  have "$bin" && { ok "$bin (already present)"; return 0; }

  # 1) apt first when a package is named.
  if [[ -n "$apt" ]]; then
    _sudo apt-get install -y "$apt" >/dev/null 2>&1 || true
    have "$bin" && { ok "$bin (apt: $apt)"; return 0; }
  fi

  # 2) hint-driven install. A Go hint is "go install <pkg>@ver" or a bare
  #    "<module>/...@ver"; anything else is treated as a Python package.
  if [[ "$hint" == go\ install\ * ]]; then
    go_install_link "$bin" "${hint#go install }" && return 0
  elif [[ "$hint" == *"/"*"@"* ]]; then
    go_install_link "$bin" "$hint" && return 0
  elif [[ -n "$hint" ]]; then
    if ensure_pipx && pipx install "$hint" >/dev/null 2>&1 && have "$bin"; then
      ok "$bin (pipx: $hint)"; return 0
    fi
    "$PY" -m pip install --user -q "$hint" >/dev/null 2>&1 || true
    have "$bin" && { ok "$bin (pip: $hint)"; return 0; }
  fi

  warn "Could not auto-install $bin — install manually${hint:+: $hint}."
  return 1
}

sudo true 2>/dev/null || true      # prime sudo once so the loop does not stall per-tool
_sudo apt-get update -qq || true
FAILED=()
for entry in "${MISSING[@]}"; do
  IFS=':' read -r bin apt hint flag <<<"$entry"
  log "Installing $bin ..."
  install_tool "$bin" "$apt" "$hint" || FAILED+=("$bin")
done

# netexec family (internal only) — pipx package, resolved via nxc_bin.
if [[ "$KIT_MODE" != "external" ]]; then
  if nxc_bin >/dev/null 2>&1; then
    ok "$(nxc_bin) (already present)"
  elif ensure_pipx && pipx install netexec >/dev/null 2>&1 && nxc_bin >/dev/null 2>&1; then
    ok "$(nxc_bin) (pipx: netexec)"
  else
    warn "Install netexec manually: pipx install netexec"
  fi
fi

if (( ${#FAILED[@]} )); then
  warn "Still missing after install attempt: ${FAILED[*]}"
  warn "These modules degrade gracefully; install the above manually if you need them."
else
  ok "Setup pass complete — all missing tools installed."
fi

# Remind the operator if Go's bin dir isn't on PATH for interactive use (the
# engine finds tools via INSTALL_BIN, but your shell may not see ~/go/bin).
if have go; then
  _gb="$(go env GOBIN 2>/dev/null)"; [[ -z "$_gb" ]] && _gb="$(go env GOPATH 2>/dev/null)/bin"
  case ":$PATH:" in *":$_gb:"*) : ;; *) [[ -d "$_gb" ]] && log "Tip: add Go's bin to PATH -> export PATH=\"\$PATH:$_gb\"";; esac
fi
