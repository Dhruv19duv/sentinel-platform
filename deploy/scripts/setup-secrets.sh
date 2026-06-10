#!/usr/bin/env bash
# ============================================================
# SENTINEL — CI/CD Secrets Setup Script
# Guides you through configuring GitHub repository secrets
# ============================================================
set -euo pipefail

# Change to repo root so gh commands work regardless of invocation directory
cd "$(dirname "$0")/../.." || { echo "Failed to cd to project root"; exit 1; }

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log()   { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
fail()  { echo -e "${RED}[FAIL]${NC} $1"; }

check_deps() {
    for cmd in gh jq; do
        if ! command -v $cmd &>/dev/null; then
            fail "$cmd is required. Install: brew install $cmd"
        fi
    done
    log "gh CLI installed: $(gh --version | head -1)"
    log "jq installed: $(jq --version)"
}

check_auth() {
    if ! gh auth status 2>&1 | grep -q "Logged in"; then
        fail "Not logged in to GitHub CLI. Run: gh auth login"
    fi
    log "Authenticated as: $(gh api user | jq -r '.login')"
}

list_existing() {
    log "Existing repository secrets:"
    gh secret list 2>/dev/null || echo "  (none configured)"
    echo ""
}

set_secret() {
    local name="$1"
    local description="$2"
    local default="$3"

    echo ""
    echo -e "${CYAN}── $name ──${NC}"
    echo "  $description"
    if [ -n "$default" ]; then
        echo "  Default: $default"
    fi

    read -p "  Enter value (press Enter to skip): " value
    if [ -n "$value" ]; then
        echo "$value" | gh secret set "$name" 2>/dev/null && \
            log "✅ $name set successfully" || \
            warn "⚠️  Failed to set $name"
    else
        warn "⏭️  Skipping $name"
    fi
}

# ============================================================
# MAIN
# ============================================================
main() {
    echo ""
    echo "╔═══════════════════════════════════════════╗"
    echo "║  SENTINEL — CI/CD Secrets Setup           ║"
    echo "╚═══════════════════════════════════════════╝"
    echo ""

    check_deps
    check_auth

    # Verify we're in the right repo
    local repo
    repo=$(gh repo view --json nameWithOwner -q '.nameWithOwner' 2>/dev/null || echo "unknown")
    echo "  Repository: $repo"
    echo ""

    list_existing

    echo "This script will guide you through setting up required secrets."
    echo "Press Ctrl+C to skip or exit at any time."
    echo ""

    # Check if GitHub token has enough permissions
    if ! gh api repos/:owner/:repo/actions/secrets 2>/dev/null | head -1 > /dev/null; then
        fail "Insufficient permissions. Ensure your token has 'repo' and 'workflow' scopes."
    fi

    set_secret "ARGOCD_AUTH_TOKEN" \
        "ArgoCD API token for automated deployment sync" \
        ""

    set_secret "SLACK_WEBHOOK" \
        "Slack webhook URL for deployment notifications" \
        ""

    set_secret "DOCKER_USERNAME" \
        "Container registry username (only needed for Docker Hub)" \
        "$(gh api user | jq -r '.login')"

    set_secret "DOCKER_PASSWORD" \
        "Container registry password/token" \
        ""

    set_secret "REGISTRY_URL" \
        "Container registry hostname (default: ghcr.io)" \
        "ghcr.io"

    echo ""
    echo "╔═══════════════════════════════════════════╗"
    echo "║            Setup Complete                  ║"
    echo "╚═══════════════════════════════════════════╝"
    echo ""

    list_existing

    read -p "Run CI pipeline to verify secrets? [Y/n]: " verify
    if [[ ! "$verify" =~ ^[Nn]$ ]]; then
        log "Triggering workflow_dispatch..."
        gh workflow run sentinel-ci.yml --ref main 2>/dev/null || \
            warn "⚠️  Could not trigger workflow. Run manually: gh workflow run sentinel-ci.yml"
    fi

    log "Done! Edit any secret: gh secret set <NAME>"
}

main
