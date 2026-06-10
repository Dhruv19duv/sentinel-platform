#!/usr/bin/env bash
# SENTINEL — Deployment Script
# =========================================
# Usage:
#   ./scripts/deploy.sh              # Deploy frontend to Vercel
#   ./scripts/deploy.sh --help       # Show this help
#
# Prerequisites:
#   1. Push the repo to GitHub:
#      git remote add origin https://github.com/YOUR_USER/sentinel.git
#      git push -u origin main
#
#   2. Install Vercel CLI:
#      npm install -g vercel
#
#   3. Link frontend to Vercel:
#      cd web/frontend
#      vercel link
#
#   4. Set environment variables in Vercel dashboard:
#      - VITE_API_URL (your backend URL)
#      - VITE_WS_URL  (your WebSocket URL)
#
# =========================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FRONTEND_DIR="$SCRIPT_DIR/../web/frontend"

echo "╔═══════════════════════════════════════════╗"
echo "║      SENTINEL — Vercel Deployment         ║"
echo "╚═══════════════════════════════════════════╝"

if [ "${1:-}" = "--help" ]; then
    sed -n '/^#/p' "$0" | head -30
    exit 0
fi

echo ""
echo "Step 1: Install frontend dependencies..."
cd "$FRONTEND_DIR"
npm install

echo ""
echo "Step 2: Build frontend (TypeScript + Vite)..."
npm run build

echo ""
echo "Step 3: Deploy to Vercel..."
if command -v vercel &> /dev/null; then
    vercel --prod
    echo ""
    echo "✅ Done! Your dashboard is live."
else
    echo ""
    echo "⚠️  Vercel CLI not found. Install with: npm install -g vercel"
    echo ""
    echo "Alternatively, deploy via Vercel dashboard:"
    echo "  1. Go to https://vercel.com/import"
    echo "  2. Import your GitHub repo (YOUR_USER/sentinel)"
    echo "  3. Set Framework: Vite"
    echo "  4. Root Directory: web/frontend"
    echo "  5. Build Command: npm run build"
    echo "  6. Output Dir: dist"
    echo "  7. Add env vars: VITE_API_URL, VITE_WS_URL"
    echo "  8. Deploy!"
fi
