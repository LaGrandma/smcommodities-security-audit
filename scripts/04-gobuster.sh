#!/bin/bash
# ============================================================
# SURAGRO / smcommodities.com — Directory Bruteforce
# Run from Kali VM
#
# NOTE: Cloudflare Pages SPAs return 200 for all paths,
# so we filter by response SIZE to find real vs SPA fallback.
# ============================================================

TARGET="https://smcommodities.com"
OUT="./results"
mkdir -p "$OUT"

# First, get the baseline SPA response size
echo "=== Getting baseline SPA response size ==="
BASELINE_SIZE=$(curl -s "$TARGET/this-path-does-not-exist-12345" | wc -c)
echo "Baseline (SPA fallback) size: $BASELINE_SIZE bytes"

echo ""
echo "=== Running gobuster with size filtering ==="
echo "Looking for responses that differ from the SPA fallback..."
echo ""

if command -v gobuster &>/dev/null; then
    # Run gobuster — all will return 200, so we can't filter by status
    gobuster dir \
        -u "$TARGET" \
        -w /usr/share/wordlists/dirb/common.txt \
        -t 30 \
        -o "$OUT/gobuster-raw.txt" \
        --no-error \
        -s "200,301,302,403" \
        2>/dev/null

    echo ""
    echo "Raw results saved. Now filtering by size..."
    echo "Entries with different size from baseline ($BASELINE_SIZE) may be real files:"
    echo ""
else
    echo "gobuster not installed. Using curl-based fallback..."
fi

# Curl-based approach (more reliable for SPAs)
echo "=== Curl-based file discovery ==="
WORDLIST=(
    # Config files
    .env .env.local .env.production .env.development
    .git/config .git/HEAD .gitignore
    wrangler.toml _headers _redirects _routes.json
    package.json package-lock.json yarn.lock
    tsconfig.json webpack.config.js vite.config.js
    # Common web files
    robots.txt sitemap.xml sitemap.xml.gz
    favicon.ico manifest.json sw.js service-worker.js
    # Backup/temp files
    index.html.bak index.bak backup.zip site.zip
    .htaccess .htpasswd
    # API/admin paths
    api api/health api/status api/config api/v1
    admin admin/login dashboard/admin
    graphql .well-known/security.txt
    # Source maps (can leak source code)
    main.js.map app.js.map bundle.js.map index.js.map
    # Static assets that might reveal structure
    assets/ static/ js/ css/ img/ images/ fonts/
)

for path in "${WORDLIST[@]}"; do
    resp=$(curl -s -o /tmp/resp_body -w "%{http_code}:%{size_download}" "$TARGET/$path")
    code=$(echo "$resp" | cut -d: -f1)
    size=$(echo "$resp" | cut -d: -f2)

    # Flag if size differs significantly from baseline (not the SPA fallback)
    diff=$((size - BASELINE_SIZE))
    if [ "$diff" -lt -100 ] || [ "$diff" -gt 100 ]; then
        echo "  🔍 /$path → $code ($size bytes) [DIFFERENT FROM BASELINE]"
    fi
done | tee "$OUT/file-discovery.txt"

echo ""
echo "=== Done. Check $OUT/ for results ==="
