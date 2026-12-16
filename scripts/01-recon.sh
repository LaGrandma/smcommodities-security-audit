#!/bin/bash
# ============================================================
# SURAGRO / smcommodities.com — Recon & Header Analysis
# Run from Kali VM
# ============================================================

TARGET="https://smcommodities.com"
OUT="./results"
mkdir -p "$OUT"

echo "=== [1] HTTP Headers ==="
curl -sI "$TARGET" | tee "$OUT/headers.txt"

echo ""
echo "=== [2] Security Header Check ==="
echo "Checking for missing security headers..."
for header in "Content-Security-Policy" "Strict-Transport-Security" "Permissions-Policy" "Referrer-Policy" "X-Content-Type-Options" "X-Frame-Options"; do
    if grep -qi "$header" "$OUT/headers.txt"; then
        echo "  ✅ $header: PRESENT"
    else
        echo "  ❌ $header: MISSING"
    fi
done

echo ""
echo "=== [3] Sensitive File Enumeration ==="
for path in .env .git/config .git/HEAD wrangler.toml _headers _redirects \
            .htaccess wp-login.php admin login api/config \
            package.json tsconfig.json .vscode/settings.json \
            backup.sql dump.sql db.sql .DS_Store; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET/$path")
    size=$(curl -s "$TARGET/$path" | wc -c)
    # Cloudflare Pages returns the SPA (200) for all paths, so check size
    echo "  /$path → HTTP $code (${size} bytes)"
done | tee "$OUT/file-enum.txt"

echo ""
echo "=== [4] DNS Recon ==="
echo "--- A Records ---"
dig +short smcommodities.com A
echo "--- AAAA Records ---"
dig +short smcommodities.com AAAA
echo "--- MX Records ---"
dig +short smcommodities.com MX
echo "--- TXT Records ---"
dig +short smcommodities.com TXT
echo "--- NS Records ---"
dig +short smcommodities.com NS
echo "--- DMARC ---"
dig +short _dmarc.smcommodities.com TXT

echo ""
echo "=== [5] SSL/TLS Check ==="
echo | openssl s_client -connect smcommodities.com:443 -servername smcommodities.com 2>/dev/null | openssl x509 -noout -dates -subject -issuer | tee "$OUT/ssl-info.txt"

echo ""
echo "=== [6] Technology Fingerprint ==="
if command -v whatweb &>/dev/null; then
    whatweb "$TARGET" | tee "$OUT/whatweb.txt"
else
    echo "whatweb not installed — install with: sudo apt install whatweb"
fi

echo ""
echo "Done. Results saved to $OUT/"
