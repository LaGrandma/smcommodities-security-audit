// ============================================================
// SURAGRO v4 — localStorage / IndexedDB Audit
// Run this in the browser console while on smcommodities.com
// ============================================================

(function auditClientStorage() {
    console.log("=== SURAGRO v4 Client Storage Audit ===\n");

    // 1. localStorage analysis
    console.log("[1] localStorage Keys:");
    for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i);
        const val = localStorage.getItem(key);
        const size = new Blob([val]).size;
        console.log(`  Key: "${key}" — ${size} bytes`);

        // Try to parse as JSON
        try {
            const parsed = JSON.parse(val);
            if (typeof parsed === 'object' && parsed !== null) {
                console.log(`    Type: JSON object`);
                console.log(`    Top-level keys: ${Object.keys(parsed).join(', ')}`);

                // Count records per collection
                for (const [k, v] of Object.entries(parsed)) {
                    if (Array.isArray(v)) {
                        console.log(`    Collection "${k}": ${v.length} records`);
                    }
                }
            }
        } catch (e) {
            console.log(`    Type: plain string (${val.length} chars)`);
        }
    }

    // 2. Check total localStorage usage
    let totalSize = 0;
    for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i);
        totalSize += localStorage.getItem(key).length * 2; // UTF-16
    }
    console.log(`\n[2] Total localStorage usage: ~${(totalSize / 1024).toFixed(1)} KB`);

    // 3. IndexedDB enumeration
    console.log("\n[3] IndexedDB Databases:");
    if (indexedDB.databases) {
        indexedDB.databases().then(dbs => {
            dbs.forEach(db => {
                console.log(`  Database: "${db.name}" (version ${db.version})`);
            });
            if (dbs.length === 0) console.log("  (none found)");
        });
    } else {
        console.log("  (indexedDB.databases() not supported — try Firefox)");
    }

    // 4. Check for sensitive data patterns
    console.log("\n[4] Sensitive Data Scan:");
    const suragro = localStorage.getItem('suragro15');
    if (suragro) {
        const data = JSON.parse(suragro);
        const sensitivePatterns = [
            { name: 'Email addresses', regex: /[\w.-]+@[\w.-]+\.\w+/g },
            { name: 'Phone numbers', regex: /\+?\d[\d\s-]{8,}\d/g },
            { name: 'API keys/tokens', regex: /(key|token|secret|password|api)[=:]["']?\w{16,}/gi },
            { name: 'Dollar amounts', regex: /\$[\d,]+\.?\d*/g },
            { name: 'Bank/SWIFT codes', regex: /\b[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?\b/g },
        ];

        const dataStr = JSON.stringify(data);
        sensitivePatterns.forEach(({ name, regex }) => {
            const matches = dataStr.match(regex);
            if (matches) {
                console.log(`  ⚠️  ${name}: ${matches.length} found`);
                console.log(`      Samples: ${matches.slice(0, 3).join(', ')}`);
            } else {
                console.log(`  ✅ ${name}: none found`);
            }
        });
    } else {
        console.log("  No 'suragro15' key found — app may not have data yet.");
    }

    // 5. Session/cookie check
    console.log("\n[5] Cookies:");
    if (document.cookie) {
        document.cookie.split(';').forEach(c => {
            console.log(`  ${c.trim()}`);
        });
    } else {
        console.log("  No cookies set (expected — app is cookieless)");
    }

    // 6. Service workers
    console.log("\n[6] Service Workers:");
    if ('serviceWorker' in navigator) {
        navigator.serviceWorker.getRegistrations().then(regs => {
            regs.forEach(r => console.log(`  ${r.scope} — ${r.active?.scriptURL}`));
            if (regs.length === 0) console.log("  None registered");
        });
    }

    console.log("\n=== Audit Complete ===");
})();
