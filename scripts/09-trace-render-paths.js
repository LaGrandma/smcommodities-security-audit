// ============================================================
// SURAGRO v4 — Trace Render Paths
// Finds exactly WHERE esc() output goes into innerHTML
// and tests those specific paths for XSS
// Paste into browser console on smcommodities.com
// ============================================================

(async function traceRenderPaths() {
    console.log("%c=== RENDER PATH TRACER ===", "color: red; font-size: 16px;");

    // ---- PHASE 1: Monkey-patch innerHTML to catch live assignments ----
    console.log("\n%c[PHASE 1] Hooking innerHTML to catch live XSS sinks", "color: orange; font-weight: bold;");

    const xssSinks = [];
    const marker = 'XSS-PROBE-' + Date.now();
    const markerRegex = new RegExp(marker);

    // Save originals
    const origInnerHTMLSet = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML').set;
    const origInnerHTMLGet = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML').get;

    // Patch innerHTML setter to log when our marker appears
    Object.defineProperty(Element.prototype, 'innerHTML', {
        set: function(val) {
            if (typeof val === 'string' && markerRegex.test(val)) {
                const stack = new Error().stack;
                xssSinks.push({
                    element: this.tagName + '#' + (this.id || '(no-id)') + '.' + (this.className || '(no-class)'),
                    valueSnippet: val.substring(0, 200),
                    stack: stack.split('\n').slice(1, 5).join('\n')
                });
            }
            return origInnerHTMLSet.call(this, val);
        },
        get: function() {
            return origInnerHTMLGet.call(this);
        },
        configurable: true
    });

    // Backup DB
    const backup = localStorage.getItem('suragro15');
    let db;
    try { db = JSON.parse(backup) || {}; } catch { db = {}; }
    const dbBackup = JSON.stringify(db);

    // Inject marker into every string field of every collection
    console.log("  Injecting marker into all data fields...");
    const collections = Object.keys(db);
    for (const coll of collections) {
        if (!Array.isArray(db[coll])) continue;
        if (db[coll].length === 0) {
            // Add a test record
            const testRec = { id: 'trace-test' };
            const fieldNames = ['num', 'nombre', 'proveedor', 'producto', 'comprador',
                'chofer', 'placa', 'origen', 'destino', 'concepto', 'buque',
                'booking', 'bl', 'puerto', 'notas', 'empresa', 'ruta', 'email'];
            fieldNames.forEach(f => testRec[f] = marker);
            db[coll].push(testRec);
        } else {
            // Inject marker into existing records
            db[coll].forEach(rec => {
                Object.keys(rec).forEach(key => {
                    if (typeof rec[key] === 'string' && key !== 'id') {
                        rec[key] = rec[key] + marker;
                    }
                });
            });
        }
    }
    localStorage.setItem('suragro15', JSON.stringify(db));

    // Navigate all pages to trigger renders
    console.log("  Navigating all pages...");
    const pages = [];
    document.querySelectorAll('[id^="pg-"]').forEach(el => pages.push(el.id.replace('pg-', '')));
    if (typeof inits === 'object') Object.keys(inits).forEach(p => { if (!pages.includes(p)) pages.push(p); });

    for (const page of pages) {
        try {
            if (typeof nav === 'function') nav(page);
            await new Promise(r => setTimeout(r, 200));
        } catch(e) {}
    }

    // Restore innerHTML
    Object.defineProperty(Element.prototype, 'innerHTML', {
        set: origInnerHTMLSet,
        get: origInnerHTMLGet,
        configurable: true
    });

    // Restore data
    localStorage.setItem('suragro15', dbBackup);

    console.log(`\n%c[RESULTS] Found ${xssSinks.length} innerHTML sinks that received our marker`, "color: orange; font-weight: bold;");

    if (xssSinks.length > 0) {
        // Deduplicate by element
        const unique = {};
        xssSinks.forEach(s => {
            const key = s.element;
            if (!unique[key]) unique[key] = s;
        });

        const sinkList = Object.values(unique);
        console.log(`  ${sinkList.length} unique elements receive user data via innerHTML:`);
        sinkList.forEach((s, i) => {
            console.log(`\n  --- Sink #${i+1} ---`);
            console.log(`  Element: ${s.element}`);
            console.log(`  Value (first 200 chars): ${s.valueSnippet}`);
            console.log(`  Call stack:\n${s.stack}`);
        });

        // Check if marker went through UNESCAPED
        console.log("\n%c[PHASE 2] Checking if marker appears unescaped in DOM", "color: orange; font-weight: bold;");

        // Re-inject with actual XSS payload this time
        let db2;
        try { db2 = JSON.parse(dbBackup) || {}; } catch { db2 = {}; }

        const xssMarker = '<img src=x onerror=window.__xss_render_fired=true>';
        window.__xss_render_fired = false;

        // Only inject into collections that had sinks
        const sinkElements = sinkList.map(s => s.element);
        console.log("  Targeting sink elements:", sinkElements.join(', '));

        for (const coll of Object.keys(db2)) {
            if (!Array.isArray(db2[coll])) continue;
            db2[coll].forEach(rec => {
                Object.keys(rec).forEach(key => {
                    if (typeof rec[key] === 'string' && key !== 'id') {
                        rec[key] = xssMarker;
                    }
                });
            });
        }
        localStorage.setItem('suragro15', JSON.stringify(db2));

        for (const page of pages) {
            try {
                if (typeof nav === 'function') nav(page);
                await new Promise(r => setTimeout(r, 300));
                if (window.__xss_render_fired) {
                    console.log(`%c  🔴 XSS EXECUTED on page: ${page}`, "color: red; font-size: 14px;");
                    break;
                }
            } catch(e) {}
        }

        if (!window.__xss_render_fired) {
            console.log("  Payloads reached innerHTML but were escaped before rendering");
            console.log("  This means icSafe() is protecting most paths");
            console.log("  Look for paths that use esc() WITHOUT icSafe() — these are in the stack traces above");
        }

        localStorage.setItem('suragro15', dbBackup);
    } else {
        console.log("  No sinks caught — data may not flow through innerHTML on current pages");
    }

    // ---- PHASE 3: Grep source for dangerous patterns ----
    console.log("\n%c[PHASE 3] Source code pattern analysis", "color: orange; font-weight: bold;");

    const pageSource = document.documentElement.outerHTML;

    // Find esc() used inside template literals that go to innerHTML
    const escInTemplate = pageSource.match(/\$\{esc\([^}]+\}\}/g) || [];
    console.log(`  esc() inside template literals: ${escInTemplate.length}`);
    if (escInTemplate.length > 0) {
        console.log("  Samples:");
        escInTemplate.slice(0, 10).forEach(m => console.log("    " + m));
    }

    // Find innerHTML with template literals NOT using icSafe
    const dangerousPatterns = pageSource.match(/\.innerHTML\s*=\s*`[^`]*\$\{(?!icSafe)[^`]*`/g) || [];
    console.log(`\n  innerHTML with template literals (not icSafe): ${dangerousPatterns.length}`);
    if (dangerousPatterns.length > 0) {
        console.log("  🔴 These are the most likely exploitable paths:");
        dangerousPatterns.slice(0, 15).forEach((m, i) => {
            console.log(`    ${i+1}. ${m.substring(0, 150)}`);
        });
    }

    // Find direct concatenation into innerHTML
    const concatPatterns = pageSource.match(/\.innerHTML\s*=\s*['"][^'"]*['"]\s*\+/g) || [];
    console.log(`\n  innerHTML with string concatenation: ${concatPatterns.length}`);

    // Find innerHTML where esc() is used (these rely on the broken function)
    const escInInner = pageSource.match(/\.innerHTML\s*=\s*[^;]*esc\(/g) || [];
    console.log(`\n  innerHTML assignments using esc(): ${escInInner.length}`);
    if (escInInner.length > 0) {
        console.log("  🔴 These use the BROKEN esc() function:");
        escInInner.slice(0, 10).forEach((m, i) => {
            console.log(`    ${i+1}. ${m.substring(0, 150)}`);
        });
    }

    // Find value attributes using esc (safe for value=, dangerous for other attrs)
    const escInValue = pageSource.match(/value='?\$\{esc\(/g) || [];
    const escInOther = pageSource.match(/(?<!value=)['"]?\$\{esc\(/g) || [];
    console.log(`\n  esc() in value= attributes: ${escInValue.length} (usually safe)`);
    console.log(`  esc() in other contexts: ${escInOther.length} (potentially dangerous)`);

    console.log("\n%c=== TRACE COMPLETE ===", "color: red; font-size: 16px;");
    console.log("Original data has been restored.");
})();
