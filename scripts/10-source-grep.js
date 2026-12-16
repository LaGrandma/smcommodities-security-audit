// ============================================================
// SURAGRO v4 — Source Code XSS Grep
// No page navigation, no hooks — just greps the source code
// for dangerous patterns. Simple and reliable.
// Paste into browser console on smcommodities.com
// ============================================================

(function sourceGrep() {
    console.log("%c=== SOURCE CODE XSS GREP ===", "color: red; font-size: 16px;");

    // Get all inline script content
    var scripts = document.querySelectorAll('script');
    var src = '';
    for (var i = 0; i < scripts.length; i++) {
        src += scripts[i].textContent + '\n';
    }
    console.log("Total JS source length: " + src.length + " chars");

    // 1. Count innerHTML vs textContent
    var ih = (src.match(/\.innerHTML\s*[=+]/g) || []).length;
    var tc = (src.match(/\.textContent\s*[=+]/g) || []).length;
    console.log("\n%c[1] innerHTML: " + ih + " | textContent: " + tc, "color: orange; font-weight: bold;");

    // 2. Find innerHTML with template literals NOT using icSafe
    console.log("\n%c[2] innerHTML with template literals (not using icSafe):", "color: orange; font-weight: bold;");
    var lines = src.split('\n');
    var dangerousLines = [];
    for (var j = 0; j < lines.length; j++) {
        var line = lines[j];
        if (line.match(/\.innerHTML\s*[=+]/) && !line.match(/icSafe/)) {
            dangerousLines.push({ lineNum: j+1, code: line.trim().substring(0, 200) });
        }
    }
    console.log("  Found: " + dangerousLines.length + " lines");
    for (var k = 0; k < Math.min(dangerousLines.length, 30); k++) {
        var d = dangerousLines[k];
        if (d.code.match(/esc\(/) || d.code.match(/\$\{/)) {
            console.log("%c  🔴 Line " + d.lineNum + ": " + d.code, "color: red;");
        } else {
            console.log("  Line " + d.lineNum + ": " + d.code);
        }
    }

    // 3. Find innerHTML lines that USE esc() (the broken function)
    console.log("\n%c[3] innerHTML using broken esc():", "color: orange; font-weight: bold;");
    var escLines = [];
    for (var j2 = 0; j2 < lines.length; j2++) {
        var line2 = lines[j2];
        if (line2.match(/\.innerHTML/) && line2.match(/esc\(/) && !line2.match(/icSafe/)) {
            escLines.push({ lineNum: j2+1, code: line2.trim().substring(0, 200) });
        }
    }
    console.log("  Found: " + escLines.length + " lines using esc() in innerHTML");
    for (var k2 = 0; k2 < escLines.length; k2++) {
        console.log("%c  🔴 Line " + escLines[k2].lineNum + ": " + escLines[k2].code, "color: red;");
    }

    // 4. Find esc() used OUTSIDE of value= attributes (more dangerous)
    console.log("\n%c[4] esc() usage analysis:", "color: orange; font-weight: bold;");
    var escTotal = (src.match(/esc\(/g) || []).length;
    var escInValue = (src.match(/value=['"]?\$?\{?esc\(/g) || []).length;
    // Also count value= with single quote wrapping using esc
    var escInValue2 = (src.match(/value='[^']*esc\(/g) || []).length;
    console.log("  Total esc() calls: " + escTotal);
    console.log("  esc() in value= attributes: " + (escInValue + escInValue2) + " (usually safe)");
    console.log("  esc() in other contexts: " + (escTotal - escInValue - escInValue2) + " (potentially dangerous)");

    // 5. Find template literals with ${} that go into innerHTML WITHOUT any escaping
    console.log("\n%c[5] innerHTML with unescaped template variables:", "color: orange; font-weight: bold;");
    var unsafeTemplates = [];
    for (var j3 = 0; j3 < lines.length; j3++) {
        var line3 = lines[j3];
        if (line3.match(/\.innerHTML/) && line3.match(/\$\{/) && !line3.match(/esc\(/) && !line3.match(/icSafe/)) {
            unsafeTemplates.push({ lineNum: j3+1, code: line3.trim().substring(0, 200) });
        }
    }
    console.log("  Found: " + unsafeTemplates.length + " lines with raw variables in innerHTML");
    for (var k3 = 0; k3 < Math.min(unsafeTemplates.length, 20); k3++) {
        console.log("%c  🔴 Line " + unsafeTemplates[k3].lineNum + ": " + unsafeTemplates[k3].code, "color: red;");
    }

    // 6. Find eval, Function(), setTimeout with strings
    console.log("\n%c[6] Other dangerous patterns:", "color: orange; font-weight: bold;");
    var evals = (src.match(/\beval\s*\(/g) || []).length;
    var funcConstructor = (src.match(/new\s+Function\s*\(/g) || []).length;
    var docWrite = (src.match(/document\.write\s*\(/g) || []).length;
    var outerHTML = (src.match(/\.outerHTML\s*=/g) || []).length;
    var insertAdj = (src.match(/insertAdjacentHTML\s*\(/g) || []).length;
    console.log("  eval(): " + evals);
    console.log("  new Function(): " + funcConstructor);
    console.log("  document.write(): " + docWrite);
    console.log("  outerHTML =: " + outerHTML);
    console.log("  insertAdjacentHTML(): " + insertAdj);

    // 7. Check esc() and icSafe() function definitions
    console.log("\n%c[7] Sanitization function definitions:", "color: orange; font-weight: bold;");
    for (var j4 = 0; j4 < lines.length; j4++) {
        if (lines[j4].match(/function\s+esc\s*\(/)) {
            console.log("  esc() defined at line " + (j4+1) + ": " + lines[j4].trim());
        }
        if (lines[j4].match(/function\s+icSafe\s*\(/)) {
            console.log("  icSafe() defined at line " + (j4+1) + ": " + lines[j4].trim());
        }
    }

    // 8. Test esc() live
    console.log("\n%c[8] Live function tests:", "color: orange; font-weight: bold;");
    if (typeof esc === 'function') {
        var tests = [
            '<script>alert(1)</script>',
            '<img src=x onerror=alert(1)>',
            '"><svg onload=alert(1)>',
            "' onclick=alert(1) '",
            '&lt;already encoded&gt;'
        ];
        for (var t = 0; t < tests.length; t++) {
            var input = tests[t];
            var output = esc(input);
            var safe = (output.indexOf('<') === -1 && output.indexOf('>') === -1);
            console.log((safe ? "  ✅ " : "  🔴 ") + "esc('" + input + "') → '" + output + "'");
        }
    }

    // Summary
    console.log("\n%c=== SUMMARY ===", "color: red; font-size: 14px;");
    console.log("innerHTML sinks: " + ih);
    console.log("innerHTML using broken esc() (no icSafe): " + escLines.length);
    console.log("innerHTML with raw template vars (no escaping at all): " + unsafeTemplates.length);
    console.log("Total dangerous innerHTML lines (no icSafe): " + dangerousLines.length);

    if (escLines.length > 0 || unsafeTemplates.length > 0) {
        console.log("%c\n🔴 EXPLOITABLE: There are " + (escLines.length + unsafeTemplates.length) + " innerHTML paths with weak/no sanitization", "color: red; font-size: 14px;");
        console.log("These are your targets for manual XSS testing.");
    }

    console.log("\n=== GREP COMPLETE ===");
})();
