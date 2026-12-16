# Remediation Guide — smcommodities.com (SURAGRO v4)

Step-by-step instructions to fix each vulnerability identified in the security assessment.

---

## P0 (Fix Immediately)

### Fix 1: Implement Server-Side Authentication

The current auth gate is CSS-only. Replace it with Cloudflare Access for the fastest fix.

**Option A: Cloudflare Access (recommended — no code changes)**

1. Go to Cloudflare dashboard → Zero Trust → Access → Applications
2. Add an application → Self-hosted
3. Set the application domain to `smcommodities.com`
4. Add an access policy (e.g., allow specific email addresses)
5. Save — Cloudflare will now require authentication before serving any content

**Option B: Custom auth (if you need user accounts)**

Add a backend (Cloudflare Workers or external server) that:
1. Validates credentials server-side
2. Issues a signed JWT or session token
3. Returns application code **only after** successful authentication
4. Validates the token on every API request

```javascript
// Example: Cloudflare Worker auth check
export default {
  async fetch(request, env) {
    const cookie = request.headers.get('Cookie');
    const session = parseSession(cookie);

    if (!session || !await validateSession(session, env)) {
      return new Response(loginPage, {
        headers: { 'Content-Type': 'text/html' }
      });
    }

    // Only serve the app after auth
    return env.ASSETS.fetch(request);
  }
};
```

---

### Fix 2: Fix the `esc()` Function

**Current (broken):**
```javascript
function esc(s) { return String(s || '').replace(/'/g, "&#39;"); }
```

**Fixed:**
```javascript
function esc(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
```

This encodes all five HTML-sensitive characters. Apply this change and every use of `esc()` throughout the app becomes safe.

**Also fix `icSafe()`** — tighten the regex to prevent attribute injection:

```javascript
function icSafe(s) {
  // First, encode everything
  let safe = String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

  // Only allow <i class="ic-{letters/hyphens}"></i> — no other attributes
  safe = safe.replace(
    /&lt;i class=&quot;(ic-[a-z-]+)&quot;&gt;&lt;\/i&gt;/g,
    '<i class="$1"></i>'
  );

  return safe;
}
```

---

### Fix 3: Add Content-Security-Policy Header

Create a `_headers` file in the root of your Cloudflare Pages project:

```
/*
  Content-Security-Policy: default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
```

This locks down script loading to only the app itself and the PDF.js CDN. Even if XSS is found, the browser will block unauthorized script execution and data exfiltration.

**Testing:** After deploying, open DevTools → Console and check for CSP violation errors. Fix any legitimate resources that get blocked.

---

## P1 (Fix This Week)

### Fix 4: Audit innerHTML Assignments

The app has 370 `innerHTML` assignments. For each one, decide:

**Can it use `textContent` instead?**
If the content doesn't need HTML rendering, switch to `textContent`:

```javascript
// Before (vulnerable):
el.innerHTML = userInput;

// After (safe):
el.textContent = userInput;
```

**Does it need HTML rendering?**
If it renders tables, badges, or formatted content, ensure all user data passes through the fixed `esc()`:

```javascript
// Before (vulnerable — raw template variable):
tb.innerHTML = db.compras.map(c => `<tr><td>${c.num}</td><td>${c.proveedor}</td></tr>`).join('');

// After (safe — escaped):
tb.innerHTML = db.compras.map(c => `<tr><td>${esc(c.num)}</td><td>${esc(c.proveedor)}</td></tr>`).join('');
```

**Priority targets** (from source analysis):
1. The 110 innerHTML assignments with **zero escaping** (raw `${}` template variables)
2. The 11 innerHTML assignments using **only `esc()`** (broken until Fix 2 is applied)
3. The remaining 223 innerHTML assignments without `icSafe()`

**How to find them:** Run `10-source-grep.js` in the browser console — it lists every dangerous line with line numbers.

---

### Fix 5: Add Remaining Security Headers

Already covered in Fix 3's `_headers` file. The key additions are:
- `Strict-Transport-Security` — forces HTTPS for all future visits
- `Referrer-Policy` — prevents URL leakage to external sites
- `Permissions-Policy` — disables unnecessary browser APIs

---

### Fix 6: Disable TLS 1.0 and 1.1

1. Cloudflare dashboard → SSL/TLS → Edge Certificates
2. Find "Minimum TLS Version"
3. Set to **TLS 1.2**
4. Save

This takes effect immediately. Modern browsers all support TLS 1.2+, so no users will be affected.

---

## P2 (Fix This Month)

### Fix 7: Migrate to Server-Side Storage

Currently all data lives in `localStorage` (key: `suragro15`). This means:
- Data is lost if the browser clears storage
- No multi-device sync
- No access control per user
- XSS = complete data exfiltration

**Migration path:**

1. **Stand up a backend** — Cloudflare Workers + D1 (SQLite) is the simplest option since you're already on Cloudflare:

```javascript
// Example: Cloudflare Worker API endpoint
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/sync' && request.method === 'POST') {
      const auth = await validateAuth(request, env);
      if (!auth) return new Response('Unauthorized', { status: 401 });

      const data = await request.json();
      await env.DB.prepare('INSERT OR REPLACE INTO data (user_id, collection, payload) VALUES (?, ?, ?)')
        .bind(auth.userId, data.collection, JSON.stringify(data.payload))
        .run();

      return new Response(JSON.stringify({ ok: true }));
    }
  }
};
```

2. **Implement the stubbed functions** — The app already has `dbSync()` and `dbSyncDel()` stubs ready:

```javascript
async function dbSync(coll, obj) {
  await fetch('/api/sync', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + getSessionToken()
    },
    body: JSON.stringify({ collection: coll, payload: obj })
  });
}
```

3. **Keep localStorage as offline cache** — sync to server when online, fall back to local when offline.

---

### Fix 8: Replace innerHTML with textContent

Systematic approach:

```bash
# Find all innerHTML assignments in the source
# (Run 10-source-grep.js for exact line numbers)
```

For each assignment, ask: "Does this content contain HTML tags that need rendering?"

- **No** → Replace with `textContent` (safe by default)
- **Yes** → Ensure all dynamic values use `esc()` (after Fix 2)

Common patterns to fix:

```javascript
// UNSAFE: Dynamic value in element content
el.innerHTML = data.name;
// FIX:
el.textContent = data.name;

// UNSAFE: Dynamic value in template
el.innerHTML = `<span>${data.name}</span>`;
// FIX:
el.innerHTML = `<span>${esc(data.name)}</span>`;

// UNSAFE: Dynamic value in attribute
el.innerHTML = `<input value="${data.name}">`;
// FIX:
el.innerHTML = `<input value="${esc(data.name)}">`;
```

---

## P3 (Fix When Convenient)

### Update PDF.js

Current version: 3.11.174. Update to latest:

```html
<script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/4.x.x/pdf.min.js"></script>
```

Update the worker URL in the app code:
```javascript
pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/4.x.x/pdf.worker.min.js';
```

### Consider a Frontend Framework

Long-term, migrating from vanilla JS to React, Vue, or Svelte would provide:
- Automatic XSS protection (frameworks escape output by default)
- Component-based architecture (easier to audit)
- Better tooling (linting, testing)

This is a large effort and not urgent if the other fixes are applied.

---

## Verification

After applying fixes, re-run the audit scripts to verify:

```bash
# Check headers
bash scripts/01-recon.sh

# Check sanitization (browser console)
# Paste scripts/08-full-xss-audit.js

# Check innerHTML sinks (browser console)
# Paste scripts/10-source-grep.js
```

Expected results after remediation:
- All 6 security headers present
- `esc()` escapes all 5 HTML characters
- 0 innerHTML assignments with raw template variables
- Auth bypass no longer possible (Cloudflare Access blocks unauthenticated requests)
- TLS 1.0/1.1 disabled
