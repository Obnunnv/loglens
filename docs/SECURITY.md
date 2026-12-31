# Security Model

LogLens is designed for local-first, single-user or small-team use in trusted environments (home labs, classroom, isolated networks). It is **not** hardened for multi-tenant or internet-exposed deployment.

## Threat Model

| Asset | Threats | Mitigations |
|-------|---------|-------------|
| Log data (events, evidence files) | Exfiltration, tampering | Local-only by default, no network access, file permissions |
| Detection findings | Manipulation, suppression | Signature-based reconciliation preserves triage, audit trail |
| Analyst notes | Injection, XSS | HTML escaping, CSP, no inline scripts |
| Configuration | Unauthorized modification | Mutation guard, auth token, same-origin enforcement |
| Server process | RCE via log content | No shell execution, no eval, parameterized SQL |

## Defense in Depth

### 1. No Code Execution from Log Content
- **Log parsers** use regex and string manipulation only — no `eval`, `Function`, `vm`, or `child_process`
- **No dynamic code loading** — rules are static JS modules loaded at startup
- **Reports** are self-contained HTML with inline CSS, no `<script>` tags, served with `sandbox` CSP

### 2. Input Validation & Sanitization
| Layer | Validation |
|-------|------------|
| Upload | Extension allowlist, size limit, UTF-8 only, no UTF-16 BOM, no NUL bytes, magic byte checks (EVTX, XML) |
| Format | Sniffed or forced; mismatch rejected (`FORMAT_MISMATCH`) |
| Parsing | Per-record size limit, malformed records preserved not executed |
| API bodies | JSON only, 1 MB limit, must be object (not array/null) |
| Query params | Enums for filters, date parsing with bounds, LIKE escaping |
| Filenames | Sanitized to `A-Za-z0-9._-`, no path separators, length capped |
| Rule config | Schema validation: types, ranges, list lengths, unknown keys rejected |

### 3. SQL Injection Prevention
- **All queries use parameterized statements** (`db.prepare(...).run(params)`)
- **No string concatenation** in SQL — verified by code review
- **LIKE patterns** escaped via `escapeLike()` utility
- **Table/column names** never user-controlled

### 4. Cross-Site Scripting (XSS) Prevention
- **Frontend**: All untrusted content rendered through `html` tagged template with auto-escaping. `raw()` opt-in only for trusted markup.
- **No `innerHTML` with user data** — delegated event listeners via `data-action`
- **CSP**: `script-src 'self'` — blocks inline scripts, `eval`, `Function`
- **Reports**: HTML sanitized via same `escapeHtml()` utility, served with `sandbox` CSP
- **Event handlers**: No `onclick=` in templates — all via `addEventListener`

### 5. Path Traversal Prevention
- **Static serving**: `serveStatic()` decodes path segments, rejects `..`, `.`, dotfiles, null bytes
- **Evidence paths**: `evidencePathFor()` resolves against `evidenceDir`, verifies result is within base
- **Report filenames**: `reportFilename()` strips path separators and special chars
- **Upload temp files**: Random UUID names in `uploads/`, cleaned up after ingest

### 6. Authentication & Authorization
- **Optional token**: `LOGLENS_AUTH_TOKEN` env var enables Bearer/`X-LogLens-Token` auth
- **Timing-safe comparison** for token verification
- **Health endpoint public** — allows UI to detect auth requirement
- **All other API routes** require valid token when enabled
- **No role-based access** — single privilege level (full access if authenticated)

### 7. CSRF / Mutation Protection
- **Custom header required**: `X-LogLens-Request: 1` on all mutating requests
- **Same-origin check**: `Origin` header must match `Host` (scheme + host + port)
- **`Sec-Fetch-Site: cross-site` rejected** — defense against CSRF via third-party cookies
- **GET/HEAD/OPTIONS exempt** — safe methods don't require guard

### 8. Security Headers (All Responses)
```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY (reports: SAMEORIGIN)
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Cache-Control: no-store (API), no-cache (static)
```

**Reports** use stricter CSP:
```
Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'
X-Frame-Options: SAMEORIGIN
```

### 9. Evidence Integrity
- **Original files copied byte-for-byte** to `data/evidence/<importId>/<sanitized-filename>` before parsing
- **SHA-256 recorded** at ingest time for verification
- **Never modified** — parsers read from evidence copy, not original upload
- **Retained on failure** — failed/duplicate imports keep evidence for audit

### 10. Error Hygiene
- **500 responses** never leak: file paths, stack traces, SQL, config values
- **Error shape**: `{ "error": { "code": "...", "message": "..." } }` — consistent, minimal
- **Client errors (4xx)** include specific codes for programmatic handling
- **Server logs** include full error details (when not `quiet`)

## Deployment Hardening

### For Local/Lab Use (Default)
- Binds to `127.0.0.1:3000` — not accessible from network
- No auth token required
- Auto-seeds demo on empty DB

### For Multi-User / Shared Host
```bash
# Require authentication
export LOGLENS_AUTH_TOKEN=$(openssl rand -hex 32)

# Use dedicated data directory
export LOGLENS_DATA_DIR=/var/lib/loglens

# Reduce upload limit if needed
export LOGLENS_MAX_UPLOAD_MB=50

# Run behind reverse proxy (nginx/Caddy) for TLS
# Proxy must preserve Origin/Host headers for mutation guard
```

**Reverse proxy requirements**:
- Forward `Origin`, `Host`, `Sec-Fetch-Site` headers
- Don't rewrite `X-LogLens-Request` header
- Set `X-Forwarded-For` if needed (LogLens doesn't use it)

### Not Suitable For
- Internet-facing deployment without additional auth layer (VPN, SSO proxy)
- Multi-tenant environments (no data isolation between investigations)
- High-assurance/compliance environments (no audit logging of admin actions, no encryption at rest)

## Security Testing

### Automated Tests Cover
- XSS payload escaping in report HTML (`test/reports.test.js`)
- SQL injection via search filters (`test/api.test.js` — literal `%` and `'` handling)
- Path traversal in static serving and evidence download
- Upload validation: `.exe`, `.html`, `.svg`, binary NUL, UTF-16 BOM, fake EVTX, XML without `<Event>`, format mismatch, size limit
- Mutation guard: missing header, cross-origin, `Sec-Fetch-Site: cross-site`
- Auth token: 401 without token, Bearer and `X-LogLens-Token` accepted
- Error responses: no internal details in 500, no stack traces

### Manual Verification
```bash
# Run full test suite
npm test

# Run UI smoke test (Playwright)
npm run test:ui

# Check CSP headers
curl -I http://127.0.0.1:3000/ | grep -i content-security-policy

# Verify no inline scripts in frontend
grep -r "onclick\|onload\|onerror" public/js/ || echo "No inline handlers"

# Verify parameterized SQL
grep -r "db.prepare.*+" src/ | grep -v "?" || echo "All queries parameterized"
```

## Known Limitations

1. **No encryption at rest** — SQLite database and evidence files are plaintext. Use disk encryption (BitLocker, LUKS, FileVault) for sensitive environments.
2. **No audit log of admin actions** — investigation creation/deletion, rule changes, user management not logged separately.
3. **Single privilege level** — all authenticated users have full access. No read-only or analyst roles.
4. **Token in memory** — `LOGLENS_AUTH_TOKEN` stored in process env. Rotate by restarting with new token.
5. **No rate limiting** — brute force on token possible if exposed. Deploy behind rate-limiting proxy.
6. **SessionStorage for token** — token persists in browser until cleared. No automatic expiry.
7. **EVTX parsing** — uses `@ts-evtx/core` (Node.js native addon). Vulnerabilities in that library could affect LogLens.

## Reporting Security Issues

Email security@loglens.example (replace with actual contact) with:
- Description of vulnerability
- Steps to reproduce
- Impact assessment
- Node.js version, OS, LogLens version

Do not file public issues for security vulnerabilities.