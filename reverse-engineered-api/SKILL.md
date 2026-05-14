---
name: reverse-engineered-api
description: >
  Guide for building API clients against undocumented, reverse-engineered, or community-documented vendor APIs
  (home automation, IoT, consumer services, etc.). Use this skill whenever integrating with an API that has no
  official SDK or public documentation — or where the official docs are incomplete and community reverse-engineering
  fills the gaps. Trigger on phrases like "integrate with [vendor]", "add [device] support", "reverse-engineer",
  "undocumented API", "no official docs", or when working with consumer IoT APIs (ChargePoint, MyQ, SmartHQ,
  Sonos UPnP, Total Connect, Ecobee, etc.). Also use when debugging a broken integration where the vendor may
  have changed their API without notice.
---

# Integrating with Reverse-Engineered APIs

## Why this skill exists

Undocumented APIs break in ways that documented APIs don't. The vendor owes you nothing — no changelog, no deprecation notice, no migration guide. When a response envelope changes from a raw array to `{"data": [...]}`, or a cookie name rotates from `coulomb_sess` to `auth-session`, or a vendor deploys DataDome and your login starts returning CAPTCHAs — you find out at runtime, from a user, with no stack trace that points to the cause.

This skill captures hard-won patterns from building and maintaining integrations against ChargePoint, MyQ, GE SmartHQ, Resideo Total Connect 2.0, Sonos (UPnP/SOAP), and Ecobee — six vendor APIs with zero to minimal official documentation, active anti-automation measures, and response formats that shift without warning.

The patterns are general. They apply to any API where you're working from intercepted traffic, community FOSS libraries, or someone's GitHub gist rather than an official developer portal.

---

## Phase 1: Reconnaissance (before writing code)

Resist the urge to start coding from a single curl example. The integration will live for months or years; spend an hour understanding the landscape first.

### Find the community prior art

Search for open-source libraries that already integrate with this API. They are your primary documentation:

- **Python libraries** (pymyq, python-chargepoint, gehome, pyecobee, total-connect-client, SoCo) tend to be the most battle-tested because Home Assistant drives demand.
- **Node.js/TypeScript libraries** (node-sonos-ts, hjdhjd/myq) are common for Homebridge integrations.
- **GitHub Issues are more valuable than README files.** Search for closed issues about auth failures, response format changes, and rate limiting. These document the breakage history you'll inherit.

### Map the auth flow completely

Authentication is the hardest part of every reverse-engineered integration. Before writing a line of auth code:

1. **Identify the auth type:** OAuth 2.0 password grant? Authorization code with custom redirect? Session cookie from a 302? RSA-encrypted credentials? PIN-based exchange?
2. **Trace the full token lifecycle:** How is the token obtained? How long does it live? How is it refreshed? What happens when refresh fails — can you re-auth silently, or must the user intervene?
3. **Check for token type transitions:** Vendors evolve their auth. ChargePoint moved from `coulomb_sess` cookies to `auth-session` JWTs. SmartHQ deprecated XMPP in favor of WSS. Your client should handle both the legacy and current flow, because some accounts may still be on the old path.
4. **Look for anti-automation on the login endpoint specifically.** Login is where vendors concentrate their bot detection (DataDome, Cloudflare, reCAPTCHA). Discovery and data-fetch endpoints are usually unprotected.

### Assess the vendor's stance on third-party access

This determines your long-term maintenance burden:

| Stance | Example | Implication |
|--------|---------|-------------|
| **Actively hostile** | Chamberlain/MyQ (full API block + Security+ 3.0 hardware lockdown) | Integration will die. Consider hardware alternatives (ratgdo, local relays). |
| **Passively hostile** | ChargePoint (DataDome), Ecobee (API key freeze) | Works today, could break tomorrow. Build resilient fallbacks. |
| **Indifferent** | Sonos (UPnP still exposed), GE SmartHQ | Relatively stable, but no commitment to maintain the interface. |
| **Quietly supportive** | Ecobee (official API, but key registration frozen) | Best case, but still no contractual guarantee. |

If the vendor is actively hostile, say so explicitly in your commit message and code comments. Future maintainers need to know this integration has an expiration date.

---

## Phase 2: Auth implementation

### The redirect-blocking pattern

Many vendor APIs authenticate via a POST that returns a 302 redirect with a `Set-Cookie` header. If your HTTP client follows the redirect, the cookie is lost — you land on an HTML page with no usable token.

**The fix: block the redirect and read the 302 response directly.**

```swift
// iOS: URLSessionTaskDelegate that blocks redirects
private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)  // Block redirect, keep 302 response
    }
}
```

```typescript
// Node.js: fetch with redirect: 'manual'
const res = await fetch(loginUrl, {
  method: 'POST',
  body: JSON.stringify({ username, password }),
  redirect: 'manual',  // Don't follow 302
});
// res.status === 302 — read Set-Cookie from res.headers
```

After login, use a normal session (with redirects) for all subsequent API calls.

### Cookie extraction: trust nothing

Vendor Set-Cookie headers are inconsistent. Parse defensively:

1. **Check the raw `Set-Cookie` header** with regex (e.g., `coulomb_sess=([^;]+)`).
2. **Check the cookie jar** as a fallback — some HTTP clients parse Set-Cookie automatically but don't expose the raw header.
3. **Handle header case variance** — check both `Set-Cookie` and `set-cookie`.
4. **URL-decode cookie values** — some contain percent-encoded characters.
5. **Watch for special characters** — `#`, `?`, `+`, `/`, `=` in cookie values need quoting in shell contexts and percent-encoding in form bodies.

### Support multiple token types simultaneously

When a vendor transitions auth mechanisms, your client encounters both in the wild:

```swift
// Try the new token type first, fall back to legacy
if let coulomb = extractCookie("coulomb_sess") {
    token = coulomb; tokenType = "coulomb_sess"
} else if let auth = extractCookie("auth-session") {
    token = auth; tokenType = "auth-session"
}

// If you got the new type, try to exchange for legacy (some endpoints only accept legacy)
if tokenType == "auth-session" {
    if let exchanged = try? await exchangeToken(auth: token) {
        token = exchanged; tokenType = "coulomb_sess"
    }
}

// Build request headers based on whichever type you have
func authHeaders() -> [String: String] {
    switch tokenType {
    case "coulomb_sess": return ["Cookie": "coulomb_sess=\(token)", "cp-session-token": token]
    default:             return ["Authorization": "Bearer \(token)"]
    }
}
```

### User-Agent spoofing

Most vendor APIs check User-Agent and reject generic clients. Mimic the vendor's own mobile app:

```
ChargePoint/6.0.0 CFNetwork/1568.200.51 Darwin/24.1.0
myQ/23050.06 CFNetwork/1399 Darwin/22.1.0
```

Include `CFNetwork` and `Darwin` versions that match a real iOS release — DataDome and similar bot detectors validate these against known TLS fingerprints. Native iOS `URLSession` naturally has the right TLS fingerprint; Node.js `fetch` may not, which is why server-side auth can fail even with correct headers.

### Community-extracted client credentials

Many reverse-engineered integrations require OAuth `client_id` / `client_secret` values extracted from the vendor's mobile app. These are already public in FOSS libraries (pymyq, gehome, python-chargepoint). It is acceptable to hardcode these inline if:

- The value is the vendor's mobile-app credential, not a per-user secret.
- An equivalent value is already public in a well-known open-source project.
- An inline comment states the provenance (e.g., `// Community-reverse-engineered from the iOS SmartHQ app; same value as gehome SDK.`).
- The declaration is private / not exported.
- Per-user tokens obtained *using* these credentials are still stored securely (Keychain, encrypted config, etc.).

---

## Phase 3: Response parsing

### The cardinal rule: never assume response shape

This is the single most common failure mode. The API returns `{"data": [...], "pagination": {...}}` but your code expects a raw array. Or the field is `userId` today and `user_id` tomorrow. Or the list comes back as `{"chargers": [...]}` in the docs but `{"data": [...]}` in production.

**Always parse with fallbacks:**

```swift
// Handle: raw array, {"data": [...]}, {"chargers": [...]}, {"items": [...]}
let items: [[String: Any]]
if let arr = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
    items = arr
} else if let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          let arr = (obj["data"] ?? obj["items"] ?? obj["chargers"]) as? [[String: Any]] {
    items = arr
} else {
    // LOG THE RAW RESPONSE — this is what makes debugging possible
    let raw = String(data: data.prefix(500), encoding: .utf8) ?? "<non-utf8>"
    print("API: unexpected response format: \(raw)")
    throw URLError(.cannotParseResponse)
}
```

```typescript
// Same pattern in TypeScript
const raw = await res.json();
const items = Array.isArray(raw) ? raw : (raw.data ?? raw.items ?? raw.chargers ?? []);
```

### Key path fallbacks for field names

Vendor APIs are inconsistent about casing and nesting:

```swift
// Check multiple paths for the same value
let userId = user["userId"] as? Int
    ?? user["user_id"] as? Int
    ?? json["userId"] as? Int
    ?? json["user_id"] as? Int
    ?? 0
```

### Log the raw response on parse failure

This is the most important debugging pattern in this entire skill. When parsing fails, log the first 300–500 bytes of the raw response body. This turns a mystery ("charger list returned nothing") into a one-line fix ("oh, they wrapped it in a `data` key").

```swift
} else {
    let raw = String(data: data.prefix(500), encoding: .utf8) ?? "<non-utf8>"
    print("ServiceName: endpoint-name unexpected format: \(raw)")
    throw ...
}
```

Without this, you're debugging blind. With it, the fix is usually obvious from the logs.

### Double-encoded content (XML/SOAP/UPnP)

Some protocols nest encoded content inside encoded content. Sonos UPnP returns SOAP responses containing DIDL-Lite XML where track metadata is entity-encoded twice:

```
First decode:  &lt;dc:title&gt;You&amp;apos;re Awesome&lt;/dc:title&gt;
Second decode: <dc:title>You&apos;re Awesome</dc:title>
Value:         You're Awesome
```

When dealing with SOAP, UPnP, or any XML-over-XML protocol:
1. Decode the outer envelope first.
2. Extract the inner content as a string.
3. Decode and parse the inner content separately.
4. Apply entity decoding (`&amp;`, `&apos;`, `&quot;`, `&lt;`, `&gt;`, `&#39;`, `&#x27;`) — and decode `&amp;` **last**, because premature `&amp;` → `&` creates new entities.

### Identifier format quirks

Device identifiers often have suffixes, prefixes, or encoding that varies by context:

- Sonos UDN: root device is `RINCON_xxx`, sub-devices append `_MS` or `_MR`. Grouping commands need the bare ID; using `_MR` returns UPnP error 501.
- SmartHQ appliance JIDs contain `@` characters that break URL construction if not percent-encoded.
- ChargePoint charger IDs come back as numbers in some endpoints and strings in others — always stringify.

When you see an identifier, check: does it need stripping, encoding, or type coercion before use in a different context?

---

## Phase 4: Error handling and resilience

### Session invalidation and re-auth

When a request returns 401/403, do not retry the same request. Instead:

1. **Clear the cached session immediately** (don't keep using a stale token).
2. **Re-authenticate from scratch** on the next poll cycle.
3. **Track consecutive auth failures.** After 2–3 failures, stop automatic retries and surface the error to the user. The credentials may be wrong, or the vendor may have blocked access.

```swift
} catch {
    accountSessions.removeValue(forKey: accountIndex)  // Invalidate
    consecutiveFailures += 1
    if consecutiveFailures >= 2 {
        authFailed = true  // Stop polling, require user intervention
    }
}
```

### Distinguish retryable from permanent errors

| Status | Meaning | Action |
|--------|---------|--------|
| 401/403 | Auth expired or blocked | Clear session, re-auth (but don't retry infinitely) |
| 429 | Rate limited | Back off exponentially; respect `Retry-After` header |
| 500/502/503/504 | Server transient | Retry 2–3 times with delay |
| 400/404 | Client error or endpoint changed | Log and fail; this likely needs code changes |

### Optimistic UI with delayed verification

After sending a command (open garage, set amperage, arm alarm):

1. Update the UI immediately (optimistic).
2. Wait a few seconds (3–5s typical for IoT devices).
3. Re-poll to verify the actual state.

This prevents the UI from feeling sluggish while also ensuring it converges to truth.

### Topology caching for instant startup

Cache device identity (names, IDs, capabilities) to disk so the UI renders immediately on app launch. But **always set state to "unknown" in the cache** — stale state (showing "door closed" when it's open) is worse than showing a spinner.

---

## Phase 5: Bot protection and anti-automation

Vendors deploy these measures roughly in order of severity:

1. **User-Agent checking** — Solved by spoofing the vendor's mobile app UA.
2. **TLS fingerprinting** — Native iOS/Android URLSession passes; Node.js fetch may fail. This is why server-side auth can be unreliable even with correct headers.
3. **DataDome / Cloudflare CAPTCHA** — May block login endpoint specifically. Mitigations: browser cookie extraction (manual), native mobile client (bypasses TLS fingerprint check), or accepting that server-side auth is unreliable and keeping a direct-from-device path.
4. **Rate limiting / account lockout** — Poll conservatively (30s–3min intervals). Add jitter. Never retry auth in a tight loop.
5. **Full API block** — Chamberlain/MyQ did this. There is no software workaround. Pivot to hardware alternatives (ratgdo, local relays) or accept the integration is dead.
6. **Protocol-level lockdown** — Chamberlain Security+ 3.0, Sonos encrypted local API. Hardware and firmware changes that remove the interface entirely.

When you hit bot protection, document it explicitly in code comments so future maintainers know the constraint is external, not a bug.

---

## Phase 6: Logging strategy

Good logging is the difference between a 5-minute fix and a 3-hour mystery. For reverse-engineered APIs, log at these specific points:

### Auth flow boundaries (always log)
```
ServiceName: [account N] starting discovery...
ServiceName: [account N] discovery OK — endpoint=https://...
ServiceName: [account N] logging in...
ServiceName: [account N] login OK — got tokenType (tokenPrefix...)
ServiceName: [account N] authenticated — userId=X, tokenType=Y
ServiceName: [account N] poll error — description
```

### Parse failures (always log raw response)
```
ServiceName: charger list unexpected format: {"data":[{"id":"16870911"...
ServiceName: profile response keys: [user, status, timestamp]
```

### State changes (log counts, not individual items)
```
ServiceName: found 3 devices among 7 total
ServiceName: 1 charger changed state
```

### What NOT to log
- Full tokens (log first 16 chars max: `token.prefix(16)...`)
- Passwords, PINs, user codes
- Full response bodies on success (too noisy)

---

## Phase 7: Testing

### Write an auth flow test script

Authentication is where integrations break most often. Write a standalone test script (shell, Python, or Node) that exercises each step of the auth flow independently:

```bash
# Step 1: Discovery
curl -X POST https://discovery.vendor.com/v3/globalconfig \
  -H "Content-Type: application/json" \
  -d '{"username":"test@example.com"}'

# Step 2: Login (note: redirect blocked)
curl -X POST https://sso.vendor.com/v1/login \
  -H "User-Agent: VendorApp/1.0 CFNetwork/... Darwin/..." \
  -d '{"username":"...","password":"..."}' \
  -L --max-redirs 0 -v  # Show headers, don't follow redirects

# Step 3: Use token for API call
curl https://api.vendor.com/v1/devices \
  -H "Cookie: session_token=..." \
  -H "Authorization: Bearer ..."
```

This script is invaluable when auth breaks — you can isolate which step failed without running the full application. Keep it in `scripts/` or `tests/`.

### Treat community FOSS libraries as living documentation

When your integration breaks:
1. Check the community library's recent commits and issues first.
2. If they fixed the same break, read their diff — it shows you exactly what changed.
3. If they haven't fixed it yet, your logs (see Phase 6) will tell you what changed on the API side.

---

## Quick reference: patterns by category

### Auth
| Pattern | When to use |
|---------|-------------|
| Redirect blocking | Login returns 302 with Set-Cookie |
| Dual token type support | Vendor transitioning auth mechanisms |
| Cookie jar + manual header parsing | Cookie extraction unreliable through one method alone |
| Community client credentials inline | FOSS-published vendor app constants (not per-user) |
| Token exchange (new → legacy) | Some endpoints only accept the old auth format |

### Parsing
| Pattern | When to use |
|---------|-------------|
| Envelope fallback (`data` / `items` / raw array) | Any list endpoint |
| Key path fallbacks (`userId` / `user_id`) | Any object with inconsistent field names |
| Raw response logging on failure | Every parse path (non-negotiable) |
| Double-decode for nested XML | SOAP, UPnP, any XML-in-XML |
| Identifier normalization (strip suffix, stringify) | Cross-endpoint ID usage |

### Resilience
| Pattern | When to use |
|---------|-------------|
| Session invalidation on 401 | Every authenticated request |
| Consecutive failure counter → stop | Prevent auth retry storms |
| Optimistic UI + delayed re-poll | After any command/mutation |
| Topology cache (names, not state) | App cold start |
| User-Agent matching vendor mobile app | Every request to vendor API |
