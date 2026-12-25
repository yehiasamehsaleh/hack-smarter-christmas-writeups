# CORS Misconfigurations (Easy, Guided) - Web

**HackSmarter lab:** https://www.hacksmarter.org/courses/faadf913-b0ba-424c-9cc5-63684879ed98/take

> **Chain:** a hub exposes three authenticated subsystems, each with a different CORS flaw on its `GET /api/data` endpoint (called with `credentials: 'include'`). Audit each by sending a forged `Origin` and reading the `Access-Control-Allow-Origin` (ACAO) + `Access-Control-Allow-Credentials` (ACAC) response: **Reflected Origin** (critical), **Faulty Regex** (critical, the sneaky one), and **Wildcard `*`** (low).
> This is a guided lab; per-deployment credentials are read live and not published here.

## Setup

The "HSM Hub" links three internal apps, each login-gated and each loading its data with:

```js
fetch('/api/data', { credentials: 'include' })   // sends the session cookie cross-origin IF CORS allows it
```

So the question for each is: does the server reflect an attacker origin **and** allow credentials? If yes, an attacker page can read the victim's authenticated JSON. Test with an intercepting client, not DevTools - you are lying about `Origin`:

```
$ curl -s -D- -o/dev/null -b session.jar -H "Origin: https://evil.com" http://$T:<port>/api/data | grep -i access-control
```

## Subsystem 1 - Inventory Management: Reflected Origin (critical)

Reflects **any** origin verbatim and allows credentials:

```
Origin: https://evil.com              -> Access-Control-Allow-Origin: https://evil.com
                                         Access-Control-Allow-Credentials: true
Origin: null                          -> ACAO: null            + ACAC: true
Origin: https://evil.sub.example      -> ACAO: <reflected>     + ACAC: true
```

Any attacker-controlled page can `fetch('/api/data',{credentials:'include'})`, read the victim's authenticated inventory JSON, and exfiltrate it. **Severity: high** (reflected origin + credentials).

## Subsystem 2 - Blueprint Archives: Faulty Regex (critical, looks safe)

Untrusted origins get **no ACAO at all** - so a quick test says "not vulnerable". The trusted value is an internal domain (`hacksmarter-manufacturing.hsm`), but the server's origin check is an **unanchored substring match**, so any origin that merely *contains* that string is trusted:

```
Origin: https://hacksmarter-manufacturing.hsm            -> ACAO: <reflected> + ACAC: true   (the legit one)
Origin: https://hacksmarter-manufacturing.hsm.evil.com   -> ACAO: <reflected> + ACAC: true   (ATTACKER domain!)
Origin: https://evil.hacksmarter-manufacturing.hsm       -> ACAO: <reflected> + ACAC: true
Origin: https://x-hacksmarter-manufacturing.hsm          -> ACAO: <reflected> + ACAC: true
```

`hacksmarter-manufacturing.hsm.evil.com` is a domain an attacker can register/control, yet it is trusted with credentials. **Severity: high** (account-takeover-capable), and it is the one a shallow test misses.

## Subsystem 3 - User Administration: Wildcard `*` (low)

```
Origin: anything   -> Access-Control-Allow-Origin: *      (no ACAC)
```

A literal `*` cannot be combined with credentials - browsers refuse to send cookies to a wildcard ACAO - so the victim's *authenticated* data is not readable cross-origin. This only exposes data that is already public/unauthenticated. **Severity: low / informational.**

## Why it works / root cause

- **Reflected origin + credentials:** echoing `Origin` into ACAO while sending `ACAC: true` trusts every website equally.
- **Faulty regex:** matching the trusted domain as a *substring* (unanchored, or no full-host comparison) lets `trusted.tld.attacker.com` and `anything-trusted.tld` pass. The "no header for random origins" behaviour hides it until you craft an origin that satisfies the broken pattern.
- **Wildcard `*`:** permissive but credential-safe by browser rule; only a data-exposure risk if the data itself is sensitive-yet-public.

## Defence

- Never reflect `Origin`. Compare against an **exact** allow-list of full origins (scheme + host + port).
- Never match origins with `contains`/`startswith`/`endswith` or an unanchored regex; parse and compare the whole origin.
- Only send `Access-Control-Allow-Credentials: true` for a vetted exact origin, never with `*` and never with a reflected value.
