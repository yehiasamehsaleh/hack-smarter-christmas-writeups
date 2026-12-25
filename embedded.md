# Embedded (Medium) - Web

**HackSmarter lab:** https://www.hacksmarter.org/courses/e67de997-e6bc-4a21-8ef4-dc0f66211495/take

> **Chain:** low-priv login -> a second user's password recovered via an un-rate-limited uniqueness oracle -> stored XSS delivers a CSRF that disables that user's MFA (the disable endpoint has no CSRF token / no password re-prompt) -> log in as the now-MFA-free user -> the report generator inlines `file://` URLs with no scheme allow-list (SSRF-to-local-file-read) -> read the flag.
> The flag is per-deployment and read live - not published here.

## Foothold and the second account

A lab-provided low-priv account (`brian`) lands on a dashboard with MFA already off but no "Generate Report" button. A leaked password belongs to `tommy`, who **does** have report access but has MFA enabled:

```
login brian:<provided>      -> dashboard, no report feature
tommy:<leaked-pw>           -> MFA prompt (MFA on)
```

`/update_profile` doubles as a **uniqueness oracle** (it tells you if a value is already taken) and is **not rate-limited** - useful for confirming/recovering account values.

## Disable tommy's MFA via stored XSS + CSRF

Messages are rendered unsanitized and a viewer bot opens them in `tommy`'s authenticated session. The MFA-disable endpoint takes no CSRF token and no password re-prompt, so an XSS payload in a message to `tommy` turns off his MFA:

```
POST /messages/send
recipient=tommy
body=<script>fetch("/api/mfa/disable",{method:"POST",credentials:"include"})</script>
```

When the bot views it, `/api/mfa/disable` runs in tommy's session -> MFA off. Re-login `tommy:<leaked-pw>` now reaches the dashboard with **Generate Report**.

## file:// SSRF in the report generator -> local file read

The report builder (a Jodit-style HTML field) inlines referenced resources as `data:` URIs with **no scheme allow-list**, so a `file://` source is fetched server-side and embedded:

```
POST /dashboard/report
report_html = <iframe src="file:///home/tommy/flag.txt"></iframe>
```

The server returns the file content inlined as a base64 `data:` URI; decode it to recover the flag.

Operational note: `/login` is rate-limited (HTTP 429 = slow down); `/messages` and the report endpoint are not.

## Why it works / root cause

- **Un-rate-limited oracle:** `/update_profile` leaks whether a value exists, with no throttling.
- **Stored XSS + a state-changing endpoint with no CSRF defence** = an attacker message silently flips another user's security setting (MFA) from inside their session.
- **MFA disable with no re-authentication** is a broken security control - disabling a second factor must require the current password / step-up auth.
- **SSRF via a missing scheme allow-list:** the report renderer fetches any URL the user supplies, including `file://`, giving arbitrary local file read.

## Defence

- Rate-limit and generalise responses from any endpoint that can confirm whether a value exists.
- Output-encode all user content; add anti-CSRF tokens and require password re-auth for security-sensitive actions (disabling MFA, email/password change).
- In server-side HTML/URL fetchers, allow-list schemes (`http`/`https` only, never `file`/`gopher`) and block internal targets.
