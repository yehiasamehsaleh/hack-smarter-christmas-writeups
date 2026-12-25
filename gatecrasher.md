# GateCrasher (Easy) - Web / client-side scoring

**HackSmarter lab:** https://www.hacksmarter.org/courses/04dea9f8-3e46-410e-a6f8-a62d78d99a6d/take

> **Chain:** the challenge is a blue-team SOC simulator whose grading runs entirely in the browser, so the scoring logic, the answer key, and the flag itself are all shipped to the client. A misleading "old app version" error on the connect call is really a missing request field; the real flag is an obfuscated constant in the JS bundle gated on a client-side "passed" boolean, while the plaintext `flag` field in the scenario data is a decoy.
> Flags are per-deployment; shown only as redacted placeholders.

## Recon

The lab provisions over a web proxy (no VPN). The app is a single-page "SOC" console (tabs: Alerts, Investigation, Detection Builder, Replay Attack, Incident Report). It fetches a large scenario JSON and a minified JS bundle client-side and scores the exercise in the browser.

## The connect error is a wrong request shape, not a block

`POST .../connect {connectionIndex:0}` returned a bespoke `{"error":"bad_request","message":"Old app version detected, please hard refresh to update"}`. That shape differs from the framework's normal validation error, which is the tell: it means a required field is missing, not that the client is blocked. Reading the live bundle shows the current client sends `isNew:true`. `{connectionIndex:0, isNew:true}` returns 200 with a proxy URL.

## Fragment-based proxy auth

The returned URL carries the session token in the URL **fragment** (`#token=...`), which is never sent to the server. A small bootstrap page reads `location.hash`, sets a cookie, and reloads. Driving that in a real (headless) browser establishes the session; a bare request client starts 404ing once a browser context claims the session.

## The answer key and the flag are client-side

Because scoring is client-side, the scenario JSON is the full answer key (which alerts are true-positive, the expected detections, the report pass threshold). Two traps:

- The scenario JSON's top-level `flag` field is a **decoy** (an anti-cheat message you get for grabbing the raw data).
- The real flag is an obfuscated constant in the bundle - a `String.fromCharCode(...)` array with a fixed numeric offset, gated only on a `passed && noIncompleteNotes` boolean. Decoding the array yields the submission flag (the same value the app shows after a legitimate pass: build a detection rule, run the Replay Attack, triage every confirmed alert, submit the report above threshold).

```
qp(true) -> String.fromCharCode(n - 1 for n in [ ... ]) -> HSM{<REDACTED>}
```

## Why it works / root cause

Client-side scoring puts the win condition, the answer key, and the secret all where the attacker controls execution. A plaintext `flag` field is a honeytoken; the enforced value is only as hidden as a charcode offset, and no server re-validates the result.

## Defence

- Score and validate server-side; never ship the answer key or the real flag to the client.
- Do not treat obfuscation (charcode / base64) as a secret boundary - it is trivially reversible.
- Return consistent, documented error shapes; a custom "upgrade" error that actually means "missing field" leaks the real request contract to anyone who reads the bundle.
