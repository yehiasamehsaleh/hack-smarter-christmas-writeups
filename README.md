# Hack Smarter Christmas - Lab Walkthroughs

Self-reproduced walkthroughs for the **Hack Smarter Christmas** challenge labs (the advent event by Hack Smarter Labs).

Each writeup documents an authorized solve performed on my own account: the objective, the enumeration, the exploitation path reproduced end to end, the root cause, and short defensive notes. The style is "human empirical" - what I observed, the exact commands I ran, the real (sanitized) output, and why each step works.

## Responsible handling

- Per-instance values (credentials, password hashes, IP addresses, and the flag strings) rotate on every lab deployment. They are redacted or shown only as format examples, never as a live answer.
- AWS access keys and secrets are always redacted (per the platform's own request).
- These are authorized training labs solved on my own account. Nothing here targets a system I do not have permission to test.

## Labs

| # | Lab | Difficulty | Primary technique | Writeup |
|---|-----|------------|-------------------|---------|
| 1 | Hunter | Easy | username enumeration via a response-timing side channel | [hunter.md](hunter.md) |
| 2 | PivotSmarter | Easy | pivoting to a segmented internal web app (TUN tunnel) | [pivotsmarter.md](pivotsmarter.md) |
| 3 | Welcome | Easy | SMB loot -> spray -> ACL abuse -> AD CS ESC1 | [welcome.md](welcome.md) |
| 4 | Mapper | Medium | AWS IAM privilege escalation (PassRole + Lambda) | [mapper.md](mapper.md) |
| 5 | Walnut | Medium | OpenLDAP leak -> NFS `no_root_squash` root | [walnut.md](walnut.md) |
| 6 | Queued | Medium | LFI `/proc/self/environ` -> SQS inject -> S3 + KMS | [queued.md](queued.md) |
| 7 | Wordplay | Medium | NFS `no_subtree_check` read -> NOPASSWD ansible | [wordplay.md](wordplay.md) |
| 8 | New Hire | Easy | SMB -> KeePass -> MSSQL `sa` impersonation | [newhire.md](newhire.md) |
| 9 | Messenger | Medium | Kerberoast -> ACL -> SeBackup hive dump -> DCSync | [messenger.md](messenger.md) |
| 10 | Edge | Easy | browser in-memory credential carving | [edge.md](edge.md) |
| 11 | Incognito Travel | Easy | AWS Cognito email-normalization takeover | [incognito.md](incognito.md) |
| 12 | MartiniAD | Easy | Kerberoast -> credential reuse -> DCSync (KRBTGT) | [martiniad.md](martiniad.md) |
| 13 | Staged | Easy | webshell -> registry autologon -> internal MySQL | [staged.md](staged.md) |
| 14 | Arasaka | Easy | Kerberoast -> ACL ladder -> AD CS ESC1 | [arasaka.md](arasaka.md) |
| 15 | Casino | Medium | unauth API login leak -> Jinja2 SSTI RCE -> `adm`-group log -> root | [casino.md](casino.md) |
| 16 | Embedded | Medium | stored-XSS CSRF MFA-disable -> `file://` SSRF report read | [embedded.md](embedded.md) |
| 17 | CORS Misconfigurations | Easy (Guided) | reflected / faulty-regex / wildcard CORS audit | [cors.md](cors.md) |
| 18 | File Upload Attacks | Easy (Guided) | client-side / MIME / magic-byte bypass -> PHP webshell RCE | [fileupload.md](fileupload.md) |
| 19 | Attacking LSASS | Easy (Guided) | comsvcs LOLBIN LSASS dump -> pypykatz -> crack NT hash | [lsass.md](lsass.md) |
| 20 | Race Conditions | Medium | last-byte-sync overrun x4 (overdraw / lockout / desync / cart) + filesystem TOCTOU privesc | [race-conditions.md](race-conditions.md) |
| 21 | Taskflow | Medium | Node `vm` sandbox escape -> DB cred leak -> Gitea Actions host RCE -> docker-group root | [taskflow.md](taskflow.md) |
| 22 | HealthSmarter | Medium | plain-HTTP S3 fetch -> bcrypt-timing user enum -> MFA bypass -> stored-XSS admin exfil | [healthsmarter.md](healthsmarter.md) |
| 23 | GateCrasher | Easy | client-side-scored SOC sim - decoy `flag` field + obfuscated bundle constant | [gatecrasher.md](gatecrasher.md) |
| 24 | ShadowGate2 | Medium | AD CS ESC7 decoy (dead SID) -> Kerberoast the built-in Administrator's SPN -> DA | [shadowgate2.md](shadowgate2.md) |
| 25 | GitOops | Easy | git-history `terraform.tfstate` leak -> Atlantis plan-time root RCE | [gitoops.md](gitoops.md) |
| 26 | Millennium | Medium | ADWS-only shadow creds -> PKINIT -> S4U2self altservice -> DCSync KRBTGT | [millennium.md](millennium.md) |
| 27 | Polution | Easy | client-side prototype pollution (`#__proto__.x=`) -> createContextualFragment DOM XSS -> admin-bot page read | [polution.md](polution.md) |

## Author

Yehia Saleh
