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
| 1 | [Hunter](https://www.hacksmarter.org/courses/19723a54-6e4b-410e-b9e3-371f702e0f5c/take) | Easy | username enumeration via a response-timing side channel | [hunter.md](hunter.md) |
| 2 | [PivotSmarter](https://www.hacksmarter.org/courses/f55c9746-5ea7-4da6-bfcf-6ac6e21b2921/take) | Easy | pivoting to a segmented internal web app (TUN tunnel) | [pivotsmarter.md](pivotsmarter.md) |
| 3 | [Welcome](https://www.hacksmarter.org/courses/3d1021e5-39bf-41a6-8120-0d9b3e9c5431/take) | Easy | SMB loot -> spray -> ACL abuse -> AD CS ESC1 | [welcome.md](welcome.md) |
| 4 | [Mapper](https://www.hacksmarter.org/courses/d4c6b154-23be-44ee-b15b-4efb860e053f/take) | Medium | AWS IAM privilege escalation (PassRole + Lambda) | [mapper.md](mapper.md) |
| 5 | [Walnut](https://www.hacksmarter.org/courses/966a53e1-2045-42c5-9724-0efbe438172e/take) | Medium | OpenLDAP leak -> NFS `no_root_squash` root | [walnut.md](walnut.md) |
| 6 | [Queued](https://www.hacksmarter.org/courses/6afb942e-3060-4f4f-84bf-48d572a46181/take) | Medium | LFI `/proc/self/environ` -> SQS inject -> S3 + KMS | [queued.md](queued.md) |
| 7 | [Wordplay](https://www.hacksmarter.org/courses/e26e8323-1a48-414f-8342-ecea9be70d84/take) | Medium | NFS `no_subtree_check` read -> NOPASSWD ansible | [wordplay.md](wordplay.md) |
| 8 | [New Hire](https://www.hacksmarter.org/courses/1b2c3202-4d4f-4d4d-98ec-f7dd9c873c52/take) | Easy | SMB -> KeePass -> MSSQL `sa` impersonation | [newhire.md](newhire.md) |
| 9 | [Messenger](https://www.hacksmarter.org/courses/ff745240-1b1d-46fe-996a-0a567474fd15/take) | Medium | Kerberoast -> ACL -> SeBackup hive dump -> DCSync | [messenger.md](messenger.md) |
| 10 | [Edge](https://www.hacksmarter.org/courses/9e79d5ba-34f9-4202-a58c-c7bb45491f47/take) | Easy | browser in-memory credential carving | [edge.md](edge.md) |
| 11 | [Incognito Travel](https://www.hacksmarter.org/courses/10115bdd-ca15-49c4-b34c-670645fc55ab/take) | Easy | AWS Cognito email-normalization takeover | [incognito.md](incognito.md) |
| 12 | [MartiniAD](https://www.hacksmarter.org/courses/8da0b008-7692-4c3f-a861-b7a02a536e7b/take) | Easy | Kerberoast -> credential reuse -> DCSync (KRBTGT) | [martiniad.md](martiniad.md) |
| 13 | [Staged](https://www.hacksmarter.org/courses/5e8ff30a-d814-42c4-9b88-2f66f2592a8a/take) | Easy | webshell -> registry autologon -> internal MySQL | [staged.md](staged.md) |
| 14 | [Arasaka](https://www.hacksmarter.org/courses/f618f837-3060-40a3-81cf-31beeaadf37a/take) | Easy | Kerberoast -> ACL ladder -> AD CS ESC1 | [arasaka.md](arasaka.md) |
| 15 | [Casino](https://www.hacksmarter.org/courses/cc04f9ec-35e3-4065-b972-9d0b84a7b371/take) | Medium | unauth API login leak -> Jinja2 SSTI RCE -> `adm`-group log -> root | [casino.md](casino.md) |
| 16 | [Embedded](https://www.hacksmarter.org/courses/e67de997-e6bc-4a21-8ef4-dc0f66211495/take) | Medium | stored-XSS CSRF MFA-disable -> `file://` SSRF report read | [embedded.md](embedded.md) |
| 17 | [CORS Misconfigurations](https://www.hacksmarter.org/courses/faadf913-b0ba-424c-9cc5-63684879ed98/take) | Easy (Guided) | reflected / faulty-regex / wildcard CORS audit | [cors.md](cors.md) |
| 18 | [File Upload Attacks](https://www.hacksmarter.org/courses/164a2fad-5d1c-4045-a8cb-56dd0c6fad99/take) | Easy (Guided) | client-side / MIME / magic-byte bypass -> PHP webshell RCE | [fileupload.md](fileupload.md) |
| 19 | [Attacking LSASS](https://www.hacksmarter.org/courses/4261d023-900a-443b-8d10-cdc2ee2dddb5/take) | Easy (Guided) | comsvcs LOLBIN LSASS dump -> pypykatz -> crack NT hash | [lsass.md](lsass.md) |
| 20 | [Race Conditions](https://www.hacksmarter.org/courses/f26a5a3e-e73d-43be-b880-be3ea20571d2/take) | Medium | last-byte-sync overrun x4 (overdraw / lockout / desync / cart) + filesystem TOCTOU privesc | [race-conditions.md](race-conditions.md) |
| 21 | [Taskflow](https://www.hacksmarter.org/courses/e29f58a3-73bf-4290-a12c-e6c801a3042f/take) | Medium | Node `vm` sandbox escape -> DB cred leak -> Gitea Actions host RCE -> docker-group root | [taskflow.md](taskflow.md) |
| 22 | [HealthSmarter](https://www.hacksmarter.org/courses/4ad11d75-aefa-4b81-8f4e-8aba6bdc53b7/take) | Medium | plain-HTTP S3 fetch -> bcrypt-timing user enum -> MFA bypass -> stored-XSS admin exfil | [healthsmarter.md](healthsmarter.md) |
| 23 | [GateCrasher](https://www.hacksmarter.org/courses/04dea9f8-3e46-410e-a6f8-a62d78d99a6d/take) | Easy | client-side-scored SOC sim - decoy `flag` field + obfuscated bundle constant | [gatecrasher.md](gatecrasher.md) |
| 24 | [ShadowGate2](https://www.hacksmarter.org/courses/6f9f20a1-0381-4e65-8456-6a278f5b2918/take) | Medium | AD CS ESC7 decoy (dead SID) -> Kerberoast the built-in Administrator's SPN -> DA | [shadowgate2.md](shadowgate2.md) |
| 25 | [GitOops](https://www.hacksmarter.org/courses/d6c75815-8e7b-4d90-9ebf-c619176ae2d9/take) | Easy | git-history `terraform.tfstate` leak -> Atlantis plan-time root RCE | [gitoops.md](gitoops.md) |
| 26 | [Millennium](https://www.hacksmarter.org/courses/b27de94a-31a0-4af9-8551-c2f5407e3b7e/take) | Medium | ADWS-only shadow creds -> PKINIT -> S4U2self altservice -> DCSync KRBTGT | [millennium.md](millennium.md) |
| 27 | Polution | Easy | client-side prototype pollution (`#__proto__.x=`) -> createContextualFragment DOM XSS -> admin-bot page read | [polution.md](polution.md) |
| 28 | [Foundations of Ethical Hacking](https://www.hacksmarter.org/courses/057aa59d-5bc1-42f9-bb74-ef14c340e73a/take) | Course | intro / concept course (no exploitation) | [foundations.md](foundations.md) |
| 29 | [IAM Enumeration](https://www.hacksmarter.org/courses/b6ead7c6-6e3a-4d12-b9fa-fcd58b037147/take) | Easy (Guided) | read-only AWS IAM enumeration - flags in policy / role / group metadata | [iam-enumeration.md](iam-enumeration.md) |
| 30 | [Data Secrets](https://www.hacksmarter.org/courses/30e7f465-e589-4d44-86eb-4d3fb17e1f5f/take) | Medium | EC2 user-data SSH -> IMDS instance role -> Lambda env keys -> Secrets Manager | [data-secrets.md](data-secrets.md) |
| 31 | [Second](https://www.hacksmarter.org/courses/32a677fd-323b-4236-ae70-3cda82d9c0b4/take) | Medium | AWS cred chain -> WordPress 6.9 `batch/v1` route-confusion pre-auth RCE (wp2shell) -> IMDS role -> Secrets Manager | [second.md](second.md) |

## Author

Yehia Saleh
