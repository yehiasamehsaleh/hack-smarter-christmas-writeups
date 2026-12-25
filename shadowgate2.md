# ShadowGate2 (Medium) - Active Directory

**HackSmarter lab:** https://www.hacksmarter.org/courses/6f9f20a1-0381-4e65-8456-6a278f5b2918/take

> **Chain:** a single-DC domain where the headline AD CS "ESC7" is a deliberate decoy - the privileged CA right belongs to an orphaned, tombstoned SID, so every certificate-abuse path returns Access Denied. The real path is a classic: the built-in Administrator runs the MSSQL service, so it carries an SPN and is Kerberoastable; crack its service ticket offline and you are Domain Admin.
> Per-deployment credentials, hashes, and flags are redacted or shown as format only.

## Recon

Single DC (`shadowgate.local`), Server 2019. Open: 88/135/139/389/445/1433/3268/3269/5985. **636 (LDAPS) is filtered** - certipy and nxc default to LDAPS and hang, so force plain LDAP and raise the timeout for link latency: `certipy-ad ... -ldap-scheme ldap -timeout 30`. Start credentials (provided): one low-privilege domain user and one MSSQL service account.

## The AD CS path is a decoy

`certipy find` shows the CA granting Enroll + ManageCa to a SID that looks like the service account. But resolving SIDs (`impacket-lookupsid`) proves the service account is a different RID, and the SID holding ManageCa is **orphaned / tombstoned** - a deleted object with no live principal behind it. Every ESC7 action (`-add-officer`, `-enable SubCA`, request) returns "Access denied: Insufficient permissions." BloodHound from the two footholds shows only lateral ForceChangePassword / GenericAll edges that re-grant what you already have; none reach the DC or a Domain Admin.

Lesson: resolve every CA and template ACE SID to a **live** principal before spending time on an ESC chain - an attacker-looking right held by a dead SID is a red herring.

## The real path - Kerberoast a privileged SPN

SPN enumeration shows the built-in **Administrator** carries `MSSQLSvc/<dc>:1433` - the SQL service runs as the domain Administrator, which makes Administrator directly Kerberoastable:

```
impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc> -request   # Administrator TGS (hashcat -m 13100)
```

Straight rockyou and rockyou+best64 fail (as in an earlier attempt). Offloading the crack to a GPU with a heavier rule set cracks it quickly:

```
hashcat -m 13100 spn.hash rockyou.txt -r rules/d3ad0ne.rule -O   ->   Administrator = <REDACTED>
```

With the Administrator password: `nxc smb <dc> -u Administrator -p <pw>` reports Pwn3d!, then WinRM reads the user and root flags from the respective desktops.

## Why it works / root cause

Running a service as a highly privileged account gives that account an SPN, and any domain user can request a service ticket encrypted with that account's key - so a weak password on a DA-equivalent service account is a direct path to the domain. The AD CS misdirection works because `certipy find` reports rights by SID without telling you the SID is dead.

## Defence

- Never run SQL or app services as Administrator or any Domain Admin; use a low-privilege (group-)managed service account.
- Enforce long, random service-account passwords (25+ chars, or gMSA) so a roasted ticket is not crackable; prefer AES over RC4.
- Clean up orphaned ACEs; an ACE to a deleted SID is both a red herring during a review and a latent risk if the RID is ever reused.
