# Millennium (Medium) - Active Directory

**HackSmarter lab:** https://www.hacksmarter.org/courses/b27de94a-31a0-4af9-8551-c2f5407e3b7e/take

> **Chain:** a single DC with SMB and LDAP firewalled off, leaving Active Directory Web Services (ADWS, TCP 9389) as the only management channel. From an assumed-breach low-privilege user, ADWS-only shadow-credential writes - first on a user, then on the DC machine account - lead through PKINIT to the DC's own hash, an S4U2self "altservice" ticket impersonating a Domain Admin, a WinRM shell, and finally a DCSync of the KRBTGT hash.
> Per-deployment credentials, hashes, and flags are redacted or shown as format only.

## Recon

Single DC (`MILLENNIUM.CORP`), also an Enterprise CA. The host firewall **blocks 445 (SMB) and 389/636 (LDAP)**, so the usual collectors fail. Open: 53 / 88 / 135 / 139 / 464 / 3268 / 3269 / 3389 / 5985 and **9389 (ADWS)**. Assumed-breach: a low-privilege domain user.

## Everything over ADWS

ADWS is LDAP wrapped in SOAP; when 389/445 are filtered it is often left open and carries the same trust. Collect and write over it:

- Enumerate (a SOAP client / SOAPHound in ADWS-only mode): the path is Domain Users -GenericAll-> a user (`sully`), who controls the DC machine account; the target DA is another account.
- **Shadow credentials on the user over ADWS** (write `msDS-KeyCredentialLink`): export a PFX, then `certipy-ad auth -pfx user.pfx` yields that user's TGT and NT hash via PKINIT / UnPAC - no password needed.
- **Shadow credentials on the DC machine account** (the same primitive works on computer objects): yields the machine account's NT hash and a ccache.

## Machine hash -> Domain Admin -> DCSync

With the DC machine-account hash, request an S4U2self ticket impersonating a Domain Admin, using the "altservice" trick to retarget the ticket to WinRM:

```
impacket-getST -spn HTTP/<dc> -impersonate <da> -self -altservice HTTP/<dc> -hashes :<dc_machine_nt> '<domain>/<dc>$'
KRB5CCNAME=<da.ccache> evil-winrm -i <dc> -r <domain>      # shell as a Domain Admin
```

DCSync over DRSUAPI still opens 445 first in impacket; on a 445-filtered DC, reopen it from the DA shell (`netsh advfirewall firewall add rule ... localport=445 action=allow`) or use the offline `ntdsutil` IFM path, then:

```
impacket-secretsdump -hashes :<dc_machine_nt> '<domain>/<dc>$@<dc>' -just-dc-user krbtgt
-> krbtgt:502:aad3b435b51404eeaad3b435b51404ee:<32-hex NT hash>:::
```

The answer is the **4th colon field (the 32-hex NT hash)**, not the 64-hex AES256 key that certipy / secretsdump also print.

## Why it works / root cause

ADWS is a management interface with the same trust as LDAP; firewalling 389/445 but leaving 9389 open gives a false sense of lockdown. Shadow credentials abuse write access to `msDS-KeyCredentialLink` (Key Trust), which works on **computer** objects too - controlling a DC's computer object is controlling the DC.

## Defence

- Treat ADWS (9389) as equivalent to LDAP for firewalling and monitoring; do not leave it open when you close 389/445.
- Lock down who can write `msDS-KeyCredentialLink`; alert on Key Trust credential additions (shadow credentials).
- Protect the Enterprise CA and enforce strong certificate mapping; put Domain Admins in Protected Users so S4U / delegation abuse is constrained.
