# Edge (Easy) - Windows / browser in-memory credential carving

**HackSmarter lab:** https://www.hacksmarter.org/courses/9e79d5ba-34f9-4202-a58c-c7bb45491f47/take

> **Chain:** WinRM as `jmorris` -> the browser's on-disk cookies/passwords are App-Bound-Encrypted (ABE v20) and will not decrypt off-box, so dump the **running browser process memory** and carve the plaintext credential from it -> impersonate the recovered service account -> read a PuTTY config for a second credential -> WinRM as admin -> root flag.
> Credentials and the flag rotate per deployment and are redacted.

## Foothold
```
$ nxc winrm $T -u jmorris -p '<pw>'      # (Pwn3d!) low-priv interactive
```

## Why on-disk theft fails here
Modern Chromium/Edge wrap the cookie/password store with App-Bound Encryption (ABE, "v20" prefix),
tied to the machine + the browser's own validation, so copying `Login Data` / `Cookies` off the host
and running the classic DPAPI decrypt returns nothing usable. The secrets are only in cleartext while
the browser is running, in its process memory.

## In-memory carve
Dump the live browser process memory and search it for the credential pattern (a logged-in session /
saved login the user left open):
```
# dump the browser process (e.g. with a memory-dump utility or a full process minidump),
# then carve for the known credential/username markers:
$ strings -el edge.dmp | grep -iE 'svc_|password=|user='      # -> svc_vdi : <svc_vdi-pw>
```
Here the dump yielded a VDI service account credential.

## Impersonate -> PuTTY config -> admin
Use the recovered service account (LogonUser / runas), then read its PuTTY saved session, which stores
a management credential:
```
# as svc_vdi: read the PuTTY config / saved session
$ type "C:\Users\svc_vdi\...\putty.conf"      # -> svc_vdi_mgmt : <mgmt-pw>
$ nxc winrm $T -u svc_vdi_mgmt -p '<mgmt-pw>' -x 'type C:\Users\Administrator\Desktop\root.txt'
```

## Why it works
- ABE raises the bar for *on-disk* browser-secret theft but does nothing for *in-memory* carving while
  the browser runs.
- Credentials stashed in a PuTTY config file are cleartext/reversible on disk.

## Defence
- Do not save corporate credentials in the browser or in PuTTY session files; use a managed secret
  store / credential manager.
- Restrict who can dump process memory (SeDebug) on shared/VDI hosts; alert on process-memory reads of
  browser processes.
- Least-privilege service accounts; a VDI service account should not chain to local admin.
