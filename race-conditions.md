# Race Conditions (Medium) - Web + Linux

**HackSmarter lab:** https://www.hacksmarter.org/courses/f26a5a3e-e73d-43be-b880-be3ea20571d2/take

> **Chain:** five check-then-act races across three linked apps (MWR Bank, MWR MoMo wallet, MWR Swag shop) plus a final filesystem TOCTOU. Each app enforces a limit with a non-atomic read-check-write; firing requests simultaneously (HTTP/1.1 last-byte synchronisation) slips many between the check and the commit. The four web flags concatenate into the SSH password for the fifth: a local privilege escalation via a time-of-check/time-of-use race in a root-run script.
> Flags are per-deployment; shown only as redacted placeholders.

## The primitive: last-byte synchronisation

All four web races use the same idea. Open N TCP connections, send each request **except its final byte**, let the server buffer them, then release every final byte at once so the requests reach the check-then-act window together. (HTTP/2 single-packet is tighter where available; this target was HTTP/1.1 only, so last-byte sync it is.) The signal of a win is "something that should happen once happened N times".

Ten seeded accounts are provided with a visible password format `pw_<First>!<NN>` - note that format, it matters for Race 2.

## Race 1 - Transaction Limits (overdraw)

`POST /api/v1.0/transaction {account_from, account_to, amount}` checks `balance >= amount` then debits. The check and debit are not atomic.

Key tuning: **transfer less than the balance, not the whole balance.** If you send `amount == balance`, only the first racer passes (after it commits, balance is 0) and it *looks* atomic. Send `amount ~= 0.6x balance` so **two** concurrent transfers each satisfy `balance >= amount` in the same window and both debit - the account goes **negative**, and the flag appears in the `GET /api/v1.0/account` response for the negative account.

```
# ~25 synchronised POST /transaction, amount = 0.6 * balance, from acctA to acctB
-> balance: -2454   "flag": "<REDACTED-1>"
```

## Race 2 - Account Logon Limit (JWT flag)

The login lockout is a read-then-increment attempt counter - a classic TOCTOU. The target account `violet.c` has password `pw_Violet!<NN>` with `NN` in a known range (~12-40). Firing **all candidate passwords simultaneously** (different body per connection) beats the counter before it locks, and the correct one returns a JWT. Decode its payload (base64url) - the flag is a claim inside the token.

```
# one synchronised burst, 1 password per connection, pw_Violet!11 .. pw_Violet!42
winner: pw_Violet!<NN>  ->  JWT payload {"username":"violet.c", ... ,"flag":"<REDACTED-2>"}
```

(Lockout here is **permanent** per the lab, so you get essentially one burst - send all candidates at once.)

## Race 3 - Bank -> MoMo desync

`POST /api/v1.0/momotransaction` moves money from a bank account to the same-numbered MoMo wallet (the two apps keep **separate** balances for the same account number - that desync is the bug). Racing many transfers of `~0.7x balance` lets each pass its own balance check and credit the wallet, moving far more to MoMo than the bank held. The flag is returned in the `momotransaction` response.

```
-> 23/25 transfers committed simultaneously   "flag": "<REDACTED-3>"
```

## Race 4 - Shopping Cart (underpay)

The swag shop is a two-step: `POST /product {product_number}` adds an item to a Shopping cart (accumulating `total_cost`), and `POST /cart {password, account_number, cart_number}` reads `total_cost` and charges the MoMo wallet. Racing the **checkout** against several **add-to-cart** requests makes checkout read the cheap total (one 10-unit item), charge 10, and close the cart - while the extra expensive items slip in. Result: a "Paid & Shipped" cart of 21 items for a charge of 10.

Second key tuning: **drop the concurrency to read the flag.** At high N the winning checkout's response *hangs/resets* under the cross-service (wallet) call, so you win the underpay but never see the flag. Win first at high N to confirm, then re-run with **N=2** so the checkout completes and returns:

```
momo charged: 10   cart: Paid & Shipped, 21 items (value 1010)
checkout response: {"flag":"<REDACTED-4>", "message":"Payment made..."}
```

## Race 5 - Local Privilege Escalation (filesystem TOCTOU)

The four web flags concatenate into the SSH password for user `lpe`. `sudo -l` shows `(root) NOPASSWD: /lpe/script.py`. That script:
1. md5-compares `/lpe/tmp/script.py` against itself (`/lpe/script.py`),
2. if equal, **sleeps ~100 ms** (a cosmetic "update" loop),
3. then `cp /lpe/tmp/script.py /lpe/script.py` as root.

`/lpe/tmp/script.py` is **world-writable (777)** inside a non-writable (755) root dir. So: seed it with the original (hash matches), run the script, and during the 100 ms window **swap it for a malicious script**; root then copies your payload over `/lpe/script.py`, which the next `sudo` run executes as root.

The trap: because the directory is not writable, you cannot `rename()` to swap atomically - you must overwrite in place, and a naive `cp good; cp evil` loop **truncates the file to empty** between writes, so root can copy an empty file and permanently brick the check. Fix: pad both payloads to the **same byte length** and flip with a single-write `dd ... conv=notrunc` (overwrite-in-place, never empty). A concurrent reader then sees all-old or all-new bytes; a lost race is simply retried.

```
# flipper: dd if=orig  of=/lpe/tmp/script.py bs=<sz> count=1 conv=notrunc
#          dd if=evil  of=/lpe/tmp/script.py bs=<sz> count=1 conv=notrunc   (looping)
# meanwhile: repeatedly  sudo /lpe/script.py   until /lpe/script.py changes
WON -> sudo /lpe/script.py now runs as root -> cat /root/root.txt   "<REDACTED-5>"
```

## Why it works / root cause

Every stage is a **non-atomic check-then-act**: `balance>=amount` then debit, `attempts<limit` then increment, `read total_cost` then charge, `hash matches` then copy. None take a lock or use an atomic compare-and-set, so simultaneous requests all pass the check against the same stale state and each commits.

## Defence

- Make the mutation **atomic**: `UPDATE ... SET balance = balance - :amt WHERE balance >= :amt` (single statement), or a DB transaction with row locking / `SELECT ... FOR UPDATE`, or a compare-and-increment. A per-request mutex does **not** fix a cross-node race - only an atomic op on the shared store does.
- Enforce limits server-side at **commit time**, re-reading authoritative state inside the same transaction; never trust a value read earlier in the request.
- Filesystem: have the privileged script open the file **once** and operate on that handle (no re-resolve), verify by file descriptor, and never act on a path in a directory a lower-privileged user can influence; drop the "check then sleep then use" pattern entirely.
