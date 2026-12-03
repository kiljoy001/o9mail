# Roadmap: from working mail service to production mail system

Written 2026-11-30 against `bd439bd` on `main`. Scope: what o9mail does today,
which production requirements it does not yet meet, and the smallest testable
slices that close the difference, in priority order.

How this was assessed: `README.md`, `docs/DESIGN.md`, every `.o9` source file,
the `test/` harnesses and the review notes under `.scratch/`. Claims below cite
the file and function that implements or misses the behaviour. Anything not
found in code is marked missing, not assumed.

---

## 1. What exists today

| Area | State | Where |
|---|---|---|
| Inbound SMTP session | EHLO/HELO, MAIL, RCPT, DATA, RSET, QUIT, pipelining not supported, one process per connection | `smtpd.o9` `processCommand`, `run`, listener at `main` |
| ESMTP extensions | `SIZE`, `STARTTLS`, `AUTH PLAIN LOGIN` (TLS-gated), `8BITMIME`, `ENHANCEDSTATUSCODES`, `HELP` | `smtpd.o9:2263-2273` |
| Envelope validation | `SIZE=` bound, 100-recipient cap, duplicate-recipient answer, `Received:`/`Date:`/`Message-ID:` added | `smtpd.o9:2348`, `:2057-2072` |
| Recipient policy | Single local domain; unknown local part → `550 5.1.1`; no relay | `smtpd.o9:1662` `validateRecipient` |
| STARTTLS server | Certificate from a path, key from factotum `service=tls`, session reset after upgrade | `smtpd.o9` `SmtpTlsWrapRaw`, EHLO block |
| Submission AUTH | `AUTH PLAIN LOGIN` only after TLS, per-connection and per-user limits with backoff, equal cost for unknown users | `smtpd.o9:2145` `authVerify`, `submission.o9:54` `SubmissionCheckRaw` |
| DKIM signing | RSA-SHA256, simple/relaxed canonicalisation, explicit `h=`, duplicate-header bottom-up, streaming file signer, self-check | `security.o9:77` `DkimSignEx`, `:548` `DkimSignFileExRaw` |
| DKIM verification | Up to 8 signatures, identity and expiry checks, `From` coverage required | `security.o9:2090` `DkimVerifyAny` |
| SPF | ip4/ip6/a/mx/exists/ptr/include/redirect/all, macros, lookup limits | `security.o9:3121` `SpfVerifyClient` |
| DMARC | Policy fetch, org domain via PSL, alignment, `sp=`, `pct=`, reject at wire | `security.o9:3519` `DmarcParseRaw`, `smtpd.o9:2039` |
| Authentication-Results | RFC 8601 header prepended | `security.o9:3730`, `smtpd.o9:2064` |
| DMARC reporting | Aggregate XML + gzip + MIME + rcpt sidecar, audit rotation with archive replay | `o9report.o9` |
| Zero-knowledge ingress | Per-message ephemeral key, RSA-sealed, `O9SEAL3` chunks, server cannot re-read | `smtpd.o9` `sealHybridStream` |
| Mailbox | 9P view, AppUser challenge-response, quota, idle lock, interrupted-write recovery, sharded 65,536-leaf store, dedup index | `mailfs.o9`, `docs/DESIGN.md:231` |
| Folders and counts | Inbox/Sent/Drafts/Trash/Archive, per-folder total/unread with lock, reconcile, atomic replace | `counts.o9`, `mailfs.o9:4298` `countsReconcile`, `:4816` `purgeTrash` |
| Outbound client | MX lookup (lowest preference only), opportunistic STARTTLS, optional pin, DKIM sign, streaming send | `smtpclient.o9:250-300`, `smtpout.o9` |
| Queue | Backoff 60s→24h, durable state, sealed `O9QUEUE2`, per-recipient isolation, bounce on 5xx/limit | `mailq.o9:711` `MailqOneRaw`, `queuecrypt.o9:74` |
| Abuse limits | Per-IP and per-recipient token buckets, per-mailbox quota, AUTH failure limits | `ratelimit.o9`, `smtpd.o9`, `submission.o9` |
| Backups | Full ciphertext copy, SHA-256 manifest, copy re-read and verified, refuses destination inside source | `o9backup.o9:10` `BackupTreeRaw` |
| Admin | GUI console (services, keys, enrollment, audit tail, vault stats), headless verification | `o9admin.o9` |
| Client | Native GUI client over the 9P view, paged 50 rows, drafts, send | `o9mail.o9` |
| Scale | 1M target design, keyset paging, measured 50k; 1M blocked by the test image's store size | `docs/DESIGN.md:231`, `test/test_scale_qemu.py` |
| Tests | 12 offline unit binaries, 4 QEMU harnesses, independent DKIM oracle | `test_*.o9`, `test/` |

Verification that backs the table: `test_sec.o9`, `test_dkim_canon.o9`,
`test_dmarc.o9`, `test_spf.o9`, `test_from.o9`, `test_auth.o9`, `test_rate.o9`,
`test_queuecrypt.o9`, `test_mailfs_meta.o9`, `test_mailfs_recover.o9`,
`test_seal2.o9`, `test_vault_chunk.o9`; `test/test_mailfs_qemu.py`,
`test/test_mailbox_cap_qemu.py`, `test/test_multiuser_qemu.py`,
`test/test_scale_qemu.py`.

---

## 2. Production requirements the service does not meet

Each item states the requirement, what happens today, and the consequence.
The slice that closes it is in section 3.

### 2.1 SMTP and submission compliance

| Requirement | Today | Consequence |
|---|---|---|
| Try every MX host in preference order (RFC 5321 §5.1) | `smtpclient.o9:250-300` keeps only the lowest-preference host | A dead primary MX loses the delivery for that attempt; a domain with one broken host is unreachable until manual intervention |
| NULL MX and implicit MX (`A`/`AAAA`) | No `MX 0 .` handling; falls back to the domain `A` record only when no MX answer arrives | Mail to a null-MX domain is attempted and fails slowly instead of failing fast with a clear bounce |
| SMTP AUTH when submitting to a smarthost | `smtpclient.o9` never sends `AUTH` | Most commercial smarthosts refuse; o9mail cannot relay through a provider submission endpoint |
| Submission as a distinct service (port 587, AUTH required there, no AUTH on 25) | One listener, AUTH enabled by `O9MAIL_AUTH` on that listener | No way to separate an open-port-25 listener from an authenticated submission listener |
| Implicit TLS on 465 | STARTTLS only | Clients and providers that only offer 465 cannot submit |
| PIPELINING, CHUNKING/BDAT, SMTPUTF8, DSN (`RET=`, `ENVID=`) | None advertised or parsed | Lower throughput on bulk senders; no DSN contract; no internationalised addresses |
| IPv6 transport (RFC 5321 §5.1) | `smtpd.o9:26` announces `tcp!*!port` only; `smtpclient.o9` dials `tcp!`; only SPF (`security.o9`) is IPv6-aware | An IPv6-only peer cannot deliver to this host, and outbound mail to an IPv6-only MX fails |
| MSA semantics for authenticated mail (`Received` shows the authenticated principal, envelope bound to it) | Sender binding exists, `Received` records HELO and IP only | Audit trail does not say which authenticated user submitted a message |

### 2.2 Transport security

| Requirement | Today | Consequence |
|---|---|---|
| MTA-STS (RFC 8461) and DANE/TLSA policy for outbound delivery | Opportunistic STARTTLS; without `-pin` any certificate is accepted | A network attacker can strip TLS or present any certificate and read mail in transit |
| Certificate verification by default (CA or DANE) | Pin file only, opt-in per run | Same as above for the default deployment |
| Policy for inbound TLS (advertise MTA-STS/HTTPS records, enforce on 25) | Not published, not enforced | Remote senders are not told to require TLS |
| TLS certificate rotation and expiry monitoring | Certificate path from argv, key in factotum, no expiry check or alert | Silent outage when the certificate expires |
| 9P transport confidentiality | AppUser authenticates the client, the 9P wire is not encrypted (README "Security Boundary") | Any network mount leaks message plaintext |

### 2.3 Message authentication

| Requirement | Today | Consequence |
|---|---|---|
| ARC (RFC 8617) sealing when forwarding and validation when receiving | None (`ARC` appears only as `Archive`) | Forwarded mail from a DMARC `p=reject` domain is rejected downstream; mailing lists break |
| SPF check of HELO identity and of the envelope sender at submission | Only `MAIL FROM` sender domain is evaluated | Weaker abuse signal than a production MTA |
| DKIM key rotation with overlapping selectors | `o9dkim.o9` generates a key and records; rotation is manual | Operators keep one key forever or break signatures during rotation |
| DMARC `ruf=` (forensic) | Deliberately not generated | Acceptable choice, documented |
| Outbound DMARC reporting on a schedule | `o9report` run by hand | Reporting stops unless the operator remembers |

### 2.4 Queue, retries, bounces

| Requirement | Today | Consequence |
|---|---|---|
| RFC 3464 DSN bounces (`multipart/report`, `message/delivery-status`) | `mailq.o9` `MailqBounceText` builds a `text/plain` bounce | Bounces are not machine-parseable; many senders ignore them |
| Bounce address handling (null sender, no bounce loops) | Null sender and `X-O9-Bounce` loop guard exist | Good already; must be preserved by the DSN slice |
| Queue inspection and administration | Files on disk only | No way to see why a message is stuck, flush, or delete one entry without `ls`/`rm` |
| Per-destination scheduling and connection reuse | One message at a time, one connection per attempt | Slow recovery for many messages to the same domain |
| Retry policy visibility | Backoff schedule fixed in code, one global attempt count | No per-destination or per-recipient policy |
| Queue integrity check on start | Decrypt failure budget exists (retires to `.failed`) | Good; extend to a `mailq -check` mode |

### 2.5 Mailbox access for clients

| Requirement | Today | Consequence |
|---|---|---|
| Standard MUA access (IMAP4rev1 and/or POP3) | None; `upas-sync.o9` only imports *from* IMAPS | No Thunderbird/Apple Mail/phone client; only 9front clients using the 9P view. Decided 2026-11-30: 9P first, IMAP is P1.3 |
| Search, threading, flags beyond read/unread | Metadata sidecars with from/to/subject/date; no search or thread index | Clients cannot search; large mailboxes are navigable only by paging |
| Server-side filtering (Sieve or equivalent), vacation replies | None | User rules must run in the client |
| Aliases, catch-all, lists | Single local part per enrollment entry | No role addresses (`postmaster@`, `abuse@`) unless enrolled as users |

### 2.6 Spam and abuse

| Requirement | Today | Consequence |
|---|---|---|
| Authentication-failure policy | SPF/DKIM/DMARC are evaluated and DMARC `p=reject` is enforced, but a message failing both SPF and DKIM is still stored when DMARC says none | Unauthenticated spoofing reaches the inbox. Decided 2026-11-30: reject at `DATA` (P1.2) |
| DNSBL/URI DNSBL, greylisting, reputation | None | No cheap early rejection |
| Outbound abuse controls (per-user send rate, recipient caps) | Inbound rate limits only | A compromised account can pump mail through the queue |
| Per-user or per-domain policy for quarantine | DMARC `p=` only | No quarantine folder; the decided policy rejects instead (section 5) |

### 2.7 Backups and restore

| Requirement | Today | Consequence |
|---|---|---|
| Tested restore into a fresh store | Copy + manifest + verify; "readable by the same mailfs" is documented, not tested | Restore is a manual, unverified procedure |
| Incremental or snapshot backup | Full copy only | 1M message mailboxes re-copy entirely |
| Backup verification command | Copies are verified during the backup run | No way to audit an old backup without a restore |

### 2.8 Multi-domain and routing

One local domain per node is the decision for 2026 (section 5); the first three
rows are accepted constraints rather than planned work (section 4).

| Requirement | Today | Consequence |
|---|---|---|
| Virtual domains (several local domains, per-domain users) | One `domain` argument decides every recipient (`smtpd.o9:1662`) | Out of scope for 2026: a second domain runs a second `smtpd`/`mailfs` pair |
| Per-domain DKIM key selection at send | `<mailRoot>/dkim_<domain>.key` lookup exists | Works, but only for the single local domain |
| Per-user aliases and forwarding | None | No forwarding, so ARC (P1.1) has no local producer yet |
| Routing table (relay domains, smart-host per domain) | One smarthost for all mail | Out of scope with virtual domains |

### 2.9 Administration and observability

| Requirement | Today | Consequence |
|---|---|---|
| Health/status endpoint (queue depth, last delivery, TLS expiry) | GUI console and audit files | No scriptable monitoring or alerting |
| Structured logs with rotation | `smtpd` text log to a file, operator-configured; `o9report rotate` covers audit only | Disk growth and no retention policy for the daemon log |
| Queue and mailbox metrics over time | Counters are per event file | No dashboards, no trending |
| Configuration as files with validation | Environment variables and argv | No `smtpd.conf`-style validated config, no reload |
| Multi-admin access control | GUI acts as the OS user | No role separation |

### 2.10 Scale and storage

| Requirement | Today | Consequence |
|---|---|---|
| 1M messages per user on real hardware | Design supports it; the test image's filesystem fills at **274,339 messages** (2 files per message: `.enc` + `.meta`) | The 1M acceptance test cannot run on the current image; the real limit is the filesystem, not the index |
| Listing cost independent of mailbox size | Keyset paging is per-shard: 22 ms per 50-row page at 274k and 9.7 ms at 50k (listing plus cursor read) | Good; the walk must stay bounded as the store grows |
| Whole-mailbox listing for external tools | Monolithic `index.tab` (1.68 s at 50k, ~44 MB at 1M) | O(N) reads for any consumer that wants the whole index |
| Message body storage efficiency | One file per message plus one sidecar | ~8 KB of blocks per message on the test image, which is what limits the store |

### 2.11 Engineering practice

| Requirement | Today | Consequence |
|---|---|---|
| CI on every commit | Manual runs; QEMU harnesses need an image | Regressions are caught late, as the review history shows |
| Fuzzing of the parsers (address extraction, DKIM tags, MIME, base64) | None | Parser bugs are found by review only |
| Interop tests against real MTAs | Helper scripts (`test/live_starttls.py`, `test/live_imaps.py`) that need external peers | No repeatable interop gate |
| Reproducible 1M performance gate | Opt-in, blocked by the image size | Performance regressions at scale are invisible |

---

## 3. Prioritized slices

Rules for every slice: test first, one commit, the test must fail before the
change and pass after. "Test" names the file that must exist (new or extended)
and the assertion that proves the slice.

### P0 — needed before this service faces the public internet

**P0.1 Outbound TLS policy and certificate verification**
- Why: today any certificate is accepted without a pin (section 2.2); mail can be read in transit.
- Work: in `smtpclient.o9`, verify the peer chain against a trust store (or a DANE answer), add `-requiretls`/`O9MAIL_TLS_POLICY=require|opportunistic`, refuse to send in clear text when the policy is `require`, record the TLS result in the queue state and in a `Received` comment.
- Test: extend `test/test_mailbox_cap_qemu.py` with a host-side stub SMTP server on `10.0.2.2` (the same host-probe pattern as `auth_wire`): one run presents a wrong certificate and must produce `451` with the message still queued, one presents no STARTTLS and must be refused under `require`, one presents the right certificate and must deliver.
- Done when: both refusal cases leave the entry queued and the delivery case passes, on a run where the stub's certificate is self-signed.
- Status 2026-11-30: the policy, the pin check and the TLS result reporting (`b652230`) plus a trust store (`O9MAIL_TLS_TRUST`: one thumbprint file or a directory of them, checked without a per-run pin, with a peer outside the store refused) are in. **Still missing: DANE/TLSA**, which would let the recipient domain's DNS name the certificate instead of a hand-maintained store.
- Status 2026-12-03 (DANE audit): **blocked in the guest resolver, not in `o9mail`.** `/net/dns` cannot return a TLSA record today:
  - the type name does not exist. `sys/src/cmd/ndb/dns.c:713` maps the type word with `rrtype()`, and `dn.c`'s `rrnametab` lists records up to `dnskey` (48), then `spf`/`uinfo`/`uid`/`gid`/`unspec` and the 249-257 queries; there is no 52. `_25._tcp.host tlsa` is refused with `unknown type tlsa`. A *numeric* type is accepted (`rrtype` falls back to `atoi`), so `_25._tcp.host 52` is sent.
  - the answer is then discarded. `dnresolve.c:1061` hands the answer list to `rrattach()`, and `dn.c:701-717` frees every RR whose type is not in `rrnametab` (`!rrsupported(type)`), so a TLSA reply from a real or stub server never reaches the client; `respond()` can only format what `rrlookup()` kept, and the client sees `resource does not exist` or a resolution failure. `convM2DNS.c` already keeps an unknown type's RDATA as `unknown->data` and `convDNS2M.c` can emit it, so only the type table and the cache policy block the record.
  - there is no DNSSEC signal to read. The `/net/dns` 9P reply is RR text plus offsets (`Mfile` carries `type`, `reply`, `rr`, `nrr`); the resolver does not validate RRSIGs, exposes no AD bit, and has no trust-anchor configuration. Nothing in this path can prove that a TLSA RRset is authentic.
  - Probe in the test image 2026-12-03, writing `/net/dns` directly: `_25._tcp.localhost tlsa` -> `dns: unknown type tlsa`; `_25._tcp.localhost 52` -> `dns: dns failure` (the type parsed; the image has no resolver server configured); `localhost ip` -> `resource does not exist`. `/net/ndb` is empty in this image, so no QEMU test has ever resolved a name through the guest; the MX and TLS stages use `-s <addr>:<port>` and the unit tests feed `SmtpMxParseRaw` canned answers.
- Prerequisite before the DANE slice can be written (all in 9front, `/sys/src/cmd/ndb`, because `o9mail` must not carry a second DNS stack and must not stub DNS inside `smtpclient`):
  1. `dns.h`: `Ttlsa=52` and a `Tlsa` record (usage, selector, matching, association data, length) plus an `RR` member.
  2. `dn.c`: register `tlsa` in `rrnametab`; allocate, free, copy, compare and format the record (the `%R` text form is what `/net/dns` clients parse).
  3. `convM2DNS.c` / `convDNS2M.c`: parse and emit the three-byte prefix and association data.
  4. an authenticated-answer signal: either local RRSIG validation with a configured trust anchor, or an AD bit carried in the `/net/dns` reply. Without it a TLSA match is forgeable by an on-path attacker and is worse than today's pin store because it *looks* verified, so the client would have to record "TLSA present, DNSSEC not validated" and treat the association as unusable rather than as DANE (RFC 7671 section 4.1). This is a security decision for Scott, not a detail.
- What the `o9mail` side will then need (ready today): `smtpclient` queries `_25._tcp.<mxhost>` per target (RFC 7672; an IP-literal smarthost has no name to ask about); `tlsClient` already returns the peer DER certificate and length, and libsec has `X509digestSPKI()` plus `sha2_256`/`sha2_512`, so DANE-EE (usage 3) with selector 0/1 and matching 0/1/2 needs no new crypto. Usage 1 (PKIX-EE) additionally needs PKIX path validation, which this client does not have (`O9MAIL_TLS_TRUST` is a thumbprint store, not a CA store); usage 2 (DANE-TA) needs chain building. Verdicts: matched -> verified; mismatched -> 451 and stay queued; absent -> today's trust-store path; unusable -> trust-store path, recorded.
- Test-harness prerequisite: the image ships with no DNS server (`/net/ndb` empty), so a stub-DNS QEMU test must point the guest resolver at `10.0.2.2` (for example a `dns=` line in `/lib/ndb/local` plus a restarted `/ip/dns`) before it can ask for a TLSA record at all.
- Recording gap found in the same audit: today the only TLS result is the `smtpout: tls verified|unverified <host>` line on standard output. A successful delivery writes no TLS field anywhere (the queue entry and its `<id>.state` are removed), and outbound adds no `Received:` header; a refusal's 451 text, including `no trusted certificate`, is what `mailq` leaves in `<id>.state`. So recording a TLSA verdict "in the queue state and a Received comment" is new work rather than an extension: the natural shape is one `Received:` header written by `smtpclient` on the outbound hop (`with ESMTPS` plus `tlsa=<matched|absent|mismatched|unusable>`), and the same verdict in the refusal text that survives in `<id>.state`.

**P0.2 MX failover, NULL MX, implicit MX, IPv6 transport**
- Why: `smtpclient.o9:250-300` uses only the lowest-preference host, and both sides are IPv4-only (section 2.1).
- Work: parse the whole MX answer, sort by preference, try each host on connection failure or `4xx` greeting, stop on `5xx`; treat `MX 0 .` as a permanent failure; fall back to `A`/`AAAA` when no MX record exists; `smtpd` gains a `/net/tcp6` listener when `O9MAIL_IPV6=1`, and `smtpclient` prefers `AAAA` then `A` (or the reverse with a knob).
- Test: host-side stub harness with three IPv4 listeners: the first refuses the connection, the second drops mid-DATA, the third accepts; assert the third receives the message, that a null-MX domain bounces without a connection attempt, and that a guest with `O9MAIL_IPV6=1` accepts a v6 connection on `::1` (qemu user networking carries IPv6 on recent versions; otherwise a tap network is needed and the test says so).
- Done when: one queued message reaches the third host, the null-MX case bounces immediately, and the v6 listener accepts a session.
- Status 2026-11-30: MX records are parsed and ordered, a null MX refuses the delivery permanently, a domain with no MX record falls back to itself, and the target list (`-s host[:port][,host[:port]]` or the domain's MX hosts) is tried in order — a connect failure or a 4xx greeting moves to the next target, a 5xx answer stops, and nothing after the greeting is retried elsewhere. **Still open: IPv6 transport** (a `tcp6` listener and AAAA dialing). A probe in the test image on 2026-11-30 shows why it cannot be tested yet: `/net` exposes `tcp`, `udp`, `icmp` and even `icmpv6` but no `tcp6`, and after `ip/ipconfig loopback` the `ipifc` addresses are still empty, so the guest has no IPv6 TCP endpoint to listen on or dial. P0.2b therefore needs a kernel or network-mode decision for the harness (IPv6 TCP enabled and an address, or a tap network) before any of it can be written test-first.

**P0.3 Smarthost submission AUTH and a submission listener**
- Why: no AUTH in `smtpclient.o9`; one listener for inbound and submission (section 2.1).
- Work: `AUTH PLAIN`/`LOGIN` with credentials from factotum (`proto=pass service=smtp`), used when `-s` is given and the smarthost advertises AUTH; a second `smtpd` instance model documented (port 587, `O9MAIL_AUTH=1`, AUTH required) with `O9MAIL_AUTH_REQUIRED=1` so unauthenticated `MAIL FROM` gets `530`.
- Test: host-side stub that requires AUTH before `MAIL FROM`; assert the guest authenticates and delivers; a second case where the stub rejects the password and the message stays queued with the `535` recorded. Also a QEMU case where `smtpd` is started with `O9MAIL_AUTH_REQUIRED=1` and a clean session is refused with `530`.
- Done when: both stub cases pass and the required-AUTH listener refuses a session without AUTH.
- Status 2026-11-30: the client authenticates with `AUTH PLAIN` or `AUTH LOGIN` over TLS from a factotum key (`service=smtp server=<host>`), a refused credential or an AUTH demand becomes a retryable `451` instead of a bounce, and `smtpd` gains `O9MAIL_AUTH_REQUIRED=1` (implies `O9MAIL_AUTH`) so an anonymous `MAIL FROM` gets `530`. Nothing is open in this slice; relay certificate verification stays P0.1's open item.

**P0.4 9P transport confidentiality for remote mounts**
- Why: README states the 9P wire is unencrypted (section 2.2).
- Decision 2026-12-01 (Scott): a 9P proxy over TLS inside o9mail; no o9c change and no separate `tlsclient` recipe.
- Work: `9pmux.o9`. `9pmux proxy <srvName> <listenAddr> <certPath>` takes the one 9P session behind `/srv/<srvName>` and offers it over TLS. Because every open of a srv file shares that one connection, clients take turns: a one-byte pipe is the turnstile, and a client holds it from its request until its reply. Each connection has a keeper process that owns the turn for it: the keeper hands out a fresh tag per request from a shared counter, so a reply left behind by a dead client carries a tag nobody reuses and is dropped by the next client, and because the keeper sees end of file when its client dies, a client killed with a request in flight gives the turn back instead of stalling the rest. Fids are offset by a per-connection epoch (`epoch << 16`), so concurrent mounts never share a fid space. Each connection is served in its own process (`rfork` with a copied fd group), because `spawn` is a libthread thread and a blocking read in one task would freeze the whole server. `9pmux forward <dialAddr> <pinnedCertPath> <listenAddr>` dials the proxy, refuses a certificate other than the pinned one, and republishes the tunnel as a plain listener for `srv(1)`/`mount(1)`.
- Test: `test/test_p9tls_qemu.py` (one boot, targeted) seeds one message, mounts the view twice at once through proxy and forward, authenticates and reads the message on both mounts, mounts 62 more to show that concurrency is not capped and that each has its own fid space, kills one proxy connection while its request is outstanding (an `unlock`, which spends hundreds of milliseconds in Argon2id) and then mounts again, and asserts that a forward pinned to a second certificate and a plaintext 9P client straight to the proxy port both get no session. `p9tls_stage` in `test/test_mailbox_cap_qemu.py` carries the same checks in the full battery.
- Done when: the remote mount reads mail and the tunnel refuses an unpinned certificate and a plaintext client. Met 2026-12-01 by `test/test_p9tls_qemu.py`, which also relays one mount through a byte tap on each leg: the TLS leg starts with a handshake record and carries no 9P names in clear, while the plaintext leg in front of the forward carries them. Closed since: connection slots are a recycled pool of 1024 (a slot is handed out only while no live connection holds it and is given back when the connection ends, so there is no 16-bit wrap), a killed client's fids are clunked by its keeper before the slot returns, and the client half has `9pmux srv` (post the pinned tunnel for a local mount) as well as `9pmux forward`.

**P0.5 Backups: tested restore and a verify command**
- Why: restore is untested (section 2.7).
- Work: `o9backup` gains `-verify <dest>` (re-hash every file against the manifest) and the documentation gains a restore recipe; add `o9restore` only if the recipe needs it. Restore must produce a store `mailfs` accepts: counts reconciled, dedup rebuilt (`dedup/ready` removed), flags and sidecars present.
- Test: `test/test_backup_qemu.py` (one boot, targeted) seeds three messages and moves one to Archive, backs the store up, requires `-verify` to report `checked=15 bad=0`, changes one byte of one ciphertext file and requires `-verify` to name that file and report `bad=1`, then restores a clean backup with `dircp` into a 0700 root, starts `mailfs` there, unlocks, and compares the index count and the folder counts with the source and reads a message body.
- Done when: verify fails on the corrupted copy and the restored store lists and reads the same messages. Met 2026-12-01 by `test/test_backup_qemu.py`. Restoring an older backup over a newer store is P0.5a, met 2026-12-02 by `test/test_backup_restore_qemu.py`.

**P0.5a Restore over a newer store**

A backup is a ciphertext tree copy plus its MANIFEST. Restoring it into a root that has seen newer mail, or restoring an older backup over a live store, is the case `test/test_backup_qemu.py` does not cover: that test copies a same-generation tree, which needs no reconcile.

What must happen, in this order, with the store stopped:

1. **The root must lose the files the backup does not contain.** `dircp` copies and never deletes, so a restore into a dirty root keeps the newer messages and the newer flags/sidecars for messages the backup does not have. Either the recipe requires an empty root, or a new `o9backup -restore <dest>` removes every file under `<dest>` that the MANIFEST does not list before copying. The manifest is the only list of truth; `MANIFEST` itself and the dedup state under `dedup/` have to be accounted for explicitly (they are not in the manifest's message set but must survive as the backup's own state).
2. **`counts.tab` must not survive.** mailfs trusts it (otherwise it prints "counts.tab missing; a reconcile is due"), so a restored tree with the newer counts reports the wrong folder totals and can serve an index whose entries have no ciphertext behind them. The recipe removes `counts.tab` for every user so mailfs rebuilds it.
3. **`dedup/ready` must be removed, and with it the index tables it certifies.** The dedup index is keyed by a secret sealed in the vault, so a rebuild can only run after the vault is unlocked; removing `ready` makes the next unlock do a full walk (`mailfs: dedup rebuild ...`). Without that, the stale index is trusted: it can advertise messages the backup does not contain, and a message that came back with different bytes under the same id is deduplicated against the wrong entry.

Failure modes a restore without those steps shows:

- index entries whose ciphertext is missing, so `message` reads fail with "no such message" for an id the index advertises;
- folder counts that disagree with the index (counts 5, index 3) because the counts cache came from the newer store;
- duplicate suppression that drops a restored message because the stale dedup index already claims its digest;
- a restored message that cannot be read after a key rotation: the vault key is sealed per store, so a backup made before the rotation cannot be opened by the current key and needs the old unlock material;
- a partial restore that leaves `ready` in place, which makes every later unlock skip the rebuild and keep the inconsistency.

**Implementation and status**

- Procedure, implemented 2026-12-02 in `o9backup` (no separate `o9restore`; the recipe needed no second program). With `mailfs` stopped, `o9backup o9backup -restore <backupRoot> <destRoot>`:
  1. refuses a backup whose files do not re-hash against its MANIFEST, and a destination that contains or is contained by the backup (the drop step would otherwise delete the backup);
  2. clears `counts.tab`, `dedup/ready`, `dedup/clean` and every `dedup/<ab>/<cd>.idx` with its `.tmp`/`.done`/`.old` under the destination, **before** any file moves;
  3. removes every file under the destination that the MANIFEST does not list, then the directories that leaves empty;
  4. copies each MANIFEST entry except that state and MANIFEST itself, re-hashing every copy against the manifest digest (a short or changed copy is named, and the run reports `restore incomplete`);
  5. writes `<dest>/RESTORE` with the backup path, the copied/dropped/dir counts, what it cleared, and each user whose vault material (`salt`, `check.enc`) differs from the store being overwritten;
  6. clears the reconcile state once more, so the invariant does not depend on the copy.
  `o9backup -restore-clear <dest>` runs steps 2/6 alone; it is the recovery step for a manual restore that was interrupted after the copy started.
- Vault rotation: the backup's `salt` and `check.enc` are restored, so the passphrase that was in force when the backup was taken is the one that opens the store again. `-restore` says `restore vault <user> differs from the live store; ...` for every re-keyed user and records it in `RESTORE`; a passphrase from after the rotation fails the check value and the store stays locked, so the failure is a refusal rather than silently unreadable mail.
- Test: `test/test_backup_restore_qemu.py` (one boot, targeted) seeds three messages with one moved to Archive and backs them up as B1, then removes the live store's `salt`/`check.enc`, unlocks with a new passphrase (the rotation), adds two messages, and restores B1 over the live root. It requires `restore files=10 dropped=5 ... bad=0`, `counts.tab` and `dedup/ready` gone, exactly three `.enc` files left and the two newer mids gone, `mailfs: dedup rebuild messages=3 ... ready=1` at unlock, index 3, `Inbox 2 2 Archive 1 1`, one restored body read, the rotated passphrase refused (index empty) and the pre-rotation passphrase accepted, `restore vault alice differs ...` on stdout and in `RESTORE`, and `-verify` still `checked=15 bad=0` on B1 afterwards. The negative control restores B1 with `dircp` over a scratch copy of the live store: the newer files survive (index 5), `dedup/ready` is still there, its log has no rebuild, and the counts stay at B1's `Inbox 2 2` against an index of 5 — the documented count/index disagreement. `-restore-clear` is exercised on a second scratch copy to show the state a restore leaves when it stops after the clear: ready and counts gone, all five messages still present.
- Done when: the restored store lists exactly the backup's messages, its counts and its dedup index are rebuilt from the restored files, the newer messages are gone, and a manual restore without the steps shows the documented failure. Met 2026-12-02 by `test/test_backup_restore_qemu.py`.
- Deviation found while testing: `MailCountsReconcileRaw` NULed the sidecar's five tab separators and then searched for a tab again, so every reconciled message counted as Inbox. A restore is the first path that reconciles a store with a moved message, so the counts came back `Inbox 3 3 Archive 0 0` while `page.tab` and the sidecars said Archive. `43211ec` walks the fields by length; without it the positive case cannot hold.
- Still open: a running `mailfs` is not detected (the recipe says stop it; a restore under a live daemon is not prevented); a restore cannot be resumed (re-running re-clears and re-copies, which is safe, and `-restore-clear` repairs an interrupted manual `dircp`); a re-keyed user needs the old passphrase, and nothing re-seals the restored mail under the current key — that is a re-key operation, not a restore, and the tool can only say which passphrase is required; empty directories are not in the MANIFEST, so a restore recreates only the directories its files need (mailfs creates the rest lazily); a store restored with `dircp` keeps the backup's `MANIFEST` at its root, and a later `o9backup` of that store would copy it into the new manifest, while `-restore` drops it as an unlisted file; and the interruption guarantee is an ordering property demonstrated through `-restore-clear`, not a test that kills a restore mid-copy.

**P0.6 Queue administration and DSN bounces**
- Why: no queue tooling and text-only bounces (section 2.4).
- Work: `mailq -l` (list id, attempts, next attempt, last error, size), `mailq -f <id>` (flush now), `mailq -d <id>` (delete), and `MailqBounceText` becomes `multipart/report; report-type=delivery-status` with a `message/delivery-status` part (RFC 3464) plus the original as `message/rfc822`, preserving the null sender and the loop guard.
- Test: `test/test_queue_qemu.py` (one boot, targeted) queues a message, makes its delivery fail permanently (a stub that answers `554` at the greeting), and requires the queued bounce to carry `multipart/report`, `report-type=delivery-status`, a `message/delivery-status` part with `Final-Recipient`, `Action: failed` and `Status: 5.x.x`, the original as `message/rfc822`, and the original subject; it then requires `-l` to list the entry, `-drop <id>` to remove it, and `-f <id>` to deliver one entry now (the stub receives it and the spool empties).
- Done when: the bounce parses as a DSN and the three queue verbs change the spool as described. Met 2026-12-01 by `test/test_queue_qemu.py`. Deviation: deleting is `-drop <id>`, because `-d` has meant the local domain since the first version and the tests use it. Still open: the DSN is checked by its headers and parts, not by a MIME parser; a split delivery's per-recipient bounces (`<id>-b<n>-bounce.eml`) are written by the same function but not exercised by the test; and a bounce for a *sealed* queue entry is itself sealed, so this test runs with no queue key.

### P1 — required for a credible production service

**P1.1 ARC sealing and validation**
- Why: forwarding breaks DMARC; mailing lists break (section 2.3).
- Work: `ArcSeal` on outbound forward (instance, `cv`, `as`/`ams`/`aar`), `ArcVerify` on inbound with chain validation and `Authentication-Results` of the sealed set; a forwarding path that adds a seal when `From` is not local.
- Test: extend `test_dkim_canon.o9` with ARC vectors generated by an independent implementation in `test/dkim_oracle.py` (seal, verify, broken chain, tampered `cv`), plus a QEMU forward case.
- Status 2026-12-01: the independent side is in. `test/dkim_oracle.py` now seals and verifies ARC (RFC 8617): an `ARC-Message-Signature` per instance over the message (relaxed/relaxed, `i=`), and an `ARC-Seal` over the ARC set of every instance up to and including this one in increasing instance order (AAR, AMS, AS), each relaxed, with the seal's own `b=` emptied; instance 1 is `cv=none` and later instances `cv=pass`. Its own vectors self-check: `arc_1.eml` and `arc_2.eml` pass, while `arc_badcv.eml` (cv=none on instance 2) and `arc_tampered.eml` (one byte of instance 1's seal changed) fail with the reason named.
- Status 2026-12-01 (o9 side): `arc.o9`, imported by `security.o9`, adds `ArcSeal` (AAR, AMS, AS for the next instance, `cv=none` then `cv=pass`) and `ArcVerify` (per instance: `i=`, the body hash, the AMS signature over the message, the seal over the chain up to that instance, and `cv`). `test/test_arc_qemu.py` copies the oracle directory into the image and runs `test_dkim_canon.o9` against it: `arc_1=pass 1`, `arc_2=pass 2`, `arc_badcv=fail instance 2: cv is not pass`, `arc_tampered=fail instance 1: seal signature`, and the DKIM vectors still behave. Sealing is now wired into the relay path: `smtpout -arc [-ar <results>]` seals the message it is about to deliver when its `From` domain is not the domain it sends for, and the ARC-Authentication-Results it adds carries the results it was given (`-ar`), so a forwarding hop publishes what it observed. The seal's `t=` comes from the wall clock; the oracle's vectors stay deterministic because the oracle takes an injected `SEAL_T`. `test/test_arc_qemu.py` covers this end to end: `smtpout -arc` delivers a foreign-`From` message to a host stub, and the independent oracle verifier on the host accepts the ARC chain in the bytes it received, with the results text inside the AAR.

Deviation: the AMS header selection takes the last occurrence of each name and does not implement DKIM's oversigning/duplicate selection rules. Deviation: the relay is `smtpout -arc`, an explicit flag on the outbound tool, not an automatic mode of `smtpd` — there is no general forwarding path in o9mail yet, so nothing seals by default.
- Done when: the independent vectors verify and a tampered seal fails. Met 2026-12-01 by `test/test_arc_qemu.py` for the vectors; the QEMU forward case is still open.

**P1.2 Spam and abuse controls**
- Why: no content filtering, no DNSBL, no outbound limits (section 2.6).
- Work: the default policy is decided (section 5): unauthenticated mail that fails both SPF and DKIM is **rejected at DATA** with `550 5.7.1` before storage; authenticated submission is exempt, and one of SPF/DKIM passing is enough to accept. Then DNSBL check on the client IP and on URLs observed in `Received` headers, greylisting state keyed by `(ip, sender, rcpt)` in `O9MAIL_RATE_DIR` with `O9MAIL_SPAM_POLICY=reject|tag|off` as the only knob, and per-user outbound rate limits in `mailfs` `outbox/send` reusing `ratelimit.o9`.
- Test: extend `test/test_mailbox_cap_qemu.py` with a host-side submitter that sends (a) SPF-fail and DKIM-fail unauthenticated mail and must get `550` at DATA with no message stored; (b) SPF-fail, DKIM-pass mail and must be accepted; (c) the same failures on an AUTH session and must be accepted; (d) with `O9MAIL_SPAM_POLICY=off`, the same mail as (a) and must be stored. A second stage points the guest's resolver at the host (`/lib/ndb/local` naming `10.0.2.2`, or an `O9MAIL_DNS` knob if the slice adds one) and runs stub DNS servers for the DNSBL zones: listed → `550`, greylisted → `451` then accepted on retry. An outbox burst above the per-user rate is refused with a visible status.
- Done when: all six behaviours pass against stubs with no network dependence.

**P1.3 IMAP4rev1 (or POP3) access for standard clients**
- Why: no standard client access (section 2.5).
- Work: an IMAP server over the mailfs view (SELECT/EXAMINE, FETCH ENVELOPE/BODY, STORE flags, APPEND to Drafts/Sent, UID keyset), STARTTLS with the same certificate path, AUTH PLAIN against `submission.o9` verifiers. POP3 is the smaller alternative if only download is needed; decide with Scott.
- Test: `test/test_imap_qemu.py` using Python's `imaplib` from the host over a qemu hostfwd: login, LIST, SELECT INBOX, FETCH 1 (BODY[]), STORE \Seen, APPEND a draft, search by header; assert counts change accordingly in `counts.tab`.
- Done when: the Python client completes the scripted session and the mailbox state matches.

**P1.4 Observability: status, metrics, log rotation**
- Why: no scriptable health or metrics (section 2.9).
- Work: `o9mail-status` (or `o9admin -status`) printing queue depth, oldest queued age, per-folder counts, last delivery result, TLS certificate expiry, dedup/clean state as `key value` lines; rotation for the `smtpd` log with retention; optional `/srv/o9mail.metrics` text file.
- Test: extend the QEMU harness: after a scripted run assert the status output matches known values (queue 0, two messages, certificate days > 0), and that a rotated daemon log keeps N files.
- Done when: the status values equal the mailbox state the test just created.

**P1.5 Scale: 1M acceptance and store efficiency**
- Why: the 1M walk cannot run on the test image; the store costs ~8 KB per message (section 2.10).
- Work: (a) make the test image's store large enough (build the image with a larger `cwfs`/`fossil` partition, or add a second disk the harness formats) so the 1M stage can complete; (b) reduce per-message block cost (sidecar packed into the `.enc` envelope, or one 4 KiB block shared by four messages' metadata); (c) replace or page `index.tab` so whole-mailbox consumers do not read 44 MB.
- Test: `O9MAIL_SCALE_1M=1 test/test_scale_qemu.py` with the restored walk: 20,000 pages, every page full except the last, `count == index count`, and a wall-clock budget per page.
- Done when: the 1M run completes on the harness host and the walk visits exactly 1,000,000 messages.

### P2 — polish and hardening

**P2.1 ESMTP completeness**: PIPELINING, CHUNKING/BDAT, SMTPUTF8, DSN parameters. Test: extend the host stub to pipelined commands and a `BDAT` transfer; assert one message accepted and `SMTPUTF8` addresses round-trip.
**P2.2 MTA-STS and DANE**: fetch and cache `_mta-sts.<domain>` policy, publish our own, TLSA lookup and enforcement. Test: stub HTTPS/DNS servers from the host; policy applies and a policy violation is refused.
**P2.3 Implicit TLS (465) and a submission profile**. Test: host-side `ssl` client connects with TLS first and submits authenticated mail.
**P2.4 DKIM key rotation with overlapping selectors**: `o9dkim -rotate` writing `dkim_<domain>_<n>.key` and a selector pointer; test that old and new selectors both verify during the overlap.
**P2.5 Scheduled DMARC reporting**: `o9report` mode that sends the aggregate report through `mailq` with the domain key; test with a stub MX.
**P2.6 Server-side filtering (Sieve subset) and vacation**: rules file per user applied at delivery/move; test rules against a scripted inbox.
**P2.7 Aliases, role addresses, catch-all**: `aliases.tab` resolved in `smtpd` `validateRecipient`; test role address delivery and loop refusal.
**P2.8 CI and fuzzing**: run the offline suite and a subset of the QEMU harness in CI; fuzz `extractAddress`, DKIM tag parsing and base64 decoders with `go test -fuzz`-style harnesses or a deterministic corpus. Test: the fuzz corpus runs clean under the sanitizer build.
**P2.9 Multi-admin roles**: separate read-only audit access from key/service control. Test: a second principal can read audit but not enroll or issue keys.

---

## 4. Accepted constraints (not gaps)

- Per-user `mailfs` and factotum: a shared process is an escrow deployment. Not planned to change without a device-held key design.
- Forensic DMARC reports (`ruf=`) are not generated by design.
- The DKIM key is a domain service key, not a user key.
- The 9P view is the native client API; IMAP (P1.3) is an adapter over it, not a replacement.
- One local domain per node for 2026. Virtual domains and per-domain routing are out of scope; the former virtual-domain slice is withdrawn (section 5). A node that needs a second domain runs a second `smtpd`/`mailfs` pair with its own `mailRoot`, or waits for a future slice.
- No content scanning engine, no AV integration, and no quarantine folder: the spam policy is SPF/DKIM/DMARC plus DNSBL and greylisting, rejecting at SMTP (section 5).

## 5. Decisions

Settled by Scott on 2026-11-30:

1. **Client story: 9P first.** The 9P view and the native client are the supported client interface for now. IMAP4rev1 is a later P1 door (P1.3), not a P0 requirement; `upas/fs` and `upas-sync` remain the bridge for existing mail.
2. **Spam default: reject at SMTP.** Unauthenticated mail that fails both SPF and DKIM is refused at `DATA` with `550 5.7.1` before anything is stored. One of the two passing accepts it, and an authenticated submission is exempt. The policy is selectable (`reject|tag|off`) but `reject` is the default; quarantine is not planned.
3. **One domain per node for 2026.** Virtual domains are out of scope; the former multi-domain slice is withdrawn and recorded as an accepted constraint, not a gap.

Still open, and not to be started without Scott raising them:

- **P0.4 9P remote access**: the TLS proxy is in (2026-12-01); a packet-tap test and a packaged client half are still open.
- **P1.5 1M acceptance**: enlarge the test image versus reduce per-message storage first.
