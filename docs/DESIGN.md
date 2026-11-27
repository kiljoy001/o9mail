# Mail service design

The service is an application server mounted through 9P. AppUser's verified
principal chooses the mailbox; client path names, Plan 9 usernames, display
names, and email addresses never choose one. The service's local enrollment
table holds only public keys and is the authorization source until an operator
adds a managed enrollment flow. The private key stays in the user's factotum.
`mailfs` unseals with the factotum of the process running it; run it in the
user's session so that is the user's own factotum. A shared multi-user process
would need each user's private key in its factotum (escrow) and should be
avoided; client-side unsealing is future work.

Key custody is explicit: `trusted_keys.tab` holds only per-user public
modulus/exponent values for authentication; the user private key remains in the
factotum. The DKIM file `<mailRoot>/dkim_<domain>.key` is a domain service
private key used for outbound signing (and its public modulus is read for
inbound verification); it is not a user key. The vault key exists only in
memory while a session is unlocked, and the per-message keys exist only sealed
inside the `.enc` files.

```text
9front factotum ──sign challenge──> AppUser gate
                                     │ verified principal
                                     v
                               private 9P view
                                     │
                             unlocked Vault in RAM
                                     │
                         ciphertext mailbox on disk
```

An unlock passphrase derives a symmetric per-user Vault key from a stored
random salt. The first unlock writes an encrypted check value. A later unlock
must open that check value. The service only stores opaque, authenticated
ciphertext. This suits user-controlled storage but means unattended fetching
cannot resume after a daemon restart. The delivery worker must queue securely
or return a temporary failure until unlock; an eventual device-held recipient
key or public-key envelope could remove that availability limit.

A factotum may hold keys for several principals. Enrollment writes each public
key into the canonical multi-row `trusted_keys.tab`, and private keys carry a
`appuser=<principal>` selector. AppUser challenge signing prefers the tagged
key and falls back to the untagged selector when a single-key factotum has no
tag, so the same binary works in both deployments. `MailRsaUnsealKeyRaw`
selects the same attribute when unsealing `O9SEAL3` keys. The neutral name is
deliberate: factotum treats `user=` as its OS user and restricts `role=client`
decryption to keys owned by that user, which would defeat a shared factotum. The disposable VM test
`test/test_multiuser_qemu.py` starts one factotum and one `mailfs` per user
and verifies single-recipient and shared-recipient delivery, both sealed sets
unsealing, separate indexes, cross-service authentication denial, and refusal
of the other user's password. A single shared factotum is not a decryption
deployment: stock factotum's RSA client role is tied to the factotum's OS
user, so it cannot serve several application principals even when the keys
carry distinct selectors.

For inbound IMAPS mail, `upas-sync` uses a configured account from the
authenticated view, asks an already-running `upas/fs` to open that account,
and imports raw messages. UPAS uses the caller's factotum for the IMAP
credential. The helper requires a mail certificate pin set before it opens a
network connection. Only an `imaps` account is accepted. The configured
hostname must match a separate command-line expected hostname. The account
record is encrypted at rest and does not carry the password.
The helper leaves a named UPAS mailbox open for reuse; reading its directory
refreshes it. The current design supports one configured account per user and
expects a dedicated `upas/fs` instance for that account. With
`WATCH_SECONDS` as the sixth user argument, the worker loops: a locked view,
missing pins, or an unavailable mailbox backs off from the base interval to
24 hours, and a reachable mailbox resets the interval. One-shot mode remains
the default.

Each import source key lives inside the authenticated ciphertext along with
the raw message. This makes a message and its dedup identity one durable
unit. The `O9MAIL3` envelope adds an encrypted folder field: moving a message
to Trash, Drafts, or Archive rewrites the envelope in place and preserves the
source key and raw bytes, so moving mail does not defeat import dedup. Permanent
deletion is accepted only for a message whose folder is Trash, making the
two-step delete server-enforced rather than a client convention. Checking
for a prior key decrypts up to 128 bounded messages; indexing and paging are
future work. A digest collision or two identical deliveries
in the same account can coalesce, so a later version should use IMAP UID and
UIDVALIDITY as the primary source key.

Inbound `smtpd` owns its listener by default and forks one `-session` process
per accepted connection, so a stalled client cannot block new mail; the
five-minute idle timeout releases stuck sessions. Each listener caps concurrent
session processes (default 64, configurable) and returns `421 4.7.0` when full.
DATA framing is strict:
only CRLF line endings are accepted, and a bare LF or CR is rejected with
`550 5.6.0` and the connection is closed, so buffered commands after the bad
line cannot be interpreted as a second transaction. This prevents SMTP
smuggling through a relay that would otherwise accept `\n.\n`. An external `aux/listen1` with `-session` remains supported and
gives the connection on fd 0. Session mode sends logs to the listener's stderr
so they never enter the SMTP stream.

For SMTP delivery, `smtpout` talks RFC 5321 directly and `mailq` owns the
outbound retry queue. The two directories are deliberately separate:
`smtpd`'s spool is the local inbound drop for recipients with no unlocked
vault, while `/tmp/o9queue` (or the `-o` path) holds outbound messages that
have not yet reached their destination. A queue entry is `<id>.eml` with a
`Return-Path:`/`X-Envelope-To:` prelude and a `<id>.state` next to it holding
attempt count, next attempt time, and last error. Transient failures back off
from 60 seconds to 24 hours; permanent 5xx errors or the attempt limit queue a
bounce to the envelope sender and set the original aside as `<id>.failed`.
When a multi-recipient transaction fails permanently, `mailq` retries each
recipient alone so only the rejected addresses are bounced and the delivered
ones are not repeated.
State files are 0600 and the queue directory is 0700, so an operator can read
the queue but another user cannot. A later version should encrypt queue files
at rest with an operator key and move the queue under the same authenticated
storage as the vault.

Outgoing mail should use UPAS `marshal`/`send` and factotum-managed server
credentials where the deployment already runs UPAS. Mail submission and mail
reading remain distinct rights. `smtpout` computes the DKIM body hash while
reading the message file incrementally and writes the signed message to a
temporary file; delivery streams that file. `mailq` finds the payload offset
from the queue envelope and streams the rest of the file, so neither path holds
a large message in memory or truncates it.

DKIM verification follows RFC 6376 rather than only this implementation's own
output: simple and relaxed canonicalization are accepted in all four
combinations, an absent `c=` tag means `simple/simple`, duplicate signed
headers are consumed bottom-up (section 5.4.2), and a signature whose `h=`
does not cover `From` fails even when the RSA check would pass. The signer
selects duplicates the same way and verifies its own signature against the
public key before releasing it, so a key file whose CRT parameters use a
foreign convention fails closed instead of producing mail every verifier
rejects.

Each ingress verdict is also written as a separate one-line file under
`<mailRoot>/audit/`, so concurrent session processes never append to the same
file and a crash cannot truncate earlier events. The admin console reads the
newest files; old ones are removed by the operator.

DMARC aggregate reporting reads the same audit events that the admin console
displays. Each event carries the evaluated policy (`p`, `sp`, `adkim`, `aspf`,
`pct`, `fo`), the `rua` request, the aligned SPF/DKIM results and their
domains/selectors, the source IP, both From identities, and the applied
disposition. `o9report` groups them by policy domain and `rua`, emits RFC 7489
Appendix C XML, and compresses it with a stored-block gzip writer so the
system needs no zlib or external compressor. It also writes a base64
`application/gzip` MIME message and a `.rcpt` sidecar, leaving DKIM signing
and delivery to the existing `smtpout`/`mailq` path. Forensic (`ruf=`)
reports are deliberately omitted because they would export message content;
only aggregate metadata leaves the node. Event files are named by epoch
seconds; `o9report o9report rotate <auditDir> <days>` copies files older than
the cutoff into `audit/archive/YYYY-MM/`, renames the completed copy into
place, and removes the live source. 9P has no cross-directory rename, so the
copy is completed before the source is removed; if an interrupted removal
leaves both copies, the report dedupes events by `time` and `mid`.
Report mode lists the live directory and the two-level
`audit/archive/YYYY-MM/` tree, so a rotated event still contributes to its
reporting window. Files without a leading epoch
timestamp are left in place.

Inbound mail must carry exactly one parseable `From:` header in the header
block; missing, duplicate, multi-address, folded-unparseable, or body-only
`From:` lines are rejected with `550 5.6.0`, and DMARC never falls back to the
envelope domain.  DMARC discovery falls back from the exact `From` domain to
its organizational domain as defined by the Public Suffix List
(`$O9MAIL_PSL`, default `/lib/ndb/public_suffix_list.dat`); if no list is
readable the exact domain is used, so the fallback fails closed. Outbound
submission is bound to the authenticated AppUser: the outbox rejects a
raw message whose `From:` is not `<principal>@<domain>` (and adds one when it is
missing), rejects CR/LF in the subject and recipient fields, and validates every
envelope address before it reaches an SMTP command. The DKIM key and selector
come from `<mailRoot>/dkim_<domain>.key`; `/tmp` is never consulted. The IMAPS
worker's watch mode supplies per-account polling, exponential backoff, and
locked-mailbox retry; the site's process supervisor supplies the per-user
scheduling.

Each view records the last activity time. With `O9MAIL_IDLE` set to a positive
number of seconds, a read or write after that interval closes the vault and
clears staged state before the operation runs; `status` reports `locked`.
`unlock` is exempt from the idle check and starts a new interval, so a client
can recover without restarting mailfs. `O9MAIL_IDLE` defaults to `0`, which
keeps the explicit `lock` behavior.

The GUI will follow the Evolution pattern: account list, folder tree, message
list, message view, composer, and a setup dialog. It will consume only the
mounted service files. The wire data is `.tab` where structured data fits;
raw RFC 5322 bytes remain raw. A future index can expose subject, sender,
date, flags, and threading after unlock, generated from encrypted metadata.

Inbound submission can be upgraded with STARTTLS when `smtpd` is given a PEM
certificate path. The private key stays in factotum, so the daemon never reads
a key file. STARTTLS only protects the hop from client to this server; it does
not authenticate the client or replace submission authorization. `smtpout`
upgrades to TLS when the remote side advertises STARTTLS. With `-pin <file>`
it also requires the peer certificate to match an `x509 sha256=…` entry; a
mismatch is a transient failure, so `mailq` keeps the message queued until an
operator fixes the pin. Without `-pin`, outbound TLS is opportunistic and
does not authenticate the peer.

Inbound mail is stored as `O9SEAL3`: a header with the plaintext length and
RSA-sealed message key, followed by 1 MiB plaintext blocks, each a
length-prefixed binary AEAD record. Mailfs reads one block at a time into a
preallocated buffer and re-seals the message as `O9VAULT3` under the user's
vault key using the same chunk shape. New messages are written as
`<mid>.enc.tmp`, marked complete with `<mid>.enc.done`, then renamed to
`<mid>.enc`; an unlock promotes a completed `.tmp` only when its `.done`
marker exists, so an interrupted write is never mistaken for mail. The ranged read path understands both
`O9MAIL2` and `O9MAIL3` raw offsets and decodes binary `O9VAULT3` chunks. Because `dirwstat` will not replace an
existing name, the reseal first moves the readable copy to `path.old`, renames
the completed `path.tmp` into place, and then removes `path.old`; a crash
leaves either the old copy or the completed temporary copy recoverable rather
than truncating the message. On the next unlock, mailfs promotes the
completed temporary copy when the final name is missing, restores the old copy
when only that remains, and discards stale artifacts when the final file is
present; a lone temporary file without either final or old copy is left for
inspection rather than deleted.

The SMTP cap defaults to 250 MiB and can be raised to 4 GiB per daemon. It is
bounded by the spool and the 9P read path, not by DKIM: verification
canonicalizes and hashes the body incrementally from the spool file, and
delivery reads that file in 1 MiB chunks. `inbox/message` is a live file whose
controller implements an optional ranged `readTextAt` hook; the view runtime
passes the 9P read offset and count, and mailfs decrypts only the chunk that
covers that range. Reading a large message therefore costs one chunk of
plaintext plus the record headers, not the whole message.

Before production, add a cached chunk index so a ranged read does not walk
every preceding record header, message paging, per-user rate limits, and
cleanup of old Trash. Audit rotation archives old events by month; an operator
retention policy for that archive remains. Multiuser isolation and
interrupted-write recovery are tested on 9front by the disposable VM
harnesses. Today `mailfs` is an authenticated encrypted mailbox prototype,
not a general-purpose mail server.

Quota accounting sums the 32-hex `.enc` message files in the user's
directory. `mailfs` charges imports, new drafts, draft updates, and the Sent
archive before writing; `O9MAIL_QUOTA=0` disables the cap. `smtpd` checks
every vault recipient before delivering a transaction and returns
`552 5.2.2` if any would exceed the cap, auditing `quota-reject`. The check is
per process, so concurrent deliveries can overshoot by one message; a
per-user lock would make it strict. Moving mail between folders is not
charged again, only the small change in envelope size.
