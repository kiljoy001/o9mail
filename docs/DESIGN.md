# Mail service design

The service is an application server mounted through 9P. AppUser's verified
principal chooses the mailbox; client path names, Plan 9 usernames, display
names, and email addresses never choose one. The private key stays in the
user's factotum. The service's local enrollment table is the authorization
source until an operator adds a managed enrollment flow.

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

For inbound IMAPS mail, `upas-sync` uses a configured account from the
authenticated view, asks an already-running `upas/fs` to open that account,
and imports raw messages. UPAS uses the caller's factotum for the IMAP
credential. The helper requires a mail certificate pin set before it opens a
network connection. Only an `imaps` account is accepted. The configured
hostname must match a separate command-line expected hostname. The account
record is encrypted at rest and does not carry the password.
The helper leaves a named UPAS mailbox open for reuse; reading its directory
refreshes it. The current design supports one configured account per user and
expects a dedicated `upas/fs` instance for that account.

Each import source key lives inside the authenticated ciphertext along with
the raw message. This makes a message and its dedup identity one durable
unit. Checking for a prior key decrypts up to 128 bounded messages; indexing
and paging are future work. A digest collision or two identical deliveries
in the same account can coalesce, so a later version should use IMAP UID and
UIDVALIDITY as the primary source key.

Inbound `smtpd` can own its listener (one session at a time, released by the
five-minute idle timeout) or run in `-session` mode under `aux/listen1`, which
gives each connection a separate process with the connection on fd 0. Session
mode sends logs to the listener's stderr so they never enter the SMTP stream.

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
reading remain distinct rights. A scheduled IMAPS worker still needs per-user
polling, backoff, and a way to handle locked mailboxes.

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

Inbound mail is stored as `O9SEAL2`: a header with the plaintext length and
RSA-sealed message key, followed by 1 MiB plaintext blocks, each a
length-prefixed hex AEAD record. Mailfs reads one block at a time into a
preallocated buffer and re-seals the message as `O9VAULT2` under the user's
vault key using the same chunk shape. The vault reseal writes `path.tmp` and
renames it with `dirwstat`, so a crash cannot truncate the readable copy. The
The SMTP cap defaults to 250 MiB and can be raised to 1 GiB per daemon. It is
bounded by the spool and the 9P read path, not by DKIM: verification
canonicalizes and hashes the body incrementally from the spool file, and
delivery reads that file in 1 MiB chunks. `inbox/message` is a live file whose
controller implements an optional ranged `readTextAt` hook; the view runtime
passes the 9P read offset and count, and mailfs decrypts only the chunk that
covers that range. Reading a large message therefore costs one chunk of
plaintext plus the record headers, not the whole message.

Before production, add binary rather than hex chunk records, a cached chunk
index so a ranged read does not walk every preceding record header, message
paging, deletion and quota controls, per-user rate limits, session expiry and
cleanup, and a test of multiuser isolation and restart recovery on 9front. Today `mailfs` is an authenticated encrypted mailbox
prototype, not a general-purpose mail server.
