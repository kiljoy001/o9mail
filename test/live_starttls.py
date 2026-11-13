#!/usr/bin/env python3
"""Live STARTTLS check for o9mail's smtpd.

Run against an smtpd that was started with a PEM certificate argument and a
factotum key tagged service=tls:

    python3 test/live_starttls.py 192.168.2.202 2525

The check uses an unverified TLS context because it verifies the protocol
upgrade, not the certificate chain.
"""

import smtplib
import ssl
import sys
from email.message import EmailMessage


def main(argv):
    host = argv[1] if len(argv) > 1 else "127.0.0.1"
    port = int(argv[2]) if len(argv) > 2 else 2525
    failures = []

    s = smtplib.SMTP(host, port, timeout=30)
    code, resp = s.ehlo("starttls-test")
    if code != 250:
        failures.append(f"first EHLO: {code} {resp!r}")
    if "starttls" not in s.esmtp_features:
        failures.append("STARTTLS was not advertised before the upgrade")

    code, resp = s.starttls(context=ssl._create_unverified_context())
    if code != 220:
        failures.append(f"STARTTLS: {code} {resp!r}")
    code, resp = s.ehlo("starttls-test")
    if code != 250:
        failures.append(f"EHLO after upgrade: {code} {resp!r}")
    if "starttls" in s.esmtp_features:
        failures.append("STARTTLS still advertised after the upgrade")

    msg = EmailMessage()
    msg["From"] = "alice@o9test.local"
    msg["To"] = "bob@example.com"
    msg["Subject"] = "starttls test"
    msg.set_content("sent over TLS\n")
    try:
        code, resp = s.mail("alice@o9test.local")
        if code != 250:
            failures.append(f"MAIL FROM over TLS: {code} {resp!r}")
        code, resp = s.rcpt("bob@example.com")
        if code != 250:
            failures.append(f"RCPT TO over TLS: {code} {resp!r}")
        code, resp = s.data(msg.as_bytes())
        if code != 250:
            failures.append(f"DATA over TLS: {code} {resp!r}")
        cipher = s.sock.cipher() if getattr(s, "sock", None) else "closed"
        s.quit()
    except Exception as exc:  # noqa: BLE001 - report the wire error as-is
        failures.append(f"transaction over TLS: {exc!r}")

    if failures:
        for failure in failures:
            print("FAIL:", failure)
        return 1
    print("PASS: STARTTLS upgrade and message transaction", cipher)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
