#!/usr/bin/env python3
"""A minimal SMTP server for the QEMU tests, with optional STARTTLS.

The guest reaches it at 10.0.2.2:<port> through QEMU user networking, so the
tests can prove what a queued message did without an external peer.  It speaks
just enough of RFC 5321 for o9mail: greeting, EHLO, STARTTLS, MAIL, RCPT,
DATA, RSET, NOOP, QUIT.  Every accepted message is kept in `messages`; every
command and every TLS decision is kept in `log`.
"""

import base64
import hashlib
import socket
import ssl
import subprocess
import threading


def make_cert(directory, name="/CN=o9mail-stub"):
    """Create a self-signed certificate and return its paths and SHA-256.

    The digest is the one 9front's `x509 sha256=<hex>` thumbprint file checks:
    SHA-256 over the DER encoding of the certificate.
    """
    cert = directory / (name.replace("/CN=", "cert-") + ".pem")
    key = directory / (name.replace("/CN=", "key-") + ".pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "2",
         "-subj", name],
        check=True, capture_output=True)
    der = subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-outform", "der"],
        check=True, capture_output=True).stdout
    return cert, key, hashlib.sha256(der).hexdigest()


def thumbprint_file(path, digests):
    with open(path, "w") as f:
        for digest in digests:
            f.write("x509 sha256=%s\n" % digest)
    return path


def _b64(token):
    try:
        return base64.b64decode(token).decode()
    except Exception:
        return ""


class _TlsWrapped:
    def __init__(self, sock):
        self.sock = sock
        self.f = sock.makefile("rb")

    def readline(self):
        return self.f.readline()

    def send(self, data):
        self.sock.sendall(data)

    def close(self):
        try:
            self.f.close()
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class SmtpStub:
    """Serve one connection (or a few) and record what arrived."""

    def __init__(self, port, cert=None, key=None, offer_starttls=True,
                 host="127.0.0.1", greeting="220 stub ESMTP", require_auth=None,
                 auth_mechs=None):
        self.port = port
        self.cert = cert
        self.key = key
        self.offer_starttls = offer_starttls
        self.greeting = greeting
        self.require_auth = require_auth
        self.auth_mechs = list(auth_mechs or ("PLAIN", "LOGIN"))
        self.authenticated = False
        self.auth_seen = []
        self.host = host
        self.messages = []
        self.log = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(4)
        self._sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=5)
        try:
            self._sock.close()
        except OSError:
            pass

    # -- server -----------------------------------------------------------
    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._session(conn)
            except Exception as exc:  # keep the test's own failure visible
                self.log.append("error: %r" % (exc,))
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _session(self, conn):
        conn.settimeout(30)
        tls = None
        login_step = 0
        login_user = ""
        self.log.append("connect")
        conn.sendall(self.greeting.encode() + b"\r\n")
        if not self.greeting.startswith("220"):
            self.log.append("refused at greeting")
            return
        f = conn.makefile("rb")
        while True:
            raw = f.readline()
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            self.log.append(line)
            if login_step == 1:
                login_user = _b64(line)
                login_step = 2
                conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
                continue
            if login_step == 2:
                password = _b64(line)
                login_step = 0
                if self.require_auth and (login_user, password) == tuple(self.require_auth):
                    self.authenticated = True
                    conn.sendall(b"235 2.7.0 ok\r\n")
                else:
                    conn.sendall(b"535 5.7.8 bad credential\r\n")
                continue
            upper = line.upper()
            if upper.startswith("EHLO"):
                caps = [b"250-stub"]
                if self.offer_starttls:
                    caps.append(b"250-STARTTLS")
                if self.require_auth:
                    caps.append(b"250-AUTH " +
                                " ".join(self.auth_mechs).encode())
                conn.sendall(b"\r\n".join(caps) + b"\r\n250 8BITMIME\r\n")
            elif upper.startswith("HELO"):
                conn.sendall(b"250 stub\r\n")
            elif upper.startswith("STARTTLS"):
                if not self.offer_starttls:
                    conn.sendall(b"502 no STARTTLS\r\n")
                    continue
                conn.sendall(b"220 go ahead\r\n")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(str(self.cert), str(self.key))
                wrapped = ctx.wrap_socket(conn, server_side=True)
                self.log.append("tls")
                tls = _TlsWrapped(wrapped)
                conn = wrapped
                f = tls.f
            elif upper.startswith("AUTH PLAIN"):
                token = line.split(" ", 2)[2] if len(line.split(" ")) > 2 else ""
                self.auth_seen.append(token)
                user = password = ""
                try:
                    raw = base64.b64decode(token)
                    parts = raw.split(b"\0")
                    if len(parts) == 3:
                        user = parts[1].decode()
                        password = parts[2].decode()
                except Exception:
                    pass
                if self.require_auth and (user, password) == tuple(self.require_auth):
                    self.authenticated = True
                    conn.sendall(b"235 2.7.0 ok\r\n")
                else:
                    conn.sendall(b"535 5.7.8 bad credential\r\n")
            elif upper.startswith("AUTH LOGIN"):
                login_step = 1
                conn.sendall(b"334 VXNlcm5hbWU6\r\n")
            elif upper.startswith("MAIL FROM:"):
                if self.require_auth and not self.authenticated:
                    conn.sendall(b"530 5.7.0 authentication required\r\n")
                    continue
                self._from = line.split(":", 1)[1].strip()
                conn.sendall(b"250 2.1.0 ok\r\n")
            elif upper.startswith("RCPT TO:"):
                self._rcpt = line.split(":", 1)[1].strip()
                conn.sendall(b"250 2.1.5 ok\r\n")
            elif upper.startswith("DATA"):
                conn.sendall(b"354 go ahead\r\n")
                body = []
                while True:
                    raw = f.readline()
                    if not raw:
                        break
                    if raw in (b".\r\n", b".\n"):
                        break
                    body.append(raw)
                self.messages.append({
                    "from": getattr(self, "_from", ""),
                    "rcpt": getattr(self, "_rcpt", ""),
                    "tls": tls is not None,
                    "data": b"".join(body).decode("utf-8", "replace"),
                })
                self.log.append("message")
                conn.sendall(b"250 2.0.0 ok\r\n")
            elif upper.startswith("RSET"):
                conn.sendall(b"250 ok\r\n")
            elif upper.startswith("NOOP"):
                conn.sendall(b"250 ok\r\n")
            elif upper.startswith("QUIT"):
                conn.sendall(b"221 bye\r\n")
                return
            else:
                conn.sendall(b"500 what\r\n")
