#!/usr/bin/env python3
"""P1.1: ARC chains sealed by an independent implementation must verify.

One disposable 9front boot.  The host generates the oracle vectors with
test/dkim_oracle.py (which shares no code with o9mail), copies the whole
oracle directory into the image, and the guest runs test_dkim_canon.o9
against it.  The DKIM vectors must still behave, and the four ARC vectors must
come out: one and two instances pass the chain check, while an illegal cv= on
instance 2 and one changed byte of instance 1's seal fail.
"""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parent))
import smtp_stub  # noqa: E402

PROJECT = Path(__file__).resolve().parents[1]
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"

PROGRAMS = ("test_dkim_canon", "smtpout")
LIBS = ("/tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a "
        "/amd64/lib/libmp.a /amd64/lib/libsec.a")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_arc_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-arc-") as temporary:
        work = Path(temporary)
        oracle_dir = work / "oracle"
        run = subprocess.run([sys.executable, str(PROJECT / "test/dkim_oracle.py"),
                              str(oracle_dir)],
                             capture_output=True, text=True)
        if run.returncode != 0:
            raise SystemExit("oracle generation failed:\n" + run.stdout + run.stderr)
        arc_vectors = sorted(p.name for p in oracle_dir.glob("arc_*.eml"))
        if len(arc_vectors) != 4:
            raise SystemExit("oracle did not write four ARC vectors: %r"
                             % arc_vectors)
        for name in PROGRAMS:
            with (work / f"{name}.c").open("w") as output:
                subprocess.run([str(O9 / "o9c/o9c"), f"{name}.o9"],
                               cwd=PROJECT, stdout=output, check=True)
        disk = work / "test.img"
        subprocess.run(["cp", "--sparse=always", sys.argv[1], disk], check=True)
        fat = f"{disk}@@{builder.ninefat_offset(disk)}"
        (work / "plan9.ini").write_text(
            "bootfile=9pc64\n"
            "bootargs=local!/dev/sdC0/fs\n"
            "nobootprompt=local!/dev/sdC0/fs\n"
            "console=0 b115200\n"
            "user=glenda\n"
        )
        subprocess.run(["mcopy", "-o", "-i", fat, str(work / "plan9.ini"),
                        "::plan9.ini"], check=True)
        subprocess.run(["mmd", "-i", fat, "::o9mail"], check=True)
        subprocess.run(["mmd", "-i", fat, "::o9mlib"], check=True)
        subprocess.run(["mmd", "-i", fat, "::oracle"], check=True)
        runtime = ("mkfile", "o9.h", "o9_runtime.c", "o9_filetree.c",
                   "o9_view.c", "o9_tab_discard.c", "o9_crypto.c",
                   "monocypher.c", "monocypher.h", "o9_dispatch_amd64.s")
        for name in PROGRAMS:
            subprocess.run(["mcopy", "-i", fat, str(work / f"{name}.c"),
                            f"::o9mail/{name}.c"], check=True)
        for name in runtime:
            subprocess.run(["mcopy", "-i", fat, str(O9 / name),
                            f"::o9mail/{name}"], check=True)
        for path in (O9 / "libtab").glob("*.[ch]"):
            subprocess.run(["mcopy", "-i", fat, str(path),
                            f"::o9mlib/{path.name}"], check=True)
        for path in sorted(oracle_dir.iterdir()):
            if path.is_file():
                subprocess.run(["mcopy", "-i", fat, str(path),
                                f"::oracle/{path.name}"], check=True)

        qemu = ["qemu-system-x86_64", "-m", "1024", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-no-reboot",
                "-netdev", "user,id=n0", "-device", "e1000,netdev=n0",
                "-drive", f"file={disk},format=raw,if=ide,index=0"]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            qemu.insert(1, "-enable-kvm")
        logpath = work / "serial.log"
        with logpath.open("w") as log:
            proc = subprocess.Popen(qemu, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            console = builder.Console(proc, log)
            serial = 0

            def guest(command, timeout=180):
                nonlocal serial
                marker = f"P9A{serial:04d}"
                serial += 1
                data = (command + "; echo " + marker + "\n").encode()
                for line in data.splitlines(keepends=True):
                    for off in range(0, len(line), 8):
                        proc.stdin.write(line[off:off + 8])
                        proc.stdin.flush()
                        time.sleep(0.008)
                    if line.endswith(b"\n"):
                        time.sleep(0.05)
                if console.expect([marker + "\r\nterm% ", marker + "\nterm% "],
                                  timeout) is None:
                    raise RuntimeError(f"guest command timed out: {command}")

            try:
                boot = console.expect(["term% ", "user[glenda]: ", "user% "], 180)
                if boot is None:
                    raise RuntimeError("9front prompt unavailable")
                if boot != "term% ":
                    console.send("glenda")
                    after = console.expect(["term% ", "Password: ", "password: "], 30)
                    if after is None:
                        raise RuntimeError("login did not reach a shell")
                    if after != "term% ":
                        console.send("")
                        if console.expect(["term% "], 30) is None:
                            raise RuntimeError("login did not reach a shell")

                for command in (
                    "9fs 9fat", "ramfs",
                    "mkdir /tmp/o9mail", "mkdir /tmp/o9mail/libtab",
                    "mkdir /tmp/oracle",
                    "cp /n/9fat/o9mail/* /tmp/o9mail",
                    "cp /n/9fat/o9mlib/* /tmp/o9mail/libtab",
                    "cp /n/9fat/oracle/* /tmp/oracle",
                    "ls /tmp/oracle/arc_*.eml",
                    "cd /tmp/o9mail; mk libo9.a",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail "
                    "-o /tmp/o9mail/test_dkim_canon.6 /tmp/o9mail/test_dkim_canon.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail "
                    "-o /tmp/o9mail/smtpout.6 /tmp/o9mail/smtpout.c",
                    f"6l -o /tmp/dkim-test /tmp/o9mail/test_dkim_canon.6 {LIBS}",
                    f"6l -o /tmp/mail-smtpout /tmp/o9mail/smtpout.6 {LIBS}",
                    "ip/ipconfig ether /net/ether0 10.0.2.15 255.255.255.0 10.0.2.2",
                    "mkdir /tmp/q",
                    # A real message has CRLF line endings; the relay must
                    # seal the bytes it will transmit, not an LF copy.
                    "awk 'BEGIN{printf \"From: sender@foreign.test\\r\\nTo: alice@test.local\\r\\nSubject: cap-arc-forward\\r\\n\\r\\nforwarded body\\r\\n\"}' >/tmp/m.eml",
                    "/tmp/dkim-test dkim-test /tmp/oracle",
                ):
                    guest(command, timeout=300)
                stub = smtp_stub.SmtpStub(0, offer_starttls=False).start()
                try:
                    guest(f"/tmp/mail-smtpout smtpout -d test.local -s 10.0.2.2 "
                          f"-p {stub.port} -k /tmp/oracle/dkim_test.local.key "
                          f"-sel sel1 -arc -ar 'mx.example; dkim=pass' "
                          f"sender@foreign.test alice@test.local /tmp/m.eml",
                          timeout=120)
                finally:
                    stub.stop()
                transcript = logpath.read_text(errors="replace")

                def has_line(text):
                    return re.search(r"(?m)^" + re.escape(text) + r"\r?$",
                                     transcript) is not None

                failures = []
                for line in ("oracle simple_simple=pass",
                             "oracle relaxed_relaxed=pass",
                             "oracle simple_relaxed=pass",
                             "oracle relaxed_simple=pass"):
                    if not has_line(line):
                        failures.append("the DKIM oracle vector %r no longer "
                                        "verifies" % line)
                if not re.search(r"(?m)^arc_1=pass 1\r?$", transcript):
                    failures.append("a one-instance seal did not verify")
                if not re.search(r"(?m)^arc_2=pass 2\r?$", transcript):
                    failures.append("a two-instance chain did not verify")
                if not re.search(r"(?m)^arc_badcv=fail", transcript):
                    failures.append("cv=none on instance 2 was accepted")
                if not re.search(r"(?m)^arc_tampered=fail", transcript):
                    failures.append("a tampered seal verified")
                if not re.search(r"(?m)^arc_sealed=pass 1\r?$", transcript):
                    failures.append("our own seal does not verify")
                tval = re.search(r"(?m)^arc_t=(\d+)\r?$", transcript)
                if tval is None:
                    failures.append("the seal carries no t= tag")
                elif abs(int(tval.group(1)) - time.time()) > 7200:
                    failures.append(
                        "the seal's t= is %s, not the clock" % tval.group(1))
                if not stub.messages:
                    failures.append("smtpout -arc delivered nothing")
                else:
                    got = stub.messages[0]["data"].encode()
                    spec = importlib.util.spec_from_file_location(
                        "oracle", PROJECT / "test/dkim_oracle.py")
                    oracle = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(oracle)
                    key = serialization.load_pem_private_key(
                        (oracle_dir / "testkey.pem").read_bytes(), password=None)
                    ok, why = oracle.arc_verify(got, key.public_key())
                    if not ok:
                        failures.append(
                            "the forwarded message does not carry a valid "
                            "ARC chain: %s" % why)
                    if b"dkim=pass" not in got:
                        failures.append(
                            "the seal does not carry the "
                            "Authentication-Results of the sealed set")
                if failures:
                    raise AssertionError("; ".join(failures))
                for line in transcript.splitlines():
                    if line.startswith("term% "):
                        continue
                    if line.startswith("arc_") or line.startswith("oracle ") \
                            or line.startswith("smtpout:"):
                        print(line)
                print("O9MAIL P1.1 PASS: oracle ARC chains verify, bad cv and a "
                      "tampered seal fail, the seal carries the clock, and "
                      "smtpout -arc seals a foreign From for the oracle")
            except Exception:
                log.flush()
                scratch = PROJECT / ".scratch"
                scratch.mkdir(exist_ok=True)
                (scratch / "arc-last.log").write_text(
                    logpath.read_text(errors="replace"))
                print(logpath.read_text(errors="replace")[-14000:])
                raise
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
