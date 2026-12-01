#!/usr/bin/env python3
"""P0.6: queue administration, and a bounce that is a real DSN.

One disposable 9front boot.  It queues a message, makes its delivery fail
permanently (the stub refuses at the greeting), and requires the queued bounce
to be `multipart/report; report-type=delivery-status` with a
`message/delivery-status` part carrying `Final-Recipient`, `Action: failed`
and a 5.x.x `Status`, plus the original as `message/rfc822`.  It then checks
the three queue verbs: `-l` lists the entry, `-f <id>` flushes one entry now
(and the stub receives it), and `-drop <id>` removes one.
"""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"

sys.path.insert(0, str(PROJECT / "test"))
import smtp_stub  # noqa: E402

PROGRAMS = ("smtpout", "mailq")
LIBS = ("/tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a "
        "/amd64/lib/libmp.a /amd64/lib/libsec.a")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_queue_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-q-") as temporary:
        work = Path(temporary)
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

            def guest(command, timeout=120):
                nonlocal serial
                marker = f"P9Q{serial:04d}"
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

            refusing = good = soft = None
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
                    "cp /n/9fat/o9mail/* /tmp/o9mail",
                    "cp /n/9fat/o9mlib/* /tmp/o9mail/libtab",
                    "cd /tmp/o9mail; mk libo9.a",
                    *(f"6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail "
                      f"-o /tmp/o9mail/{name}.6 /tmp/o9mail/{name}.c"
                      for name in PROGRAMS),
                    f"6l -o /tmp/mail-smtpout /tmp/o9mail/smtpout.6 {LIBS}",
                    f"6l -o /tmp/mailq /tmp/o9mail/mailq.6 {LIBS}",
                    "ip/ipconfig ether /net/ether0 10.0.2.15 255.255.255.0 10.0.2.2",
                    "mkdir /tmp/q",
                    "echo 'From: sender@cirno' >/tmp/msg.eml",
                    "echo 'To: alice@remote.test' >>/tmp/msg.eml",
                    "echo 'Subject: cap-queue-dsn' >>/tmp/msg.eml",
                    "echo '' >>/tmp/msg.eml",
                    "echo 'queue body' >>/tmp/msg.eml",
                ):
                    guest(command, timeout=240)

                # smtpout queues only after a non-permanent failure; a stub
                # that answers 451 at the greeting makes that immediate.
                soft = smtp_stub.SmtpStub(
                    0, greeting="451 4.3.0 try later").start()
                guest(f"/tmp/mail-smtpout smtpout -q /tmp/q -s 10.0.2.2 "
                      f"-p {soft.port} -d cirno sender@cirno "
                      f"alice@remote.test /tmp/msg.eml")
                soft.stop()
                soft = None
                guest("echo P9-QUEUED `{ls /tmp/q/*.eml | wc -l}")

                # Delivery fails permanently at the greeting; mailq bounces.
                refusing = smtp_stub.SmtpStub(
                    0, greeting="554 5.1.1 no service here").start()
                guest(f"/tmp/mailq mailq -o /tmp/q -s 10.0.2.2 "
                      f"-p {refusing.port} -d cirno -n 1 -1")
                refusing.stop()
                refusing = None
                guest("echo P9-BOUNCE `{ls /tmp/q/*bounce.eml | wc -l}")
                guest("cat /tmp/q/*bounce.eml >/tmp/bounce.txt >[2]/dev/null; "
                      "echo P9-BOUNCESIZE `{wc -c < /tmp/bounce.txt}")
                guest("echo P9-DSNREPORT `{grep -c 'multipart/report' "
                      "/tmp/bounce.txt}")
                guest("echo P9-DSNTYPE `{grep -c 'report-type=delivery-status' "
                      "/tmp/bounce.txt}")
                guest("echo P9-DSNDELIVERY `{grep -c "
                      "'message/delivery-status' /tmp/bounce.txt}")
                guest("echo P9-DSNFINAL `{grep -c 'Final-Recipient:' "
                      "/tmp/bounce.txt}")
                guest("echo P9-DSNACTION `{grep -c 'Action: failed' "
                      "/tmp/bounce.txt}")
                guest("echo P9-DSNSTATUS `{grep -c 'Status: 5\\.' "
                      "/tmp/bounce.txt}")
                guest("echo P9-DSNORIG `{grep -c 'message/rfc822' "
                      "/tmp/bounce.txt}")
                guest("echo P9-DSNSUBJ `{grep -c 'cap-queue-dsn' "
                      "/tmp/bounce.txt}")

                # -l lists the queued bounce.
                guest("/tmp/mailq mailq -o /tmp/q -l >/tmp/list.txt; "
                      "echo P9-LIST")
                guest("cat /tmp/list.txt")
                guest("echo P9-LISTED `{grep -c 'attempts=' /tmp/list.txt}")

                # -drop removes it.
                guest("bid=`{ls /tmp/q/*bounce.eml | sed -n '1p' | "
                      "sed 's|.*/||; s|\\.eml$||'}; echo P9-BID $bid")
                guest("/tmp/mailq mailq -o /tmp/q -drop $bid; echo P9-DROP")
                guest("echo P9-LEFT `{ls /tmp/q/*.eml >[2]/dev/null | wc -l}")

                # -f flushes one entry now, and a good stub receives it.
                soft = smtp_stub.SmtpStub(
                    0, greeting="451 4.3.0 try later").start()
                guest(f"/tmp/mail-smtpout smtpout -q /tmp/q -s 10.0.2.2 "
                      f"-p {soft.port} -d cirno sender@cirno "
                      f"bob@remote.test /tmp/msg.eml")
                soft.stop()
                soft = None
                guest("fid=`{ls /tmp/q/*.eml | sed -n '1p' | "
                      "sed 's|.*/||; s|\\.eml$||'}; echo P9-FID $fid")
                good = smtp_stub.SmtpStub(0, offer_starttls=False).start()
                guest(f"/tmp/mailq mailq -o /tmp/q -s 10.0.2.2 "
                      f"-p {good.port} -d cirno -f $fid")
                guest("sleep 1")
                guest("echo P9-FLUSHED `{ls /tmp/q/*.eml >[2]/dev/null | wc -l}")
                got = len(good.messages) if good is not None else 0
                if good is not None:
                    good.stop()
                    good = None
                transcript = logpath.read_text(errors="replace")

                def has_line(text):
                    return re.search(r"(?m)^" + re.escape(text) + r"\r?$",
                                     transcript) is not None

                failures = []
                if not has_line("P9-QUEUED 1"):
                    failures.append("the message was not queued")
                if not has_line("P9-BOUNCE 1"):
                    failures.append("a permanent failure queued no bounce")
                size = re.search(r"(?m)^P9-BOUNCESIZE (\d+)\r?$", transcript)
                if size is None or int(size.group(1)) < 400:
                    failures.append("the bounce body is too small to be a DSN")
                for mark, why in (
                        ("P9-DSNREPORT 1", "the bounce is not multipart/report"),
                        ("P9-DSNTYPE 1",
                         "the bounce does not declare delivery-status"),
                        ("P9-DSNDELIVERY 1",
                         "the bounce has no message/delivery-status part"),
                        ("P9-DSNFINAL 1",
                         "the delivery-status part has no Final-Recipient"),
                        ("P9-DSNACTION 1",
                         "the delivery-status part has no Action: failed"),
                        ("P9-DSNSTATUS 1",
                         "the delivery-status part has no 5.x.x Status"),
                        ("P9-DSNORIG 1",
                         "the bounce does not carry the original as "
                         "message/rfc822"),
                        ("P9-DSNSUBJ 1",
                         "the original message is missing from the bounce")):
                    if not has_line(mark):
                        failures.append(why)
                if not has_line("P9-LISTED 1"):
                    failures.append("mailq -l listed no entry")
                listed = re.search(r"(?m)^P9-BID (\S+)\r?$", transcript)
                if listed is None or not listed.group(1):
                    failures.append("the test could not name the bounce entry")
                elif listed.group(1) not in transcript:
                    failures.append("mailq -l did not show the entry it lists")
                if not has_line("P9-DROP"):
                    failures.append("mailq -drop did not run")
                if not has_line("P9-LEFT 0"):
                    failures.append("mailq -drop left the entry in the spool")
                if got != 1:
                    failures.append(
                        "mailq -f did not deliver the entry (%d at the stub)"
                        % got)
                if not has_line("P9-FLUSHED 0"):
                    failures.append("mailq -f left the entry in the spool")
                if failures:
                    raise AssertionError("; ".join(failures))
                for line in transcript.splitlines():
                    if line.startswith("term% "):
                        continue
                    if line.startswith("P9-") or line.startswith("mailq:") \
                            or line.startswith("  "):
                        print(line)
                print("O9MAIL P0.6 PASS: DSN bounce and the three queue verbs")
            except Exception:
                log.flush()
                scratch = PROJECT / ".scratch"
                scratch.mkdir(exist_ok=True)
                (scratch / "queue-last.log").write_text(
                    logpath.read_text(errors="replace"))
                print(logpath.read_text(errors="replace")[-14000:])
                raise
            finally:
                for stub in (refusing, good, soft):
                    if stub is not None:
                        stub.stop()
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
