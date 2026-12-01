#!/usr/bin/env python3
"""P0.4: the mailbox view served over TLS by 9pmux, two clients at once.

One disposable 9front boot.  It seeds a one-message store, starts mailfs on
/srv/p9cap, and puts 9pmux in front of it: `9pmux proxy` offers that single
9P session over TLS, `9pmux forward` pins the proxy certificate and republishes
the connection as a plain listener for srv(1)/mount(1).  Two mounts read the
same message through the tunnel at the same time, which only works if the
proxy muxes tags and fids onto the one session.  A forward pinned to a second
certificate, and a plaintext 9P client straight to the proxy port, must both
fail to get a session.

The full mailbox battery (test/test_mailbox_cap_qemu.py) carries the same
checks as a stage; this file is the targeted test for P0.4.
"""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"

PROGRAMS = ("mailfs", "enroll", "respond", "9pmux")

LIBS = ("/tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a "
        "/amd64/lib/libmp.a /amd64/lib/libsec.a")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_p9tls_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-p9-") as temporary:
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
                marker = f"P9TLS{serial:04d}"
                serial += 1
                proc.stdin.write((command + "; echo " + marker + "\n").encode())
                proc.stdin.flush()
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
                    "cp /n/9fat/o9mail/* /tmp/o9mail",
                    "cp /n/9fat/o9mlib/* /tmp/o9mail/libtab",
                    "cd /tmp/o9mail; mk libo9.a",
                    *(f"6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail "
                      f"-o /tmp/o9mail/{name}.6 /tmp/o9mail/{name}.c"
                      for name in PROGRAMS),
                    f"6l -o /tmp/mailfs /tmp/o9mail/mailfs.6 {LIBS}",
                    f"6l -o /tmp/mail-enroll /tmp/o9mail/enroll.6 {LIBS}",
                    f"6l -o /tmp/mail-respond /tmp/o9mail/respond.6 {LIBS}",
                    f"6l -o /tmp/9pmux /tmp/o9mail/9pmux.6 {LIBS}",
                ):
                    guest(command, timeout=240)
                guest("ls /tmp/9pmux /tmp/mailfs")

                # One message, seeded through a plain local mount.
                for command in (
                    "mkdir /tmp/store", "chmod 700 /tmp/store",
                    "auth/rsagen -b 2048 -t 'service=appuser app=o9mail "
                    "appuser=alice hash=sha256' >/tmp/alice.key",
                    "cat /tmp/alice.key >/mnt/factotum/ctl",
                    "n=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);"
                    "print $i}}' /tmp/alice.key}",
                    "e=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);"
                    "print $i}}' /tmp/alice.key}",
                    "/tmp/mail-enroll enroll /tmp/keys-alice.tab alice $n $e",
                    "/tmp/mailfs seed /tmp/store /tmp/keys-alice.tab </dev/null "
                    ">/tmp/seed.log >[2=1] & echo $apid >/tmp/seed.pid",
                    "sleep 2; chmod 666 /srv/seed",
                    "mkdir /tmp/seedmnt",
                    "mount /srv/seed /tmp/seedmnt",
                    "cat /tmp/seedmnt/clone",
                    "echo auth alice >/tmp/seedmnt/0/ctl",
                    "/tmp/mail-respond respond alice $n $e "
                    "/tmp/seedmnt/0/challenge.tab /tmp/seed-resp.tab",
                    "cat /tmp/seed-resp.tab >/tmp/seedmnt/0/response.tab",
                    "cat /tmp/seedmnt/0/status.tab",
                    "echo correct-passphrase-123 >/tmp/seedmnt/0/view/unlock",
                    "echo 'Subject: p9-tls-msg' >/tmp/seedmnt/0/view/inbox/append",
                    "echo p9-body >/tmp/seedmnt/0/view/inbox/source",
                    "echo save >/tmp/seedmnt/0/view/inbox/commit",
                    "cat /tmp/seedmnt/0/view/inbox/index.tab",
                    "echo P9-SEEDED `{grep -c '^id=' "
                    "/tmp/seedmnt/0/view/inbox/index.tab}",
                    "unmount /tmp/seedmnt",
                    "kill `{cat /tmp/seed.pid} >[2=1]",
                    "sleep 2",
                ):
                    guest(command)

                # The proxy must own the session: a key and two certificates.
                for command in (
                    "auth/rsagen -t 'service=tls role=client owner=*' >/tmp/9p.key",
                    "auth/rsa2x509 'C=US CN=o9mail-p9' /tmp/9p.key | "
                    "auth/pemencode CERTIFICATE >/tmp/9p.cert",
                    "cat /tmp/9p.key >/mnt/factotum/ctl",
                    "auth/rsagen -t 'service=tls role=client owner=*' "
                    ">/tmp/other.key",
                    "auth/rsa2x509 'C=US CN=o9mail-p9-other' /tmp/other.key | "
                    "auth/pemencode CERTIFICATE >/tmp/other.cert",
                    "ip/ipconfig ether /net/ether0 10.0.2.15 255.255.255.0 10.0.2.2",
                    "/tmp/mailfs p9cap /tmp/store /tmp/keys-alice.tab </dev/null "
                    ">/tmp/capfs.log >[2=1] & echo $apid >/tmp/capfs.pid",
                    "sleep 2; chmod 666 /srv/p9cap",
                    "/tmp/9pmux proxy p9cap tcp!*!2568 /tmp/9p.cert "
                    ">/tmp/proxy.log >[2=1] & echo $apid >/tmp/proxy.pid",
                    "sleep 1",
                    "/tmp/9pmux forward tcp!10.0.2.15!2568 /tmp/9p.cert "
                    "tcp!10.0.2.15!2569 >/tmp/fwd.log >[2=1] & "
                    "echo $apid >/tmp/fwd.pid",
                    "sleep 2",
                    "cat /tmp/proxy.log",
                    "cat /tmp/fwd.log",
                ):
                    guest(command)

                def mount_and_read(mnt, tag):
                    guest(f"mkdir {mnt}")
                    guest(f"srv tcp!10.0.2.15!2569 p{tag}; echo P9-SRV-{tag} $status")
                    # In the background: a stalled tunnel must not hide the
                    # per-connection logs behind a command timeout.
                    guest(f"mount /srv/p{tag} {mnt} >/tmp/mount-{tag}.log "
                          f">[2=1] & echo $apid >/tmp/mount-{tag}.pid")
                    guest("sleep 3")
                    guest("cat /tmp/proxy.log")
                    guest("cat /tmp/fwd.log")
                    guest("ps | grep 9pmux | grep -v grep")
                    guest("ps | grep mailfs | grep -v grep")
                    guest(f"cat /tmp/mount-{tag}.log")
                    guest(f"cid=0; cid=`{{cat {mnt}/clone}}; "
                          f"echo P9-CLONE-{tag} $cid", timeout=30)
                    guest(f"echo auth alice >{mnt}/$cid/ctl")
                    guest(f"/tmp/mail-respond respond alice $n $e "
                          f"{mnt}/$cid/challenge.tab /tmp/resp-{tag}.tab")
                    guest(f"cat /tmp/resp-{tag}.tab >{mnt}/$cid/response.tab")
                    guest(f"echo P9-PRINC-{tag} `{{cat {mnt}/$cid/view/principal}}")
                    guest(f"echo correct-passphrase-123 >{mnt}/$cid/view/unlock")
                    guest(f"cat {mnt}/$cid/view/status")
                    guest(f"x=`{{awk '/^id=/{{sub(/^id=/,\"\");print;exit}}' "
                          f"{mnt}/$cid/view/inbox/index.tab}}; "
                          f"echo $x >{mnt}/$cid/view/inbox/select")
                    guest(f"cat {mnt}/$cid/view/inbox/message >/tmp/msg-{tag}")
                    guest(f"echo P9-MSG-{tag} `{{grep -c 'Subject: p9-tls-msg' "
                          f"/tmp/msg-{tag}}}")

                mount_and_read("/tmp/m1", "a")
                mount_and_read("/tmp/m2", "b")

                # A forward pinned to another certificate must not serve.
                guest("/tmp/9pmux forward tcp!10.0.2.15!2568 /tmp/other.cert "
                      "tcp!10.0.2.15!2570 >/tmp/bad.log >[2=1] & "
                      "echo $apid >/tmp/bad.pid")
                guest("sleep 2")
                guest("mkdir /tmp/mbad")
                guest("srv tcp!10.0.2.15!2570 mbad")
                guest("mount /srv/mbad /tmp/mbad; echo P9-BAD $status",
                      timeout=45)
                guest("x=`{cat /tmp/mbad/clone >[2]/dev/null}; "
                      "echo P9-BADCLONE $x")
                guest("cat /tmp/bad.log")

                # A plaintext client straight to the proxy must not either.
                guest("mkdir /tmp/mplain")
                guest("srv tcp!10.0.2.15!2568 mplain")
                guest("mount /srv/mplain /tmp/mplain; echo P9-PLAIN $status",
                      timeout=45)
                guest("x=`{cat /tmp/mplain/clone >[2]/dev/null}; "
                      "echo P9-PLAINCLONE $x")

                for command in (
                    "unmount /tmp/m1 >[2=1]", "unmount /tmp/m2 >[2=1]",
                    "unmount /tmp/mbad >[2=1]", "unmount /tmp/mplain >[2=1]",
                    "kill `{cat /tmp/bad.pid} >[2=1]",
                    "kill `{cat /tmp/fwd.pid} >[2=1]",
                    "kill `{cat /tmp/proxy.pid} >[2=1]",
                    "kill `{cat /tmp/capfs.pid} >[2=1]",
                ):
                    guest(command)
                transcript = logpath.read_text(errors="replace")

                def has_line(text):
                    return re.search(r"(?m)^" + re.escape(text) + r"\r?$",
                                     transcript) is not None

                failures = []
                if not has_line("P9-SEEDED 1"):
                    failures.append("the store was not seeded with one message")
                for tag in ("a", "b"):
                    if re.search(r"(?m)^P9-CLONE-%s (\d+)\r?$" % tag,
                                 transcript) is None:
                        failures.append(
                            f"client {tag} got no 9P session through the tunnel")
                    if not has_line(f"P9-MSG-{tag} 1"):
                        failures.append(
                            f"client {tag} could not read the message")
                    if not has_line(f"P9-PRINC-{tag} alice"):
                        failures.append(f"client {tag} was not authenticated")
                if re.search(r"(?m)^P9-BADCLONE \d+\r?$", transcript):
                    failures.append(
                        "a forward pinned to another certificate still served")
                if re.search(r"(?m)^P9-PLAINCLONE \d+\r?$", transcript):
                    failures.append(
                        "a plaintext client still got a 9P session")
                if failures:
                    raise AssertionError("; ".join(failures))
                for line in transcript.splitlines():
                    if line.startswith("term% "):
                        continue
                    if line.startswith("P9-") or line.startswith("9pmux:"):
                        print(line)
                print("O9MAIL P0.4 PASS: two clients read mail over 9P-on-TLS, "
                      "bad pin and plaintext refused")
            except Exception:
                log.flush()
                scratch = PROJECT / ".scratch"
                scratch.mkdir(exist_ok=True)
                (scratch / "p9tls-last.log").write_text(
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
