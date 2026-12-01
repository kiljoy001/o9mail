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
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"

PROGRAMS = ("mailfs", "enroll", "respond", "9pmux", "test_p9tap")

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
                # The emulated 16550 drops characters when a long line is
                # written at once.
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
                    f"6l -o /tmp/p9tap /tmp/o9mail/test_p9tap.6 {LIBS}",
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

                # More concurrent mounts than the old 60-slot table had: every
                # connection needs its own fid space, or two mounts collide.
                # Each clone allocates a mailfs session and the appuser pool
                # caps at 128, so a pass keeps its sessions only long enough to
                # show they are distinct, then closes them.  The body lives in
                # an rc script: a 300-character command line loses characters
                # on this console while 30 mounts are starting.
                guest("rm -f /tmp/many.rc")
                for line in (
                        "mode=$1",
                        "shift",
                        "for(i in $*){",
                        "switch($mode){",
                        "case mk",
                        "mkdir /tmp/mm$i",
                        "srv tcp!10.0.2.15!2569 pm$i >/dev/null >[2=1]",
                        "mount /srv/pm$i /tmp/mm$i >/dev/null >[2=1]",
                        "id=`{cat /tmp/mm$i/clone}",
                        "echo $i $id >>/tmp/many",
                        "echo $id >/tmp/mm$i.id",
                        "case again",
                        "id=`{cat /tmp/mm$i/clone}",
                        "echo $i $id >>/tmp/many2",
                        "echo $id >/tmp/mm$i.id2",
                        "case close",
                        "id=`{cat /tmp/mm$i.id}",
                        "echo close >/tmp/mm$i/$id/ctl",
                        "case close2",
                        "id=`{cat /tmp/mm$i.id2}",
                        "echo close >/tmp/mm$i/$id/ctl",
                        "case down",
                        "unmount /tmp/mm$i >[2=1]",
                        "rm -f /srv/pm$i",
                        "}",
                        "}"):
                    guest("echo '%s' >>/tmp/many.rc" % line)
                guest("cat /tmp/many.rc")
                guest("rc /tmp/many.rc mk `{seq 1 31}; echo P9-MANYA "
                      "`{wc -l < /tmp/many}", timeout=180)
                guest("rc /tmp/many.rc mk `{seq 32 62}; echo P9-MANY 62 "
                      "`{wc -l < /tmp/many}", timeout=180)
                guest("echo P9-MANYIDS `{awk '{print $2}' /tmp/many | "
                      "sort -u | wc -l}")
                guest("rc /tmp/many.rc close `{seq 1 62}; echo P9-CLOSED",
                      timeout=180)
                # A second pass over the same live mounts: each must still
                # reach its own session after every mount has attached.
                guest("rc /tmp/many.rc again `{seq 1 31}; echo P9-MANY2A "
                      "`{wc -l < /tmp/many2}", timeout=180)
                guest("rc /tmp/many.rc again `{seq 32 62}; echo P9-MANY2 62 "
                      "`{wc -l < /tmp/many2}", timeout=180)
                guest("echo P9-MANY2IDS `{awk '{print $2}' /tmp/many2 | "
                      "sort -u | wc -l}")
                guest("rc /tmp/many.rc close2 `{seq 1 62}; echo P9-CLOSED2",
                      timeout=180)
                # Unmount them so their connection slots come back: the next
                # connection must get a recycled slot, not a fresh number.
                guest("rc /tmp/many.rc down `{seq 1 62}; echo P9-DOWN",
                      timeout=240)
                guest("sleep 2")

                # A client killed with a request in flight must give the turn
                # back.  Unlock runs Argon2id (64 MiB, 3 passes), so the proxy
                # connection sits waiting on the server for hundreds of
                # milliseconds.  A second mount's request is started behind it:
                # while that probe is still blocked the turn is provably held,
                # so the kill lands mid-request; after the kill the probe must
                # finish, which also means the dead request's reply was
                # skipped.
                guest("mkdir /tmp/mkill")
                guest("srv tcp!10.0.2.15!2569 pkill")
                guest("mount /srv/pkill /tmp/mkill >/tmp/mkill.log >[2=1] & "
                      "echo $apid >/tmp/mkill.pid")
                guest("sleep 2")
                guest("kc=0; kc=`{cat /tmp/mkill/clone}; echo P9-KILLCID $kc")
                guest("echo auth alice >/tmp/mkill/$kc/ctl")
                guest("/tmp/mail-respond respond alice $n $e "
                      "/tmp/mkill/$kc/challenge.tab /tmp/resp-kill.tab")
                guest("cat /tmp/resp-kill.tab >/tmp/mkill/$kc/response.tab")
                guest("mkdir /tmp/mprobe")
                guest("srv tcp!10.0.2.15!2569 pprobe")
                guest("mount /srv/pprobe /tmp/mprobe >/tmp/mprobe.log >[2=1] & "
                      "echo $apid >/tmp/mprobe.pid")
                guest("sleep 2")
                # Time one unlock (Argon2id, 64 MiB, 3 passes) so the probe
                # window is a fraction of the real cost rather than a guess.
                t0 = time.time()
                guest("echo correct-passphrase-123 "
                      ">/tmp/mkill/$kc/view/unlock", timeout=60)
                unlock_s = time.time() - t0
                guest("echo lock >/tmp/mkill/$kc/view/lock", timeout=60)
                delay = max(0.05, min(0.2, unlock_s / 4.0))
                print("P9-UNLOCK-SECONDS %.2f probe-delay %.2f"
                      % (unlock_s, delay))
                guest("cat /tmp/proxy.log")
                guest("kpid=`{awk '/client/ {p=$NF} END{print p}' "
                      "/tmp/proxy.log}; echo P9-KILLPID $kpid")
                guest("kid=`{awk '/client/ {p=$3} END{print p}' "
                      "/tmp/proxy.log}; echo P9-KILLID $kid")
                # The script holds the turn with the unlock, checks that the
                # probe is still waiting behind it (so the kill lands while the
                # request is out), then kills the connection.
                guest("rm -f /tmp/probe.rc")
                guest("echo 'held=0' >>/tmp/probe.rc")
                guest("echo 'for(a in 1 2 3){' >>/tmp/probe.rc")
                guest("echo 'if(~ $held 0){' >>/tmp/probe.rc")
                guest("echo 'rm -f /tmp/probe.out' >>/tmp/probe.rc")
                guest("echo 'echo correct-passphrase-123 >/tmp/mkill/$1/view/"
                      "unlock >[2=1] &' >>/tmp/probe.rc")
                guest("echo 'sleep $3' >>/tmp/probe.rc")
                guest("echo 'cat /tmp/mprobe/clone >>/tmp/probe.out >[2=1] &' "
                      ">>/tmp/probe.rc")
                guest("echo 'sleep $3' >>/tmp/probe.rc")
                guest("echo 'if(! test -s /tmp/probe.out){ held=1 }' "
                      ">>/tmp/probe.rc")
                guest("echo 'sleep 1' >>/tmp/probe.rc")
                guest("echo '}' >>/tmp/probe.rc")
                guest("echo '}' >>/tmp/probe.rc")
                guest("echo 'echo P9-HELD $held' >>/tmp/probe.rc")
                guest("echo 'if(~ $held 1){ echo kill >/proc/$2/ctl; "
                      "echo P9-KILLED }' >>/tmp/probe.rc")
                guest("cat /tmp/probe.rc")
                guest("rc /tmp/probe.rc $kc $kpid $delay")
                guest("sleep 2")
                guest("echo P9-PROBE-AFTER `{cat /tmp/probe.out >[2=1]}")
                guest("mkdir /tmp/mafter")
                guest("srv tcp!10.0.2.15!2569 pafter")
                guest("mount /srv/pafter /tmp/mafter >/tmp/mafter.log >[2=1] & "
                      "echo $apid >/tmp/mafter.pid")
                guest("sleep 3")
                guest("cat /tmp/mafter/clone >/tmp/after.clone >[2=1] & "
                      "echo P9-CLONING")
                guest("sleep 3")
                guest("echo P9-AFTERCLONE `{cat /tmp/after.clone >[2=1]}")
                guest("ac=0; ac=`{cat /tmp/after.clone >[2=1]}; "
                      "echo P9-AC $ac")
                guest("echo auth alice >/tmp/mafter/$ac/ctl; "
                      "echo P9-AUTHDONE", timeout=30)
                guest("/tmp/mail-respond respond alice $n $e "
                      "/tmp/mafter/$ac/challenge.tab /tmp/resp-after.tab; "
                      "echo P9-RESPDONE", timeout=30)
                guest("cat /tmp/resp-after.tab "
                      ">/tmp/mafter/$ac/response.tab", timeout=30)
                guest("cat /tmp/proxy.log")
                guest("echo P9-RECLAIMED `{awk '/reclaimed/ {if($3>m)m=$3} "
                      "END{print m+0}' /tmp/proxy.log}")
                guest("echo P9-AFTERSTATUS `{cat /tmp/mafter/$ac/view/status}",
                      timeout=30)
                # 9pmux srv: one command to pin the tunnel and post it for a
                # local mount.
                guest("mkdir /tmp/mhelper")
                guest("/tmp/9pmux srv tcp!10.0.2.15!2568 /tmp/9p.cert "
                      "helpertls; echo P9-HELPER $status", timeout=45)
                guest("mount /srv/helpertls /tmp/mhelper; echo P9-HELPERMOUNT "
                      "$status", timeout=45)
                guest("hc=0; hc=`{cat /tmp/mhelper/clone}; "
                      "echo P9-HELPERCLONE $hc")
                guest("echo auth alice >/tmp/mhelper/$hc/ctl", timeout=30)
                guest("/tmp/mail-respond respond alice $n $e "
                      "/tmp/mhelper/$hc/challenge.tab /tmp/resp-helper.tab; "
                      "echo P9-HELPERRESP", timeout=30)
                guest("cat /tmp/resp-helper.tab "
                      ">/tmp/mhelper/$hc/response.tab", timeout=30)
                guest("echo P9-HELPERSTATUS `{cat /tmp/mhelper/$hc/view/status}",
                      timeout=30)

                # The wire: put a byte relay on each leg of one mount and dump
                # what crosses it.  The TLS leg must start with a handshake
                # record and carry no 9P names; the plaintext leg in front of
                # the forward must carry them, which proves the grep works.
                guest("/tmp/p9tap tcp!10.0.2.15!2571 tcp!10.0.2.15!2568 "
                      "/tmp/tap-tls.bin >/tmp/tap-tls.log >[2=1] & "
                      "echo $apid >/tmp/tap-tls.pid")
                guest("sleep 1")
                guest("/tmp/9pmux forward tcp!10.0.2.15!2571 /tmp/9p.cert "
                      "tcp!10.0.2.15!2572 >/tmp/tapfwd.log >[2=1] & "
                      "echo $apid >/tmp/tapfwd.pid")
                guest("sleep 1")
                guest("/tmp/p9tap tcp!10.0.2.15!2573 tcp!10.0.2.15!2572 "
                      "/tmp/tap-plain.bin >/tmp/tap-plain.log >[2=1] & "
                      "echo $apid >/tmp/tap-plain.pid")
                guest("sleep 1")
                guest("mkdir /tmp/mtap")
                guest("srv tcp!10.0.2.15!2573 ptap")
                guest("mount /srv/ptap /tmp/mtap; echo P9-TAPMOUNT $status",
                      timeout=45)
                guest("tc=0; tc=`{cat /tmp/mtap/clone}; "
                      "echo P9-TAPCLONE $tc", timeout=30)
                guest("echo auth alice >/tmp/mtap/$tc/ctl", timeout=30)
                guest("/tmp/mail-respond respond alice $n $e "
                      "/tmp/mtap/$tc/challenge.tab /tmp/resp-tap.tab",
                      timeout=30)
                guest("cat /tmp/resp-tap.tab >/tmp/mtap/$tc/response.tab",
                      timeout=30)
                guest("echo P9-TAPSTATUS `{cat /tmp/mtap/$tc/view/status}",
                      timeout=30)
                guest("echo P9-TLSHEAD `{xd -1x /tmp/tap-tls.bin | "
                      "sed -n '1p'}")
                guest("echo P9-TLSSIZE `{wc -c < /tmp/tap-tls.bin}")
                guest("echo P9-TLSCLONE `{grep -c clone /tmp/tap-tls.bin}")
                guest("echo P9-TLSAUTH `{grep -c challenge "
                      "/tmp/tap-tls.bin}")
                guest("echo P9-TAPPCLONE `{grep -c clone "
                      "/tmp/tap-plain.bin}")
                guest("cat /tmp/tap-tls.log")
                guest("cat /tmp/tap-plain.log")

                for command in (
                    "unmount /tmp/m1 >[2=1]", "unmount /tmp/m2 >[2=1]",
                    "unmount /tmp/mbad >[2=1]", "unmount /tmp/mplain >[2=1]",
                    "unmount /tmp/mkill >[2=1]", "unmount /tmp/mafter >[2=1]",
                    "unmount /tmp/mhelper >[2=1]", "unmount /tmp/mtap >[2=1]",
                    "kill `{cat /tmp/tapfwd.pid} >[2=1]",
                    "kill `{cat /tmp/tap-tls.pid} >[2=1]",
                    "kill `{cat /tmp/tap-plain.pid} >[2=1]",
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
                if not has_line("P9-MANYA 31"):
                    failures.append(
                        "the first batch of concurrent mounts lost sessions")
                if not has_line("P9-MANY 62 62"):
                    failures.append(
                        "not every one of 62 concurrent mounts got a session")
                if not has_line("P9-MANYIDS 62"):
                    failures.append(
                        "concurrent mounts shared a 9P session")
                if not has_line("P9-MANY2A 31"):
                    failures.append(
                        "the second pass lost sessions in its first batch")
                if not has_line("P9-MANY2 62 62"):
                    failures.append(
                        "a second pass over 62 live mounts lost sessions")
                if not has_line("P9-MANY2IDS 62"):
                    failures.append(
                        "62 live mounts shared a 9P session")
                if not has_line("P9-CLOSED2"):
                    failures.append("closing the sessions failed")
                if re.search(r"(?m)^P9-KILLCID (\d+)\r?$",
                             transcript) is None:
                    failures.append("the kill case got no 9P session")
                if re.search(r"(?m)^P9-KILLID (\d+)\r?$",
                             transcript) is None:
                    failures.append("the kill case logged no client slot")
                else:
                    kidslot = int(re.search(
                        r"(?m)^P9-KILLID (\d+)\r?$", transcript).group(1))
                    if kidslot > 64:
                        failures.append(
                            "the connection slot was not recycled: killed "
                            "client got slot %d after 62 mounts closed"
                            % kidslot)
                if not re.search(r"(?m)^P9-RECLAIMED (\d+)\r?$",
                                 transcript):
                    failures.append(
                        "the proxy did not report reclaiming the dead "
                        "client's fids")
                elif int(re.search(r"(?m)^P9-RECLAIMED (\d+)\r?$",
                                   transcript).group(1)) < 1:
                    failures.append(
                        "the proxy reclaimed no fids from the dead client")
                if re.search(r"(?m)^P9-HELPERCLONE (\d+)\r?$",
                             transcript) is None:
                    failures.append("9pmux mount opened no session")
                if not has_line("P9-HELPERSTATUS locked"):
                    failures.append("9pmux mount did not carry the session")
                if re.search(r"(?m)^P9-TAPSTATUS \S+\r?$", transcript) is None:
                    failures.append("the tapped mount carried no session")
                head = re.search(r"(?m)^P9-TLSHEAD 0000000 16\b", transcript)
                if head is None:
                    failures.append(
                        "the TLS leg did not start with a handshake record")
                size = re.search(r"(?m)^P9-TLSSIZE (\d+)\r?$", transcript)
                if size is None or int(size.group(1)) < 1000:
                    failures.append("the TLS leg was not captured")
                if not has_line("P9-TLSCLONE 0"):
                    failures.append("a 9P name appeared in clear on the TLS leg")
                if not has_line("P9-TLSAUTH 0"):
                    failures.append(
                        "an auth name appeared in clear on the TLS leg")
                plain = re.search(r"(?m)^P9-TAPPCLONE (\d+)\r?$", transcript)
                if plain is None or int(plain.group(1)) < 1:
                    failures.append(
                        "the plaintext leg did not show the 9P name, so the "
                        "clear-text check proves nothing")
                if not has_line("P9-HELD 1"):
                    failures.append(
                        "the kill case never caught a request in flight")
                if not has_line("P9-KILLED"):
                    failures.append("the kill case never killed its client")
                if re.search(r"(?m)^P9-PROBE-AFTER \d+\r?$",
                             transcript) is None:
                    failures.append(
                        "a client waiting behind the killed one never got "
                        "the turn")
                if re.search(r"(?m)^P9-AFTERCLONE (\d+)\r?$",
                             transcript) is None:
                    failures.append(
                        "a killed client kept the turn: the next mount "
                        "got no session")
                if re.search(r"(?m)^P9-AFTERSTATUS \S+\r?$",
                             transcript) is None:
                    failures.append(
                        "the mount after a killed client could not use the "
                        "session")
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
