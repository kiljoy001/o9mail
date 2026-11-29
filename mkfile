</$objtype/mkfile

BIN=/usr/$user/bin/$objtype

TARG=\
	smtpd\
	smtpout\
	mailq\
	mailfs\
	o9dkim\
	o9admin\
	o9mail\
	enroll\
	respond\
	upas-sync\
	o9report\
	o9backup\
	o9passwd\

all:V: $TARG

smtpd: smtpd.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

smtpout: smtpout.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

mailq: mailq.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

mailfs: mailfs.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

o9dkim: o9dkim.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libndb.a

o9admin: o9admin.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libdraw.a /amd64/lib/libmemdraw.a /amd64/lib/libmemlayer.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

o9mail: o9mail.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libdraw.a /amd64/lib/libmemdraw.a /amd64/lib/libmemlayer.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

enroll: enroll.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

respond: respond.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

upas-sync: upas-sync.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

o9report: o9report.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

o9backup: o9backup.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a

o9passwd: o9passwd.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a

test_sec: test_sec.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_vault_chunk: test_vault_chunk.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_seal2: test_seal2.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_from: test_from.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_spf: test_spf.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_dkim_canon: test_dkim_canon.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_dmarc: test_dmarc.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_mailfs_meta: test_mailfs_meta.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

test_mailfs_recover: test_mailfs_recover.$O
	$LD -o $target $prereq /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

tests:V: test_sec test_vault_chunk test_seal2 test_from test_mailfs_meta test_mailfs_recover

live-tests:V: test_spf test_dkim_canon test_dmarc

install:V: all
	cp $TARG $BIN/

clean:V:
	rm -f *.[$OS] $TARG
