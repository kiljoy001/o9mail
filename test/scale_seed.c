/*
 * Seed and benchmark a mailfs mailbox.
 *
 * init  store user pass count keyout sampleout
 * add   store user pass start end keyin sampleout
 * bench mnt stage samplefile mailfs-pid fullwalk
 *
 * init/add write valid Vault-sealed messages and dedup buckets directly, so a
 * 50k-message scale run does not need 50k individual 9P commits.  bench runs
 * 20 timed iterations of each live operation from inside the VM.
 */
#include <u.h>
#include <libc.h>
#include <auth.h>
#include <mp.h>
#include <libsec.h>
#include <thread.h>
#include <o9.h>

int mainstacksize = 1024*1024;

typedef struct Sample Sample;
struct Sample {
	char mid[33];
	char source[96];
	long num;
};

static int
makedir(char *path)
{
	Dir *d;
	int fd;

	d = dirstat(path);
	if(d != nil){
		if((d->mode & DMDIR) && (d->mode & 077) == 0){
			free(d);
			return 0;
		}
		free(d);
		return -1;
	}
	fd = create(path, OREAD, DMDIR|0700);
	if(fd >= 0)
		close(fd);
	d = dirstat(path);
	if(d == nil)
		return -1;
	free(d);
	return 0;
}

static int
writefile0600(char *path, void *data, long n)
{
	int fd;

	fd = create(path, OWRITE|OTRUNC, 0600);
	if(fd < 0)
		return -1;
	if(write(fd, data, n) != n){
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int
appendfile(char *path, void *data, long n)
{
	int fd;

	fd = open(path, OWRITE);
	if(fd < 0)
		fd = create(path, OWRITE|OEXCL, 0600);
	if(fd < 0)
		return -1;
	seek(fd, 0, 2);
	if(write(fd, data, n) != n){
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int
appendline(char *path, char *line)
{
	int fd;
	vlong off;

	fd = open(path, OWRITE);
	if(fd < 0){
		fd = create(path, OWRITE|OEXCL, 0600);
		if(fd < 0)
			return -1;
		if(write(fd, "O9DEDUP1\n", 9) != 9){
			close(fd);
			return -1;
		}
	}
	off = seek(fd, 0, 2);
	if(off == 0){
		if(write(fd, "O9DEDUP1\n", 9) != 9){
			close(fd);
			return -1;
		}
	}
	if(write(fd, line, strlen(line)) != strlen(line)){
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int
unhex(char *h, uchar *out, int n)
{
	int i, hi, lo;

	for(i = 0; i < n; i++){
		hi = h[2*i];
		lo = h[2*i+1];
		hi = hi >= '0' && hi <= '9' ? hi - '0' :
			hi >= 'a' && hi <= 'f' ? hi - 'a' + 10 :
			hi >= 'A' && hi <= 'F' ? hi - 'A' + 10 : -1;
		lo = lo >= '0' && lo <= '9' ? lo - '0' :
			lo >= 'a' && lo <= 'f' ? lo - 'a' + 10 :
			lo >= 'A' && lo <= 'F' ? lo - 'A' + 10 : -1;
		if(hi < 0 || lo < 0)
			return -1;
		out[i] = (hi << 4) | lo;
	}
	return 0;
}

static void
hexline(char *out, uchar *digest, int n)
{
	static char *hexd = "0123456789abcdef";
	int i;

	for(i = 0; i < n; i++){
		out[2*i] = hexd[(digest[i] >> 4) & 0xf];
		out[2*i+1] = hexd[digest[i] & 0xf];
	}
	out[2*n] = 0;
}

static char*
readall(char *path, long *lenp)
{
	int fd;
	long n, cap, r;
	char *buf, *nb;

	*lenp = 0;
	fd = open(path, OREAD);
	if(fd < 0)
		return nil;
	cap = 8192;
	n = 0;
	buf = malloc(cap + 1);
	if(buf == nil){
		close(fd);
		return nil;
	}
	for(;;){
		if(n == cap){
			cap *= 2;
			nb = realloc(buf, cap + 1);
			if(nb == nil){
				free(buf);
				close(fd);
				return nil;
			}
			buf = nb;
		}
		r = read(fd, buf + n, cap - n);
		if(r < 0){
			free(buf);
			close(fd);
			return nil;
		}
		if(r == 0)
			break;
		n += r;
	}
	close(fd);
	buf[n] = 0;
	*lenp = n;
	return buf;
}

static int
writeall(char *path, char *data, long n)
{
	int fd;

	fd = open(path, OWRITE|OTRUNC);
	if(fd < 0)
		return -1;
	if(write(fd, data, n) != n){
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static long
memkb(char *pid)
{
	char path[128], *buf, *f[16];
	long len;
	int nf;

	snprint(path, sizeof path, "/proc/%s/status", pid);
	buf = readall(path, &len);
	if(buf == nil)
		return -1;
	nf = tokenize(buf, f, nelem(f));
	free(buf);
	if(nf < 10)
		return -1;
	return atol(f[9]);
}

static int
readkey(char *path, char *key)
{
	long n;
	char *buf;

	buf = readall(path, &n);
	if(buf == nil || n < 64){
		if(buf != nil) free(buf);
		return -1;
	}
	memmove(key, buf, 64);
	key[64] = 0;
	free(buf);
	return 0;
}

static int
readquota(char *userdir, vlong *used)
{
	char path[1200], *buf;
	long n;

	snprint(path, sizeof path, "%s/quota.used", userdir);
	buf = readall(path, &n);
	if(buf == nil)
		return -1;
	*used = atoll(buf);
	free(buf);
	return 0;
}

static int
writequota(char *userdir, vlong used)
{
	char path[1200], buf[64];
	int n;

	snprint(path, sizeof path, "%s/quota.used", userdir);
	n = snprint(buf, sizeof buf, "%lld\n", used);
	return writefile0600(path, buf, n);
}

static int
seedmessages(char *store, char *user, char *pass, long start, long end,
             char *keyfile, char *sampleout, int init)
{
	char userdir[512], path[1200], adir[1200], bpath[1200];
	char source[128], raw[256], env[1024], mid[33], salt[33];
	char line[256], tag[65], hdr[128];
	char metaplain[512], blob[8+24+16+512], mpath[1300], fpath[1300];
	char cpath[1300], cbuf[256], *cp;
	uchar mkey[32], nonce[24], mac[16];
	long prevtotal, prevunread, batchread, batch;
	char *storep, *userp, *passp, *saltp, *keyp, *midp, *sealp;
	O9String *passs, *saltstr, *vslug, *check, *key, *rnd, *sealed, *envs;
	O9Vault *v;
	uchar keybin[32], digest[32], *bin;
	long i, span, step, si, n;
	vlong total, oldtotal;
	int envlen, ns, nsr, slen, binlen;

	storep = store;
	userp = user;
	passp = pass;
	snprint(userdir, sizeof userdir, "%s/%s", storep, userp);
	if(makedir(storep) < 0 || makedir(userdir) < 0)
		return -1;
	snprint(path, sizeof path, "%s/dedup", userdir);
	if(makedir(path) < 0)
		return -1;
	snprint(path, sizeof path, "%s/flags", userdir);
	if(makedir(path) < 0)
		return -1;

	total = 0;
	oldtotal = 0;
	if(!init){
		if(readquota(userdir, &oldtotal) < 0)
			return -1;
		total = oldtotal;
	}
	if(init){
		rnd = o9_keygen();
		if(rnd == nil || o9_string_len(rnd) != 64)
			return -1;
		snprint(salt, sizeof salt, "%.32s", o9_string_data(rnd));
		o9_string_release(rnd);
		snprint(path, sizeof path, "%s/salt", userdir);
		if(writefile0600(path, salt, 32) < 0)
			return -1;
	} else {
		long sn;
		char *sb;
		char sf[1200];
		snprint(sf, sizeof sf, "%s/salt", userdir);
		sb = readall(sf, &sn);
		if(sb == nil || sn < 32)
			return -1;
		memmove(salt, sb, 32);
		salt[32] = 0;
		free(sb);
	}

	passs = o9_string_from_c(passp);
	saltstr = o9_string_from_c(salt);
	v = o9_vault_new_pass(passs, saltstr);
	o9_string_release(passs);
	o9_string_release(saltstr);
	if(v == nil)
		return -1;

	if(init){
		vslug = o9_string_from_c("o9mail-v1");
		check = o9_vault_seal(v, vslug);
		o9_string_release(vslug);
		if(check == nil)
			return -1;
		snprint(path, sizeof path, "%s/check.enc", userdir);
		if(writefile0600(path, o9_string_data(check), o9_string_len(check)) < 0)
			return -1;
		key = o9_keygen();
		if(key == nil || o9_string_len(key) != 64)
			return -1;
		keyp = o9_string_data(key);
		if(unhex(keyp, keybin, 32) < 0)
			return -1;
		sealed = o9_vault_seal(v, key);
		if(sealed == nil)
			return -1;
		sealp = o9_string_data(sealed);
		binlen = strlen(sealp) / 2;
		bin = malloc(binlen);
		if(bin == nil || unhex(sealp, bin, binlen) < 0)
			return -1;
		n = snprint(hdr, sizeof hdr, "O9VAULT3\n64\n64 %d\n", binlen);
		snprint(path, sizeof path, "%s/dedup.key.enc", userdir);
		if(writefile0600(path, hdr, n) < 0)
			return -1;
		{
			int fd = open(path, OWRITE);
			if(fd < 0 || seek(fd, 0, 2) < 0 ||
			   write(fd, bin, binlen) != binlen){
				if(fd >= 0) close(fd);
				return -1;
			}
			close(fd);
		}
		free(bin);
		o9_string_release(sealed);
		if(writefile0600(keyfile, keyp, 64) < 0)
			return -1;
	} else {
		char keybuf[65];
		if(readkey(keyfile, keybuf) < 0)
			return -1;
		if(unhex(keybuf, keybin, 32) < 0)
			return -1;
		key = nil;
	}

	prevtotal = 0;
	prevunread = 0;
	batchread = 0;
	batch = end - start + 1;
	if(!init){
		snprint(cpath, sizeof cpath, "%s/counts.tab", userdir);
		{
			int cfd = open(cpath, OREAD);
			if(cfd >= 0){
				long r = read(cfd, cbuf, sizeof cbuf - 1);
				close(cfd);
				if(r > 0){
					cbuf[r] = 0;
					cp = strstr(cbuf, "Inbox ");
					if(cp != nil){
						prevtotal = atol(cp + 6);
						cp = strchr(cp + 6, ' ');
						prevunread = cp != nil ? atol(cp + 1) : prevtotal;
					}
				}
			}
		}
	}
	if(init)
		writefile0600(sampleout, "", 0);
	span = end - start;
	if(span < 0)
		span = 0;
	step = span / 29;
	if(step < 1)
		step = 1;
	si = 0;
	for(i = start; i <= end; i++){
		rnd = o9_keygen();
		if(rnd == nil || o9_string_len(rnd) != 64)
			return -1;
		snprint(mid, sizeof mid, "%.32s", o9_string_data(rnd));
		o9_string_release(rnd);

		snprint(source, sizeof source, "scale-src-%ld", i);
		snprint(raw, sizeof raw, "Subject: scale-msg-%ld\n", i);
		ns = strlen(source);
		nsr = strlen(raw);
		envlen = 10 + ns + nsr;
		memmove(env, "O9MAIL2\n", 8);
		env[8] = (ns >> 8) & 0xff;
		env[9] = ns & 0xff;
		memmove(env + 10, source, ns);
		memmove(env + 10 + ns, raw, nsr);
		envs = o9_string_new(env, envlen);
		if(envs == nil)
			return -1;
		sealed = o9_vault_seal(v, envs);
		o9_string_release(envs);
		if(sealed == nil)
			return -1;
		sealp = o9_string_data(sealed);
		slen = o9_string_len(sealed);
		total += slen;

		snprint(adir, sizeof adir, "%s/%.2s", userdir, mid);
		if(makedir(adir) < 0)
			return -1;
		snprint(adir, sizeof adir, "%s/%.2s/%.2s", userdir, mid, mid + 2);
		if(makedir(adir) < 0)
			return -1;
		snprint(path, sizeof path, "%s/%.2s/%.2s/%s.enc",
			userdir, mid, mid + 2, mid);
		if(writefile0600(path, sealp, slen) < 0)
			return -1;
		o9_string_release(sealed);

		/* A sealed sidecar, the flag a read message would leave and the
		 * counts a commit would keep: page.tab then reads the same meta
		 * path a real mailbox has. */
		snprint(metaplain, sizeof metaplain,
			"scale-src-%ld\talice@example.test\tSubject: scale-msg-%ld\t"
			"Thu, 1 Jan 2026 00:00:00 +0000\t%d\tInbox\n",
			i, i, nsr);
		{
			extern void crypto_aead_lock(uchar*, uchar*, const uchar*,
				const uchar*, const uchar*, ulong, const uchar*,
				ulong);
			for(n = 0; n < 24; n++){
				nonce[n] = 0;
			}
			/* The mid is 32 hex digits: 16 nonce bytes plus zeros. */
			if(unhex(mid, nonce, 16) < 0)
				return -1;
			hmac_sha2_256(keybin, 32, (uchar*)"o9meta", 6, mkey, nil);
			memmove(blob, "O9META1\n", 8);
			memmove(blob + 8, nonce, 24);
			crypto_aead_lock((uchar*)(blob + 8 + 24 + 16), mac, mkey,
				nonce, nil, 0, (uchar*)metaplain, strlen(metaplain));
			memmove(blob + 8 + 24, mac, 16);
			snprint(mpath, sizeof mpath, "%s/%.2s/%.2s/%s.meta",
				userdir, mid, mid + 2, mid);
			if(writefile0600(mpath, blob,
			   8 + 24 + 16 + strlen(metaplain)) < 0)
				return -1;
		}
		if(i % 10 == 0){
			snprint(fpath, sizeof fpath, "%s/flags/%.2s", userdir, mid);
			if(makedir(fpath) < 0)
				return -1;
			snprint(fpath, sizeof fpath, "%s/flags/%.2s/%.2s",
				userdir, mid, mid + 2);
			if(makedir(fpath) < 0)
				return -1;
			snprint(fpath, sizeof fpath, "%s/flags/%.2s/%.2s/%s.flag",
				userdir, mid, mid + 2, mid);
			if(writefile0600(fpath, "1\n", 2) < 0)
				return -1;
			batchread++;
		}

		hmac_sha2_256((uchar*)source, strlen(source), keybin, 32, digest, nil);
		hexline(tag, digest, 32);
		snprint(adir, sizeof adir, "%s/dedup/%.2s", userdir, tag);
		if(makedir(adir) < 0)
			return -1;
		snprint(bpath, sizeof bpath, "%s/dedup/%.2s/%.2s.idx",
			userdir, tag, tag + 2);
		snprint(line, sizeof line, "%s %s\n", tag, mid);
		if(appendline(bpath, line) < 0)
			return -1;

		if(i == start + si * step && si < 30){
			snprint(line, sizeof line, "%s %s %ld\n", mid, source, i);
			if(appendfile(sampleout, line, strlen(line)) < 0)
				return -1;
			si++;
		}
		if((i - start) % 5000 == 0)
			print("scale-seed: %ld/%ld\n", i, end);
	}
	snprint(cpath, sizeof cpath, "%s/counts.tab", userdir);
	snprint(cbuf, sizeof cbuf,
		"Inbox %ld %ld\nSent 0 0\nDrafts 0 0\nTrash 0 0\nArchive 0 0\n",
		prevtotal + batch, prevunread + batchread);
	if(writefile0600(cpath, cbuf, strlen(cbuf)) < 0)
		return -1;
	if(writequota(userdir, total) < 0)
		return -1;
	if(init){
		snprint(path, sizeof path, "%s/dedup/ready", userdir);
		if(writefile0600(path, "O9DEDUP1\n", 9) < 0)
			return -1;
	}
	o9_vault_close(v);
	if(init)
		o9_string_release(key);
	print("scale-seed: messages=%ld bytes=%lld\n", end - start + 1, total);
	return 0;
}

/* ---------- benchmark ---------- */

static int
cmplong(const void *a, const void *b)
{
	vlong x = *(vlong*)a, y = *(vlong*)b;
	return x < y ? -1 : x > y ? 1 : 0;
}

static double
median(vlong *v, int n)
{
	vlong c[32];
	int i;

	for(i = 0; i < n; i++)
		c[i] = v[i];
	qsort(c, n, sizeof c[0], cmplong);
	if(n & 1)
		return c[n/2] / 1000000.0;
	return (c[n/2 - 1] + c[n/2]) / 2000000.0;
}

static double
mean(vlong *v, int n)
{
	vlong s = 0;
	int i;

	for(i = 0; i < n; i++)
		s += v[i];
	return (double)s / n / 1000000.0;
}

static int
parsequota(char *buf, long *used, long *limit)
{
	char *f[4];
	int nf;

	nf = tokenize(buf, f, nelem(f));
	if(nf < 2)
		return -1;
	*used = atol(f[0]);
	*limit = atol(f[1]);
	return 0;
}

static int
read_samples(char *path, Sample *s, int max)
{
	char *buf, *p, *q;
	long n;
	int ns;

	buf = readall(path, &n);
	if(buf == nil)
		return -1;
	ns = 0;
	p = buf;
	while(p != nil && *p != 0 && ns < max){
		q = strchr(p, '\n');
		if(q != nil)
			*q++ = 0;
		{
			char *f[4];
			if(tokenize(p, f, nelem(f)) >= 3){
				snprint(s[ns].mid, sizeof s[ns].mid, "%s", f[0]);
				snprint(s[ns].source, sizeof s[ns].source, "%s", f[1]);
				s[ns].num = atol(f[2]);
				ns++;
			}
		}
		p = q;
	}
	free(buf);
	return ns;
}

static int
parse_ids(char *text, char ids[][33], int max)
{
	char *p = text;
	int n = 0;

	while(p != nil && *p != 0 && n < max){
		if(strncmp(p, "id=", 3) == 0){
			if(strlen(p + 3) >= 32){
				memmove(ids[n], p + 3, 32);
				ids[n][32] = 0;
				n++;
			}
		}
		p = strchr(p, '\n');
		if(p != nil) p++;
	}
	return n;
}

static int
parse_all_ids(char *text, char **outp)
{
	char *p;
	int n = 0;

	p = text;
	while((p = strstr(p, "\nid=")) != nil){
		n++;
		p += 4;
	}
	if(strncmp(text, "id=", 3) == 0)
		n++;
	*outp = malloc(n * 33 + 1);
	if(*outp == nil)
		return 0;
	n = 0;
	p = text;
	while(*p != 0){
		if(strncmp(p, "id=", 3) == 0 && strlen(p + 3) >= 32){
			memmove(*outp + n * 33, p + 3, 32);
			(*outp)[n * 33 + 32] = 0;
			n++;
		}
		p = strchr(p, '\n');
		if(p != nil) p++;
	}
	return n;
}

static int
ishex32(char *s)
{
	int i;

	for(i = 0; i < 32; i++)
		if(!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
			return 0;
	return s[32] == 0;
}

static int
bench(char *mnt, char *stage, char *samplefile, char *pidstr, int fullwalk)
{
	char path[1200], cmd[256], *buf, *next;
	char ids[1001][33], cursor[33], last[33], pcursor[20][33];
	char *allids = nil;
	int nall = 0;
	Sample s[256];
	long len, used, limit, prevused;
	int ns, i, k, ok, nids, fullcount;
	int pages, lastpage, shortpage, badorder, capped;
	vlong t0, tw, tabms, nextms, d[5][20];
	double med[5], avg[5];
	int okc[5];
	long before, after;

	ns = read_samples(samplefile, s, nelem(s));
	if(ns < 10)
		return -1;
	before = memkb(pidstr);
	for(i = 0; i < 5; i++) okc[i] = 0;
	for(i = 0; i < 20; i++){
		if(i == 0)
			strcpy(pcursor[i], "-");
		else
			snprint(pcursor[i], sizeof pcursor[i], "%s", s[i % ns].mid);
	}
	snprint(path, sizeof path, "%s/0/view/quota", mnt);
	if(readall(path, &len) == nil)
		return -1;

	print("scale-op quota\n");
	for(i = 0; i < 20; i++){
		t0 = nsec();
		buf = readall(path, &len);
		ok = buf != nil && parsequota(buf, &used, &limit) == 0 &&
			used > 0 && limit == 1073741824;
		if(buf != nil) free(buf);
		d[0][i] = nsec() - t0;
		if(ok) okc[0]++;
	}

	print("scale-op page50\n");
	for(i = 0; i < 20; i++){
		snprint(cursor, sizeof cursor, "%s", pcursor[i]);
		t0 = nsec();
		snprint(path, sizeof path, "%s/0/view/inbox/page.ctl", mnt);
		snprint(cmd, sizeof cmd, "after %s 50\n", cursor);
		ok = writeall(path, cmd, strlen(cmd)) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/page.tab", mnt);
		buf = readall(path, &len);
		if(buf == nil) ok = 0;
		nids = ok ? parse_ids(buf, ids, 1000) : -1;
		if(buf != nil) free(buf);
		if(nids <= 0) ok = 0;
		for(k = 0; ok && k < nids; k++){
			if(!ishex32(ids[k])) ok = 0;
			if(k > 0 && strcmp(ids[k-1], ids[k]) >= 0) ok = 0;
			if(strcmp(cursor, "-") != 0 && strcmp(ids[k], cursor) <= 0) ok = 0;
		}
		snprint(path, sizeof path, "%s/0/view/inbox/page.next", mnt);
		buf = readall(path, &len);
		if(buf == nil) ok = 0;
		else {
			while(len > 0 && (buf[len-1] == '\n' || buf[len-1] == '\r' || buf[len-1] == ' '))
				buf[--len] = 0;
			if(nids == 50){
				if(strcmp(buf, ids[49]) != 0) ok = 0;
			} else if(len != 0){
				ok = 0;
			}
			free(buf);
		}
		d[1][i] = nsec() - t0;
		if(ok) okc[1]++;
	}
	if(allids != nil){
		free(allids);
		allids = nil;
	}

	print("scale-op select\n");
	for(i = 0; i < 20; i++){
		k = i * (ns - 1) / 19;
		t0 = nsec();
		snprint(path, sizeof path, "%s/0/view/inbox/select", mnt);
		ok = writeall(path, s[k].mid, 32) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/message", mnt);
		buf = readall(path, &len);
		if(buf == nil) ok = 0;
		else {
			snprint(cmd, sizeof cmd, "Subject: scale-msg-%ld", s[k].num);
			if(strstr(buf, cmd) == nil) ok = 0;
			free(buf);
		}
		d[2][i] = nsec() - t0;
		if(ok) okc[2]++;
	}

	print("scale-op dedup\n");
	for(i = 0; i < 20; i++){
		k = i * (ns - 1) / 19;
		t0 = nsec();
		snprint(path, sizeof path, "%s/0/view/inbox/append", mnt);
		snprint(cmd, sizeof cmd, "Subject: scale-dup-%s-%d\n", stage, i);
		ok = writeall(path, cmd, strlen(cmd)) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/source", mnt);
		if(ok) ok = writeall(path, s[k].source, strlen(s[k].source)) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/commit", mnt);
		if(ok) ok = writeall(path, "save", 4) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/last", mnt);
		buf = readall(path, &len);
		if(buf == nil || strstr(buf, "duplicate ") == nil ||
		   strstr(buf, s[k].mid) == nil) ok = 0;
		if(buf != nil) free(buf);
		d[3][i] = nsec() - t0;
		if(ok) okc[3]++;
	}

	snprint(path, sizeof path, "%s/0/view/quota", mnt);
	buf = readall(path, &len);
	if(buf != nil){
		parsequota(buf, &prevused, &limit);
		free(buf);
	} else prevused = 0;
	print("scale-op deliver\n");
	for(i = 0; i < 20; i++){
		t0 = nsec();
		snprint(path, sizeof path, "%s/0/view/inbox/append", mnt);
		snprint(cmd, sizeof cmd, "Subject: scale-live-%s-%d\n", stage, i);
		ok = writeall(path, cmd, strlen(cmd)) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/source", mnt);
		snprint(cmd, sizeof cmd, "scale-live-%s-%d", stage, i);
		if(ok) ok = writeall(path, cmd, strlen(cmd)) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/commit", mnt);
		if(ok) ok = writeall(path, "save", 4) == 0;
		snprint(path, sizeof path, "%s/0/view/inbox/last", mnt);
		buf = readall(path, &len);
		if(buf == nil || strstr(buf, "stored ") == nil) ok = 0;
		if(buf != nil) free(buf);
		d[4][i] = nsec() - t0;
		if(ok) okc[4]++;
	}
	snprint(path, sizeof path, "%s/0/view/quota", mnt);
	buf = readall(path, &len);
	if(buf != nil){
		parsequota(buf, &used, &limit);
		free(buf);
		if(used <= prevused) okc[4] = -1;
	} else okc[4] = -1;

	for(i = 0; i < 5; i++){
		med[i] = median(d[i], 20);
		avg[i] = mean(d[i], 20);
	}
	after = memkb(pidstr);
	print("SCALE-BENCH stage=%s deliver_med_ms=%.2f dedup_med_ms=%.2f "
		"select_read_med_ms=%.2f page50_med_ms=%.2f quota_med_ms=%.2f "
		"deliver_mean_ms=%.2f dedup_mean_ms=%.2f select_read_mean_ms=%.2f "
		"page50_mean_ms=%.2f quota_mean_ms=%.2f "
		"ok_deliver=%d ok_dedup=%d ok_select_read=%d ok_page50=%d ok_quota=%d "
		"mem_before_kb=%ld mem_after_kb=%ld\n",
		stage, med[4], med[3], med[2], med[1], med[0],
		avg[4], avg[3], avg[2], avg[1], avg[0],
		okc[4], okc[3], okc[2], okc[1], okc[0],
		before, after);

	if(fullwalk){
		/* Visit every message once, fifty rows to a page, and check that
		 * every page but the last is exactly full.  Timings are split so a
		 * slow run says whether the listing or the cursor read is at fault. */
		fullcount = 0;
		pages = 0;
		lastpage = 0;
		shortpage = 0;
		badorder = 0;
		capped = 0;
		tabms = 0;
		nextms = 0;
		strcpy(cursor, "-");
		last[0] = 0;
		tw = nsec();
		for(;;){
			snprint(path, sizeof path, "%s/0/view/inbox/page.ctl", mnt);
			snprint(cmd, sizeof cmd, "after %s 50\n", cursor);
			t0 = nsec();
			if(writeall(path, cmd, strlen(cmd)) < 0) break;
			snprint(path, sizeof path, "%s/0/view/inbox/page.tab", mnt);
			buf = readall(path, &len);
			tabms += nsec() - t0;
			if(buf == nil) break;
			nids = parse_ids(buf, ids, 1000);
			free(buf);
			if(nids <= 0) break;
			for(i = 0; i < nids; i++){
				if(!ishex32(ids[i])){
					badorder++;
					break;
				}
				if(fullcount > 0 && strcmp(last, ids[i]) >= 0){
					badorder++;
					break;
				}
				snprint(last, sizeof last, "%s", ids[i]);
				fullcount++;
			}
			t0 = nsec();
			snprint(path, sizeof path, "%s/0/view/inbox/page.next", mnt);
			buf = readall(path, &len);
			nextms += nsec() - t0;
			if(buf == nil) break;
			while(len > 0 && (buf[len-1] == '\n' || buf[len-1] == '\r' || buf[len-1] == ' '))
				buf[--len] = 0;
			pages++;
			lastpage = nids;
			if(len > 0 && nids != 50)
				shortpage++;
			if(len == 0){
				free(buf);
				break;
			}
			if(pages % 1000 == 0)
				print("scale-fullwalk-progress pages=%d rows=%d ms=%.0f\n",
					pages, fullcount, (nsec() - tw) / 1000000.0);
			if(pages >= 200000){
				capped = 1;
				free(buf);
				break;
			}
			snprint(cursor, sizeof cursor, "%s", buf);
			free(buf);
		}
		print("scale-fullwalk-count stage=%s count=%d pages=%d last=%d "
		      "short=%d order=%d cap=%d tab_ms=%.0f next_ms=%.0f ms=%.0f\n",
			stage, fullcount, pages, lastpage, shortpage, badorder, capped,
			tabms / 1000000.0, nextms / 1000000.0, (nsec() - tw) / 1000000.0);
	}
	{
		t0 = nsec();
		snprint(path, sizeof path, "%s/0/view/inbox/index.tab", mnt);
		buf = readall(path, &len);
		if(buf != nil){
			/* count all ids without the fixed local cap */
			fullcount = 0;
			{
				char *p = buf;
				while((p = strstr(p, "\nid=")) != nil){
					fullcount++;
					p += 4;
				}
				if(strncmp(buf, "id=", 3) == 0)
					fullcount++;
			}
			free(buf);
			print("scale-index-count stage=%s count=%d index_ms=%.2f\n",
				stage, fullcount, (nsec() - t0) / 1000000.0);
		}

	}
	return 0;
}

void
threadmain(int argc, char **argv)
{
	char sample[1200], key[1200];

	if(argc >= 2 && strcmp(argv[1], "init") == 0 && argc == 8){
		snprint(sample, sizeof sample, "%s", argv[7]);
		if(seedmessages(argv[2], argv[3], argv[4], 1, atol(argv[5]),
			argv[6], argv[7], 1) < 0)
			threadexits("scale-seed init");
		threadexits(nil);
	}
	if(argc >= 2 && strcmp(argv[1], "add") == 0 && argc == 9){
		if(seedmessages(argv[2], argv[3], argv[4], atol(argv[5]),
			atol(argv[6]), argv[7], argv[8], 0) < 0)
			threadexits("scale-seed add");
		threadexits(nil);
	}
	if(argc >= 2 && strcmp(argv[1], "bench") == 0 && argc == 7){
		if(bench(argv[2], argv[3], argv[4], argv[5], atoi(argv[6])) < 0)
			threadexits("scale-seed bench");
		threadexits(nil);
	}
	fprint(2, "usage: scale-seed init|add|bench ...\n");
	threadexits("scale-seed usage");
}
