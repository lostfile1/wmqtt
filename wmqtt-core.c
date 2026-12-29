/*
 * wmqtt-core: protocol, crypto and message model shared by the WMQtt programs.
 *
 * Topic tree (B = wmqtt/<space>):
 *   B/presence/<uid>/<computer>  retained status of one computer, cleared by its Last Will
 *   B/room/<r>/lock              retained generation of a locked room's key
 *   B/room/<room>/meta           retained room topic line (also room discovery)
 *   B/room/<room>/pin            retained pinned message
 *   B/room/<room>/msg            chat messages and edits, deletions, reactions; QoS 1
 *   B/room/<room>/mod            removals by moderators (only they may publish here)
 *   B/room/<room>/typing/<uid>   typing pings, QoS 0, expire after 5 s
 *   B/user/<uid>/dm              direct messages, QoS 2
 *   B/user/<uid>/ack             delivery receipts (response topic)
 *   B/user/<uid>/rpc, /reply     request/response (ping)
 *   B/user/<uid>/typing/<from>   typing pings for direct messages
 *   B/user/<uid>/hist            history replayed by an archive service
 *   B/svc/history                history requests (archivers share this subscription)
 *
 * Security
 *   Identity: Ed25519 signing key and X25519 key in identity.key.  The uid is
 *   a hash of the signing key.  Messages, presence and room state are signed;
 *   the signature covers the message id, where it was sent, a timestamp, the
 *   operation and the payload as it travels, so it cannot be moved or replayed
 *   later without being noticed.
 *   Rooms: AES-256-GCM with a key derived from the space passphrase.
 *   Locked rooms: a random key per generation, handed out in direct messages.
 *   Direct messages: a fresh content key, sealed for each of the recipient's
 *   computers with a fresh X25519 key against that computer's current prekey.
 *   Prekeys rotate daily and are destroyed after eight days, so a stolen
 *   identity key cannot open older direct messages.
 */
#define _GNU_SOURCE
#include "wmqtt-core.h"

#include <ctype.h>
#include <errno.h>
#include <dirent.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#define SEQ_WILL 2000000000L	/* the Last Will sorts after every live presence of its connection */

enum { SUB_PRESENCE = 1, SUB_META, SUB_TYPING, SUB_INBOX, SUB_ROOMMSG, SUB_PIN, SUB_MOD, SUB_LOCK, SUB_NAME, SUB_PROFILE, SUB_REPORT, SUB_STICKER, SUB_AVATAR, SUB_READ, SUB_SEEN };

WqHooks wq_hooks;
void (*wq_log)(struct mosquitto *, void *, int, const char *);

char myNick[40], myUid[20], myPk[65], base[96], cfgSpace[40] = "lobby", cfgPhrase[128];
int myStatus = ST_ON, haveSpaceKey, connState, wantConn;
char statusExtra[96];
int wq_keep_history = 1, wq_want_history = 1, wq_quiet;
char myDevice[12], wq_device_tag[8];
char myNote[100];
int wq_share_rooms = 1, wq_claim_name = 1, wq_names_enforced, wq_share_seen = 1;
struct mosquitto *mosq;
Peer peers[256];
int npeers;
Conv *convs[128];
int nconvs;
Conv *cur;

static char myXk[65];
static EVP_PKEY *signKey, *dhKey;
static unsigned char spaceKey[32];
static char keyPath[600];
static int subsDone, backoff = 2, aliasMax, subIdAvail = 1, nAlias, stopMid = -1, stopAcked;
static char aliasTopic[8][160];
static time_t nextRetry, typingLast, lastMaint;
static long connTime, presSeq;
static char pingCorr[24];
static struct timeval pingAt;
static struct {
	char host[128], ca[256], user[64], pass[128], cid[96];
	int port, tls, persistent;
} conn;
static struct { int mid; char key[80]; } subMids[64];
static long clockOffset;	/* tests only: WMQTT_TEST_CLOCK_OFFSET pretends it is another time */

static long now_(void)
{
	return (long)time(NULL) + clockOffset;
}
static int nSubMids;
static unsigned char readKey[32];
static int reportSubMid;
static void pubRead(Conv *c);
static void pubSeen(Conv *c, time_t upto);
static void keyHistAdd(const char *nick, const char *olduid, const char *newuid, const char *what);
static const char *knownUid(const char *nick);
static void countUnread(Conv *c);
static int isIgnored(const char *uid);
static int flooding(const char *uid, const char *nick, Conv *c);
static int spaceSubMid, noAccess, refusalsNoted;	/* the broker refuses this account the whole space */

/* ------------------------------------------------------------------ helpers */

void scopy(char *dst, size_t n, const char *src)
{
	snprintf(dst, n, "%s", src ? src : "");
}

/* keep only characters that are safe inside one MQTT topic level */
void level(char *dst, size_t n, const char *src, int lower)
{
	size_t j = 0;
	for (; src && *src && j + 1 < n; src++) {
		unsigned char ch = (unsigned char)*src;
		if (isalnum(ch) || ch == '-' || ch == '_')
			dst[j++] = lower ? (char)tolower(ch) : (char)ch;
	}
	dst[j] = 0;
}

void randhex(char *dst, int bytes)
{
	unsigned char b[32];
	RAND_bytes(b, bytes);
	for (int i = 0; i < bytes; i++)
		sprintf(dst + i * 2, "%02x", b[i]);
}

static void tohex(char *dst, const unsigned char *b, size_t n)
{
	for (size_t i = 0; i < n; i++)
		sprintf(dst + i * 2, "%02x", b[i]);
}

static int unhex(unsigned char *dst, size_t n, const char *hex)
{
	if (!hex || strlen(hex) != n * 2)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (!isxdigit((unsigned char)hex[i * 2]) || !isxdigit((unsigned char)hex[i * 2 + 1]) || sscanf(hex + i * 2, "%2x", &v) != 1)
			return 0;
		dst[i] = (unsigned char)v;
	}
	return 1;
}

static void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);
	if (!p) {
		fprintf(stderr, "wmqtt: out of memory\n");
		exit(1);
	}
	return p;
}

static char *xstrdup(const char *s)
{
	size_t n = strlen(s ? s : "") + 1;
	char *d = xmalloc(n);
	memcpy(d, s ? s : "", n);
	return d;
}

/* ~/GNUstep/Library/WMQtt, as GNUstep and Window Maker find it */
void appDir(char *dir, size_t n)
{
	const char *root = getenv("GNUSTEP_USER_ROOT");
	char gs[512];
	if (root && *root)
		scopy(gs, sizeof gs, root);
	else
		snprintf(gs, sizeof gs, "%s/GNUstep", getenv("HOME") ? getenv("HOME") : ".");
	mkdir(gs, 0700);
	snprintf(dir, n, "%s/Library", gs);
	mkdir(dir, 0700);
	strncat(dir, "/" WQ_APPNAME, n - strlen(dir) - 1);
	mkdir(dir, 0700);
}

static void spaceDir(char *dir, size_t n)
{
	appDir(dir, n);
	strncat(dir, "/", n - strlen(dir) - 1);
	strncat(dir, cfgSpace, n - strlen(dir) - 1);
	mkdir(dir, 0700);
}

/* file names from the network: keep letters, digits, dot, dash, underscore; never a leading dot */
void safeName(char *dst, size_t n, const char *src)
{
	const char *slash = strrchr(src, '/');
	size_t j = 0;
	for (src = slash ? slash + 1 : src; *src && j + 1 < n && j < 60; src++)
		dst[j++] = isalnum((unsigned char)*src) || *src == '.' || *src == '-' || *src == '_' ? *src : '_';
	dst[j] = 0;
	if (!j || dst[0] == '.')
		snprintf(dst, n, "file");
}

void sizeText(char *dst, size_t n, int bytes)
{
	if (bytes < 1024)
		snprintf(dst, n, "%d bytes", bytes);
	else
		snprintf(dst, n, "%d KB", (bytes + 512) / 1024);
}

static int endsWith(const char *s, const char *suffix)
{
	size_t a = strlen(s), b = strlen(suffix);
	return a >= b && !strcmp(s + a - b, suffix);
}

/* ------------------------------------------------------------------- crypto */

/* a uid is the first 8 bytes of SHA-256 over the signing key, so it cannot be claimed without the key */
static void uidOf(const char *pkhex, char *uid)
{
	unsigned char pk[32], h[32];
	uid[0] = 0;
	if (unhex(pk, 32, pkhex)) {
		SHA256(pk, 32, h);
		tohex(uid, h, 8);
	}
}

static int x25519(const unsigned char priv[32], const unsigned char pub[32], unsigned char out[32])
{
	size_t slen = 32;
	int ok = 0;
	EVP_PKEY *me = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
	EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
	EVP_PKEY_CTX *ctx = me && peer ? EVP_PKEY_CTX_new(me, NULL) : NULL;
	if (ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 && EVP_PKEY_derive(ctx, out, &slen) == 1 && slen == 32)
		ok = 1;
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(peer);
	EVP_PKEY_free(me);
	return ok;
}

static void x25519Pub(const unsigned char priv[32], unsigned char pub[32])
{
	size_t len = 32;
	EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
	EVP_PKEY_get_raw_public_key(k, pub, &len);
	EVP_PKEY_free(k);
}

static unsigned char *seal(const unsigned char key[32], const char *aad, const void *data, int n, int *outlen);
static unsigned char *unseal(const unsigned char key[32], const char *aad, const unsigned char *data, int len, int *outlen);

/* ---- protected storage: with a local passphrase set, everything the core
 * keeps on disk (identity, prekeys, room keys, name book, history) is sealed
 * with a random storage key, and that key is sealed with the passphrase.
 *   storage.key: "WMQTTSK1", salt, sealed key
 *   other files: "WMQTTEF1", sealed contents
 *   history:     one line each, "~" and the sealed line in hex */

static unsigned char storeKey[32];
static int storeOn;
static int idKey(const char *pass, const unsigned char salt[16], unsigned char key[32]);

static void storePath(char *p, size_t n)
{
	appDir(p, n);
	strncat(p, "/storage.key", n - strlen(p) - 1);
}

int wq_storage_protected(void)
{
	char p[600];
	storePath(p, sizeof p);
	return access(p, F_OK) == 0;
}

int wq_storage_locked(void)
{
	return wq_storage_protected() && !storeOn;
}

int wq_storage_unlock(const char *pass)
{
	char p[600];
	unsigned char buf[200], k[32];
	storePath(p, sizeof p);
	FILE *f = fopen(p, "rb");
	size_t got = f ? fread(buf, 1, sizeof buf, f) : 0;
	if (f)
		fclose(f);
	if (got != 8 + 16 + 60 || memcmp(buf, "WMQTTSK1", 8))
		return 0;
	idKey(pass ? pass : "", buf + 8, k);
	int len;
	unsigned char *key = unseal(k, "wmqtt-storage", buf + 24, (int)got - 24, &len);
	memset(k, 0, sizeof k);
	if (!key || len != 32) {
		free(key);
		return 0;
	}
	memcpy(storeKey, key, 32);
	memset(key, 0, 32);
	free(key);
	storeOn = 1;
	return 1;
}

/* a whole file, opened if it is sealed; NULL if missing or unreadable (*sealed tells which) */
static unsigned char *loadFile(const char *path, size_t *len, int *sealed)
{
	FILE *f = fopen(path, "rb");
	if (sealed)
		*sealed = 0;
	if (!f)
		return NULL;
	size_t cap = 4096, n = 0, r;
	unsigned char *b = xmalloc(cap + 1);
	while ((r = fread(b + n, 1, cap - n, f)) > 0) {
		n += r;
		if (n == cap) {
			cap *= 2;
			b = realloc(b, cap + 1);
			if (!b)
				abort();
		}
	}
	fclose(f);
	if (n >= 8 && !memcmp(b, "WMQTTEF1", 8)) {
		if (sealed)
			*sealed = 1;
		int pl;
		unsigned char *p = storeOn ? unseal(storeKey, "wmqtt-file", b + 8, (int)(n - 8), &pl) : NULL;
		memset(b, 0, n);
		free(b);
		if (!p)
			return NULL;
		unsigned char *grown = realloc(p, (size_t)pl + 1);
		if (!grown)
			abort();
		p = grown;
		p[pl] = 0;
		*len = (size_t)pl;
		return p;
	}
	b[n] = 0;
	*len = n;
	return b;
}

/* writes a file whole (0600), sealed when storage is protected; the old one is overwritten first */
static int saveFile(const char *path, const void *data, size_t len)
{
	char tmp[700];
	snprintf(tmp, sizeof tmp, "%s.new", path);
	mode_t old = umask(077);
	FILE *f = fopen(tmp, "wb");
	umask(old);
	if (!f)
		return 0;
	int ok;
	if (storeOn) {
		int sl;
		unsigned char *s = seal(storeKey, "wmqtt-file", data, (int)len, &sl);
		ok = fwrite("WMQTTEF1", 1, 8, f) == 8 && fwrite(s, 1, (size_t)sl, f) == (size_t)sl;
		free(s);
	} else
		ok = fwrite(data, 1, len, f) == len;
	if (fclose(f))
		ok = 0;
	if (!ok) {
		unlink(tmp);
		return 0;
	}
	FILE *o = fopen(path, "r+");
	if (o) {
		fseek(o, 0, SEEK_END);
		long sz = ftell(o);
		rewind(o);
		for (long i = 0; i < sz; i++)
			fputc(0, o);
		fclose(o);
	}
	return rename(tmp, path) == 0;
}

/* one history line as it is written: plain, or "~" and the sealed line in hex */
static char *histEncode(const char *line)
{
	if (!storeOn)
		return xstrdup(line);
	int sl;
	unsigned char *s = seal(storeKey, "wmqtt-hist", line, (int)strlen(line), &sl);
	char *out = xmalloc((size_t)sl * 2 + 2);
	out[0] = '~';
	tohex(out + 1, s, (size_t)sl);
	free(s);
	return out;
}

/* reverses histEncode into out; 0 for a sealed line that cannot be opened */
static int histDecode(const char *line, char *out, size_t n)
{
	if (line[0] != '~') {
		scopy(out, n, line);
		return 1;
	}
	size_t hl = strlen(line + 1) / 2;
	if (!storeOn || hl < 28 || hl > 20000)
		return 0;
	unsigned char *b = xmalloc(hl);
	int pl = 0;
	unsigned char *p = unhex(b, hl, line + 1) ? unseal(storeKey, "wmqtt-hist", b, (int)hl, &pl) : NULL;
	free(b);
	if (!p)
		return 0;
	snprintf(out, n, "%.*s", pl, (char *)p);
	free(p);
	return 1;
}

static void prekPath(char *p, size_t n);

/* every file the core keeps, for re-sealing when protection changes */
typedef struct { char path[800]; unsigned char *data; size_t len; int hist; } Kept;

static int collectKept(Kept **out, char *err, size_t en)
{
	char dir[600], p[800];
	int n = 0, cap = 16;
	Kept *k = xmalloc(sizeof *k * (size_t)cap);
	const char *top[2];
	char prek_[700];
	prekPath(prek_, sizeof prek_);
	top[0] = keyPath;
	top[1] = prek_;
	appDir(dir, sizeof dir);
	DIR *d = opendir(dir);
	struct dirent *e;
	for (int pass = 0; pass < 2; pass++) {
		if (pass == 0) {
			for (int i = 0; i < 2; i++) {
				scopy(k[n].path, sizeof k[0].path, top[i]);
				k[n++].hist = 0;
			}
			continue;
		}
		while (d && (e = readdir(d))) {	/* each space folder */
			if (e->d_name[0] == '.')
				continue;
			char sd[800];
			struct stat st;
			snprintf(sd, sizeof sd, "%s/%s", dir, e->d_name);
			if (stat(sd, &st) || !S_ISDIR(st.st_mode))
				continue;
			DIR *s = opendir(sd);
			struct dirent *f;
			while (s && (f = readdir(s))) {
				int hist = (!strncmp(f->d_name, "room-", 5) || !strncmp(f->d_name, "dm-", 3)) && endsWith(f->d_name, ".log");
				if (!hist && strcmp(f->d_name, "known-nicks") && strcmp(f->d_name, "roomkeys"))
					continue;
				if (n == cap) {
					cap *= 2;
					Kept *grown = realloc(k, sizeof *k * (size_t)cap);
					if (!grown)
						abort();
					k = grown;
				}
				snprintf(p, sizeof p, "%s/%s", sd, f->d_name);
				scopy(k[n].path, sizeof k[0].path, p);
				k[n++].hist = hist;
			}
			if (s)
				closedir(s);
		}
	}
	if (d)
		closedir(d);
	for (int i = 0; i < n; i++) {
		int sealed;
		k[i].data = loadFile(k[i].path, &k[i].len, &sealed);
		if (!k[i].data && access(k[i].path, F_OK) == 0) {
			snprintf(err, en, "cannot read %s", k[i].path);
			for (int j = 0; j < i; j++)
				free(k[j].data);
			free(k);
			return -1;
		}
		if (k[i].data && k[i].hist) {	/* decode each line into plain text */
			char *plain = NULL, line[24000];
			size_t pl = 0;
			FILE *m = open_memstream(&plain, &pl);
			char *save = NULL;
			for (char *l = strtok_r((char *)k[i].data, "\n", &save); l; l = strtok_r(NULL, "\n", &save))
				if (histDecode(l, line, sizeof line))
					fprintf(m, "%s\n", line);
			fclose(m);
			free(k[i].data);
			k[i].data = (unsigned char *)plain;
			k[i].len = pl;
		}
	}
	*out = k;
	return n;
}

/* sets (passphrase) or removes (NULL or "") the local passphrase, re-sealing every kept file */
int wq_storage_set(const char *pass, char *err, size_t en)
{
	char sp[600];
	Kept *k;
	if (wq_storage_locked()) {
		scopy(err, en, "unlock first");
		return 0;
	}
	if (pass && *pass && strlen(pass) < 8) {
		scopy(err, en, "the passphrase needs at least 8 characters");
		return 0;
	}
	int n = collectKept(&k, err, en);
	if (n < 0)
		return 0;
	storePath(sp, sizeof sp);
	if (pass && *pass) {
		unsigned char salt[16], pk[32];
		RAND_bytes(storeKey, 32);
		RAND_bytes(salt, 16);
		idKey(pass, salt, pk);
		int sl;
		unsigned char *s = seal(pk, "wmqtt-storage", storeKey, 32, &sl);
		memset(pk, 0, sizeof pk);
		unsigned char buf[200];
		memcpy(buf, "WMQTTSK1", 8);
		memcpy(buf + 8, salt, 16);
		memcpy(buf + 24, s, (size_t)sl);
		free(s);
		storeOn = 0;	/* storage.key itself is not sealed again */
		int ok = saveFile(sp, buf, 24 + (size_t)sl);
		storeOn = ok;
		if (!ok) {
			snprintf(err, en, "cannot write %s", sp);
			for (int i = 0; i < n; i++)
				free(k[i].data);
			free(k);
			return 0;
		}
	} else {
		storeOn = 0;
		memset(storeKey, 0, sizeof storeKey);
	}
	int ok = 1;
	for (int i = 0; i < n; i++) {
		if (!k[i].data)
			continue;
		if (k[i].hist) {	/* line by line, so new lines can still be appended */
			char *enc = NULL;
			size_t el = 0;
			FILE *m = open_memstream(&enc, &el);
			char *save = NULL;
			for (char *l = strtok_r((char *)k[i].data, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
				char *e = histEncode(l);
				fprintf(m, "%s\n", e);
				free(e);
			}
			fclose(m);
			int was = storeOn;
			storeOn = 0;	/* history files are plain files of sealed lines */
			ok &= saveFile(k[i].path, enc, el);
			storeOn = was;
			free(enc);
		} else
			ok &= saveFile(k[i].path, k[i].data, k[i].len);
		memset(k[i].data, 0, k[i].len);
		free(k[i].data);
	}
	free(k);
	if (!(pass && *pass))
		unlink(sp);
	if (!ok)
		scopy(err, en, "some files could not be rewritten");
	return ok;
}

int wq_init(const char *keyfile)
{
	unsigned char raw[64], pub[32];
	size_t len = 32;
	if (keyfile && *keyfile)
		scopy(keyPath, sizeof keyPath, keyfile);
	else {
		appDir(keyPath, sizeof keyPath);
		strncat(keyPath, "/identity.key", sizeof keyPath - strlen(keyPath) - 1);
	}
	if (wq_storage_locked())
		return 0;	/* the caller asks for the local passphrase first */
	size_t got = 0;
	int sealed;
	unsigned char *kb = loadFile(keyPath, &got, &sealed);
	if (kb && got == 64)
		memcpy(raw, kb, 64);
	else if (!kb && access(keyPath, F_OK)) {	/* first start: a new identity */
		RAND_bytes(raw, 64);
		saveFile(keyPath, raw, 64);
	} else {
		free(kb);
		return 0;	/* there, but unreadable: never replace someone's identity */
	}
	if (kb) {
		memset(kb, 0, got);
		free(kb);
	}
	{	/* read markers are sealed with a key only this identity can make */
		unsigned char in[11 + 64];
		memcpy(in, "wmqtt-read1", 11);
		memcpy(in + 11, raw, 64);
		SHA256(in, sizeof in, readKey);
		memset(in, 0, sizeof in);
	}
	EVP_PKEY_free(signKey);	/* wq_init again, after importing an identity */
	EVP_PKEY_free(dhKey);
	signKey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, raw, 32);
	dhKey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, raw + 32, 32);
	EVP_PKEY_get_raw_public_key(signKey, pub, &len);
	tohex(myPk, pub, 32);
	len = 32;
	EVP_PKEY_get_raw_public_key(dhKey, pub, &len);
	tohex(myXk, pub, 32);
	uidOf(myPk, myUid);
	memset(raw, 0, sizeof raw);
	if (getenv("WMQTT_TEST_CLOCK_OFFSET"))
		clockOffset = atol(getenv("WMQTT_TEST_CLOCK_OFFSET"));
	/* this computer's id: one identity can be used on several computers at once */
	char devPath[640], dev[16] = "";
	snprintf(devPath, sizeof devPath, "%s.device", keyPath);
	FILE *df = fopen(devPath, "r");
	if (df) {
		if (fscanf(df, "%15s", dev) != 1)
			dev[0] = 0;
		fclose(df);
	}
	level(myDevice, 9, dev, 1);
	if (strlen(myDevice) != 8) {
		randhex(myDevice, 4);
		if ((df = fopen(devPath, "w"))) {
			fprintf(df, "%s\n", myDevice);
			fclose(df);
		}
	}
	if (*wq_device_tag) {
		char tag[8];
		level(tag, sizeof tag, wq_device_tag, 1);
		strncat(myDevice, tag, sizeof myDevice - strlen(myDevice) - 1);
	}
	if (!*myNick)
		level(myNick, sizeof myNick, getenv("USER") ? getenv("USER") : "guest", 0);
	return 1;
}

/* ---- identity copies: the 64 key bytes sealed with a passphrase.
 * File: "WMQTTID1", 16 byte salt, then nonce + sealed key + tag. */

static unsigned char *seal(const unsigned char key[32], const char *aad, const void *data, int n, int *outlen);
static unsigned char *unseal(const unsigned char key[32], const char *aad, const unsigned char *data, int len, int *outlen);

static int idKey(const char *pass, const unsigned char salt[16], unsigned char key[32])
{
	if (getenv("WMQTT_TEST_FAST_KDF"))	/* the test suite only: thousands of key derivations otherwise */
		return PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, 16, 1000, EVP_sha256(), 32, key) == 1;
	return PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, 16, 300000, EVP_sha256(), 32, key) == 1;
}

int wq_export_identity(const char *path, const char *pass, char *err, size_t n)
{
	unsigned char raw[64], salt[16], key[32];
	size_t kl = 0;
	unsigned char *kb = loadFile(keyPath, &kl, NULL);
	if (!kb || kl != 64) {
		free(kb);
		scopy(err, n, "cannot read this computer's identity");
		return 0;
	}
	memcpy(raw, kb, 64);
	memset(kb, 0, 64);
	free(kb);
	if (!pass || strlen(pass) < 8) {
		scopy(err, n, "the passphrase needs at least 8 characters");
		return 0;
	}
	RAND_bytes(salt, 16);
	idKey(pass, salt, key);
	int len;
	unsigned char *ct = seal(key, "wmqtt-identity", raw, 64, &len);
	memset(raw, 0, sizeof raw);
	memset(key, 0, sizeof key);
	mode_t old = umask(077);
	FILE *o = fopen(path, "wb");
	umask(old);
	int ok = o && fwrite("WMQTTID1", 1, 8, o) == 8 && fwrite(salt, 1, 16, o) == 16 && fwrite(ct, 1, (size_t)len, o) == (size_t)len;
	if (o && fclose(o))
		ok = 0;
	free(ct);
	if (!ok)
		snprintf(err, n, "cannot write %s", path);
	return ok;
}

/* replaces identity.key (the old one is kept as identity.key.old); takes effect at the next start */
int wq_import_identity(const char *path, const char *pass, char *err, size_t n)
{
	unsigned char buf[200], key[32];
	FILE *f = fopen(path, "rb");
	size_t got = f ? fread(buf, 1, sizeof buf, f) : 0;
	if (f)
		fclose(f);
	if (got != 8 + 16 + 64 + 28 || memcmp(buf, "WMQTTID1", 8)) {
		snprintf(err, n, "%s is not a WMQtt identity copy", path);
		return 0;
	}
	idKey(pass ? pass : "", buf + 8, key);
	int len;
	unsigned char *raw = unseal(key, "wmqtt-identity", buf + 24, (int)got - 24, &len);
	memset(key, 0, sizeof key);
	if (!raw || len != 64) {
		free(raw);
		scopy(err, n, "wrong passphrase");
		return 0;
	}
	char old[660];
	snprintf(old, sizeof old, "%s.old", keyPath);
	rename(keyPath, old);
	int ok = saveFile(keyPath, raw, 64);
	memset(raw, 0, 64);
	free(raw);
	if (!ok)
		snprintf(err, n, "cannot write %s", keyPath);
	return ok;
}

/* ---- prekeys: short-lived X25519 keys that make direct messages forward secret */

typedef struct {
	char id[20];
	long created;
	unsigned char priv[32];
	char pub[65];
} Prekey;
static Prekey prek[16];
static int nprek;

static void prekPath(char *p, size_t n)
{
	snprintf(p, n, "%s.prekeys", keyPath);
}

static void prekSave(void)
{
	char path[640], hex[65], *buf = NULL;
	size_t len = 0;
	prekPath(path, sizeof path);
	FILE *f = open_memstream(&buf, &len);
	for (int i = 0; i < nprek; i++) {
		tohex(hex, prek[i].priv, 32);
		fprintf(f, "%s\t%ld\t%s\n", prek[i].id, prek[i].created, hex);
	}
	memset(hex, 0, sizeof hex);
	fclose(f);
	saveFile(path, buf, len);	/* overwrites the old file first, so destroyed keys are not left in it */
	memset(buf, 0, len);
	free(buf);
}

static void prekLoad(void)
{
	char path[640], line[256];
	size_t bl = 0;
	prekPath(path, sizeof path);
	nprek = 0;
	unsigned char *buf = loadFile(path, &bl, NULL);
	FILE *f = buf ? fmemopen(buf, bl, "r") : NULL;
	while (f && nprek < 16 && fgets(line, sizeof line, f)) {
		char id[20], hex[80];
		long created;
		if (sscanf(line, "%19s %ld %79s", id, &created, hex) != 3 || !unhex(prek[nprek].priv, 32, hex))
			continue;
		unsigned char pub[32];
		scopy(prek[nprek].id, sizeof prek[0].id, id);
		prek[nprek].created = created;
		x25519Pub(prek[nprek].priv, pub);
		tohex(prek[nprek].pub, pub, 32);
		nprek++;
	}
	memset(line, 0, sizeof line);
	if (f)
		fclose(f);
	if (buf) {
		memset(buf, 0, bl);
		free(buf);
	}
}

/* destroy expired prekeys, make a new one when the newest is a day old; 1 if the current one changed */
static int prekMaintain(void)
{
	long now = now_();
	int changed = 0, j = 0;
	for (int i = 0; i < nprek; i++) {
		if (now - prek[i].created > PREKEY_KEEP) {
			memset(&prek[i], 0, sizeof prek[i]);
			changed = 1;
		} else
			prek[j++] = prek[i];
	}
	nprek = j;
	int fresh = 0;
	if (!nprek || now - prek[nprek - 1].created >= PREKEY_ROTATE) {
		if (nprek == 16) {
			memset(&prek[0], 0, sizeof prek[0]);
			memmove(prek, prek + 1, sizeof prek[0] * 15);
			nprek--;
		}
		Prekey *k = &prek[nprek++];
		unsigned char pub[32];
		RAND_bytes(k->priv, 32);
		x25519Pub(k->priv, pub);
		tohex(k->pub, pub, 32);
		randhex(k->id, 4);
		k->created = now;
		changed = fresh = 1;
	}
	if (changed)
		prekSave();
	return fresh;
}

static Prekey *prekFind(const char *id)
{
	for (int i = 0; i < nprek; i++)
		if (!strcmp(prek[i].id, id))
			return &prek[i];
	return NULL;
}

/* key for one direct message: X25519 of an ephemeral key and the recipient's prekey */
static void fsKdf(const unsigned char secret[32], const char *eph, const char *pre, const char *from, const char *to, unsigned char key[32])
{
	char buf[400];
	unsigned char in[32 + 400];
	int n = snprintf(buf, sizeof buf, "wmqtt-fs1|%s|%s|%s|%s", eph, pre, from, to);
	memcpy(in, secret, 32);
	memcpy(in + 32, buf, (size_t)n);
	SHA256(in, 32 + (size_t)n, key);
	memset(in, 0, sizeof in);
}

/* ---- signatures */

/* what a signature covers, joined with zero bytes */
static unsigned char *sigInput(const char *const *f, int nf, const void *payload, size_t len, size_t *out)
{
	size_t total = len;
	for (int i = 0; i < nf; i++)
		total += strlen(f[i]) + 1;
	unsigned char *buf = xmalloc(total), *p = buf;
	for (int i = 0; i < nf; i++) {
		size_t l = strlen(f[i]) + 1;
		memcpy(p, f[i], l);
		p += l;
	}
	if (len)
		memcpy(p, payload, len);
	*out = total;
	return buf;
}

static void signHex(char *out, const char *const *f, int nf, const void *payload, size_t len)
{
	unsigned char sig[64];
	size_t n, slen = sizeof sig;
	unsigned char *in = sigInput(f, nf, payload, len, &n);
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	out[0] = 0;
	if (EVP_DigestSignInit(md, NULL, NULL, NULL, signKey) == 1 && EVP_DigestSign(md, sig, &slen, in, n) == 1)
		tohex(out, sig, 64);
	EVP_MD_CTX_free(md);
	free(in);
}

static int verifyHex(const char *pkhex, const char *sighex, const char *const *f, int nf, const void *payload, size_t len)
{
	unsigned char pk[32], sig[64];
	size_t n;
	int ok = 0;
	if (!unhex(pk, 32, pkhex) || !unhex(sig, 64, sighex))
		return 0;
	EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk, 32);
	if (!key)
		return 0;
	unsigned char *in = sigInput(f, nf, payload, len, &n);
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	if (EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) == 1)
		ok = EVP_DigestVerify(md, sig, 64, in, n) == 1;
	EVP_MD_CTX_free(md);
	EVP_PKEY_free(key);
	free(in);
	return ok;
}

static void deriveSpaceKey(void)
{
	char salt[80];
	haveSpaceKey = 0;
	if (!*cfgPhrase)
		return;
	snprintf(salt, sizeof salt, "wmqtt:%s", cfgSpace);
	haveSpaceKey = PKCS5_PBKDF2_HMAC(cfgPhrase, (int)strlen(cfgPhrase), (unsigned char *)salt, (int)strlen(salt),
					 200000, EVP_sha256(), 32, spaceKey) == 1;
}

/* AES-256-GCM.  Wire format: 12 byte nonce, ciphertext, 16 byte tag. */
static unsigned char *seal(const unsigned char key[32], const char *aad, const void *data, int n, int *outlen)
{
	int l = 0, l2 = 0;
	unsigned char *out = xmalloc((size_t)n + 28);
	RAND_bytes(out, 12);
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, out);
	EVP_EncryptUpdate(c, NULL, &l, (const unsigned char *)aad, (int)strlen(aad));
	if (n)
		EVP_EncryptUpdate(c, out + 12, &l, data, n);
	EVP_EncryptFinal_ex(c, out + 12 + n, &l2);
	EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + 12 + n);
	EVP_CIPHER_CTX_free(c);
	*outlen = n + 28;
	return out;
}

/* the plain bytes (with a 0 added after them), or NULL if the key is wrong */
static unsigned char *unseal(const unsigned char key[32], const char *aad, const unsigned char *data, int len, int *outlen)
{
	if (len < 28)
		return NULL;
	int n = len - 28, l = 0, l2 = 0;
	unsigned char *out = xmalloc((size_t)n + 1);
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, data);
	EVP_DecryptUpdate(c, NULL, &l, (const unsigned char *)aad, (int)strlen(aad));
	if (n)
		EVP_DecryptUpdate(c, out, &l, data + 12, n);
	EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(data + 12 + n));
	int ok = EVP_DecryptFinal_ex(c, out + n, &l2) == 1;
	EVP_CIPHER_CTX_free(c);
	if (!ok) {
		free(out);
		return NULL;
	}
	out[n] = 0;
	*outlen = n;
	return out;
}

/* ------------------------------------------- nickname book (trust on first use) */

static struct { char nick[40]; char uid[20]; int verified; } known[512];
static int nknown;

static void knownPath(char *path, size_t n)
{
	spaceDir(path, n);
	strncat(path, "/known-nicks", n - strlen(path) - 1);
}

/* 1 if the file changed since we last read or wrote it (another of our programs wrote it) */
static int changedOnDisk(const char *path, struct timespec *seen)
{
	struct stat st;
	if (stat(path, &st))
		return 0;
	int ch = st.st_mtim.tv_sec != seen->tv_sec || st.st_mtim.tv_nsec != seen->tv_nsec;
	*seen = st.st_mtim;
	return ch;
}

static struct timespec knownSeen, rkSeen;
static void knownLoad(void);
static void rkLoad(void);

static void knownFresh(void)
{
	char path[600];
	knownPath(path, sizeof path);
	if (changedOnDisk(path, &knownSeen))
		knownLoad();
}

static void knownSave(void)
{
	char path[600], *buf = NULL;
	size_t len = 0;
	knownPath(path, sizeof path);
	FILE *f = open_memstream(&buf, &len);
	for (int i = 0; i < nknown; i++)
		fprintf(f, "%s\t%s%s\n", known[i].nick, known[i].uid, known[i].verified ? "\tv" : "");
	fclose(f);
	saveFile(path, buf, len);
	free(buf);
	changedOnDisk(path, &knownSeen);
}

/* 1 if the nickname already belongs to a different key */
static const char *regUid(const char *nick);

static int knownCheck(const char *nick, const char *uid)
{
	knownFresh();
	const char *ru = regUid(nick);
	if (ru) {	/* the broker vouches for who this name belongs to: that beats first use */
		if (strcmp(ru, uid))
			return 1;
		for (int i = 0; i < nknown; i++)
			if (!strcasecmp(known[i].nick, nick) && strcmp(known[i].uid, uid)) {
				keyHistAdd(nick, known[i].uid, uid, "account");
				scopy(known[i].uid, sizeof known[0].uid, uid);
				known[i].verified = 0;
				knownSave();
			}
		return 0;
	}
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick))
			return strcmp(known[i].uid, uid) != 0;
	if (nknown < 512 && *nick && !strchr(nick, '\t') && !strchr(nick, '\n')) {
		scopy(known[nknown].nick, sizeof known[0].nick, nick);
		scopy(known[nknown++].uid, sizeof known[0].uid, uid);
		knownSave();
	}
	return 0;
}

static const char *knownUid(const char *nick)
{
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick))
			return known[i].uid;
	return "";
}

static void knownSet(const char *nick, const char *uid)
{
	int found = 0;
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick)) {
			if (strcmp(known[i].uid, uid))
				known[i].verified = 0;	/* a new key starts unverified */
			scopy(known[i].uid, sizeof known[0].uid, uid);
			found = 1;
		}
	if (!found)
		knownCheck(nick, uid);
	knownSave();
}

static void knownLoad(void)
{
	char path[600], line[128];
	size_t bl = 0;
	knownPath(path, sizeof path);
	nknown = 0;
	unsigned char *kbuf = loadFile(path, &bl, NULL);
	FILE *f = kbuf ? fmemopen(kbuf, bl, "r") : NULL;
	while (f && nknown < 512 && fgets(line, sizeof line, f)) {
		char *tab = strchr(line, '\t');
		if (!tab)
			continue;
		*tab++ = 0;
		tab[strcspn(tab, "\n")] = 0;
		char *v = strchr(tab, '\t');
		known[nknown].verified = v && v[1] == 'v';
		if (v)
			*v = 0;
		scopy(known[nknown].nick, sizeof known[0].nick, line);
		scopy(known[nknown++].uid, sizeof known[0].uid, tab);
	}
	if (f)
		fclose(f);
	free(kbuf);
	changedOnDisk(path, &knownSeen);
	knownSet(myNick, myUid);	/* our own name is ours on this machine */
}

/* ------------------------------------------------------ locked rooms' keys
 * File roomkeys in the space folder (0600): room <tab> generation <tab> key <tab> holders */

typedef struct {
	char room[40];
	int epoch;		/* generation: a new one leaves people out */
	long day;		/* the day (UTC, days since 1970) key belongs to */
	unsigned char key[32];	/* chain value for that day; each day's comes from the one before */
	char holders[2200];	/* uids with this key, comma separated */
} RoomKey;

#define KEY_KEEP_DAYS 8		/* older days' keys are forgotten: forward secrecy for locked rooms */

static long today(void)
{
	return now_() / 86400;
}

/* the chain value for day d, moving forward from what we hold; 0 if d is before it */
static int chainAt(const RoomKey *k, long d, unsigned char out[32])
{
	if (d < k->day || d > k->day + 4000)
		return 0;
	unsigned char in[13 + 32];
	memcpy(out, k->key, 32);
	for (long i = k->day; i < d; i++) {
		memcpy(in, "wmqtt-ratchet", 13);
		memcpy(in + 13, out, 32);
		SHA256(in, sizeof in, out);
	}
	return 1;
}

/* the key that seals messages of day d */
static int dayKey(const RoomKey *k, long d, unsigned char out[32])
{
	unsigned char c[32], in[12 + 32];
	if (!chainAt(k, d, c))
		return 0;
	memcpy(in, "wmqtt-msgkey", 12);
	memcpy(in + 12, c, 32);
	SHA256(in, sizeof in, out);
	memset(c, 0, sizeof c);
	return 1;
}

static RoomKey *rks;
static int nrks, caprks;

static void rkPath(char *path, size_t n)
{
	spaceDir(path, n);
	strncat(path, "/roomkeys", n - strlen(path) - 1);
}

static void rkSave(void)
{
	char path[600], hx[65], *buf = NULL;
	size_t len = 0;
	rkPath(path, sizeof path);
	FILE *f = open_memstream(&buf, &len);
	for (int i = 0; i < nrks; i++) {
		tohex(hx, rks[i].key, 32);
		fprintf(f, "%s\t%d\t%ld\t%s\t%s\n", rks[i].room, rks[i].epoch, rks[i].day, hx, rks[i].holders);
	}
	fclose(f);
	memset(hx, 0, sizeof hx);
	saveFile(path, buf, len);
	memset(buf, 0, len);
	free(buf);
	changedOnDisk(path, &rkSeen);
}

/* forget days older than KEY_KEEP_DAYS: move each chain forward and drop what it was */
static int rkAdvance(void)
{
	int moved = 0;
	long keep = today() - KEY_KEEP_DAYS;
	for (int i = 0; i < nrks; i++)
		if (rks[i].day < keep) {
			unsigned char c[32];
			if (chainAt(&rks[i], keep, c)) {
				memcpy(rks[i].key, c, 32);
				rks[i].day = keep;
				moved = 1;
			}
			memset(c, 0, sizeof c);
		}
	return moved;
}

static void rkFresh(void)
{
	char path[600];
	rkPath(path, sizeof path);
	if (changedOnDisk(path, &rkSeen))
		rkLoad();
}

static int rkNewest(const char *room)
{
	int e = 0;
	rkFresh();
	for (int i = 0; i < nrks; i++)
		if (!strcmp(rks[i].room, room) && rks[i].epoch > e)
			e = rks[i].epoch;
	return e;
}

static RoomKey *rkFind(const char *room, int epoch)
{
	rkFresh();
	for (int i = 0; i < nrks; i++)
		if (!strcmp(rks[i].room, room) && rks[i].epoch == epoch)
			return &rks[i];
	return NULL;
}

static RoomKey *rkStore(const char *room, int epoch, long day, const unsigned char key[32], const char *holders)
{
	RoomKey *k = rkFind(room, epoch);
	if (k && k->day < day) {	/* we hold an earlier day of the same chain: keep it */
		unsigned char c[32];
		if (chainAt(k, day, c) && !memcmp(c, key, 32)) {
			scopy(k->holders, sizeof k->holders, holders);
			rkSave();
			return k;
		}
	}
	if (!k) {
		if (nrks == caprks) {
			caprks = caprks ? caprks * 2 : 16;
			rks = realloc(rks, sizeof *rks * (size_t)caprks);
			if (!rks)
				abort();
		}
		k = &rks[nrks++];
		memset(k, 0, sizeof *k);
		scopy(k->room, sizeof k->room, room);
		k->epoch = epoch;
	}
	memcpy(k->key, key, 32);
	k->day = day;
	scopy(k->holders, sizeof k->holders, holders);
	rkSave();
	for (int i = 0; i < nconvs; i++)
		if (convs[i]->isRoom && !strcmp(convs[i]->name, room))
			convs[i]->keyEpoch = rkNewest(room);
	return k;
}

static void rkLoad(void)
{
	char path[600], line[2600];
	size_t bl = 0;
	rkPath(path, sizeof path);
	nrks = 0;
	unsigned char *rbuf = loadFile(path, &bl, NULL);
	FILE *f = rbuf ? fmemopen(rbuf, bl, "r") : NULL;
	while (f && fgets(line, sizeof line, f)) {
		char *fld[5] = { 0 }, *sv = NULL;
		int n = 0;
		line[strcspn(line, "\n")] = 0;
		for (char *t = strtok_r(line, "\t", &sv); t && n < 5; t = strtok_r(NULL, "\t", &sv))
			fld[n++] = t;
		unsigned char key[32];
		long day = today();
		if (n >= 3 && strlen(fld[2]) == 64) {	/* 0.6: room generation key holders */
			fld[4] = n > 3 ? fld[3] : NULL;
			fld[3] = fld[2];
			n = n > 3 ? 5 : 4;
		} else if (n >= 4)
			day = atol(fld[2]);
		if (n < 4 || atoi(fld[1]) < 1 || !unhex(key, 32, fld[3]))
			continue;
		if (nrks == caprks) {
			caprks = caprks ? caprks * 2 : 16;
			rks = realloc(rks, sizeof *rks * (size_t)caprks);
			if (!rks)
				abort();
		}
		RoomKey *k = &rks[nrks++];
		memset(k, 0, sizeof *k);
		level(k->room, sizeof k->room, fld[0], 1);
		k->epoch = atoi(fld[1]);
		k->day = day;
		memcpy(k->key, key, 32);
		scopy(k->holders, sizeof k->holders, n > 4 && fld[4] ? fld[4] : "");
	}
	if (f)
		fclose(f);
	if (rbuf) {
		memset(rbuf, 0, bl);
		free(rbuf);
	}
	changedOnDisk(path, &rkSeen);
	if (rkAdvance())
		rkSave();
	for (int i = 0; i < nconvs; i++)
		if (convs[i]->isRoom)
			convs[i]->keyEpoch = rkNewest(convs[i]->name);
}

static int holderHas(const char *holders, const char *uid)
{
	size_t n = strlen(uid);
	for (const char *p = holders; (p = strstr(p, uid)); p += n)
		if ((p == holders || p[-1] == ',') && (p[n] == ',' || !p[n]))
			return 1;
	return 0;
}

static void holderAdd(char *holders, size_t cap, const char *uid)
{
	if (holderHas(holders, uid) || strlen(holders) + strlen(uid) + 2 > cap)
		return;
	if (*holders)
		strcat(holders, ",");
	strcat(holders, uid);
}

/* our own other computers: they get copies of the direct messages we send */
static Peer selfPeer;
static void profToPeer(Peer *p);

static int knownVerified(const char *nick, const char *uid)
{
	knownFresh();
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick))
			return known[i].verified && !strcmp(known[i].uid, uid);
	return 0;
}

static int knownWasVerified(const char *nick)
{
	knownFresh();
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick))
			return known[i].verified;
	return 0;
}

static void knownMarkVerified(const char *nick, const char *uid, int on)
{
	knownFresh();
	knownSet(nick, uid);
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick))
			known[i].verified = on;
	knownSave();
}

/* -------------------------------------------------------------------- peers */

Peer *wq_peer(const char *uid)
{
	for (int i = 0; i < npeers; i++)
		if (!strcmp(peers[i].uid, uid))
			return &peers[i];
	return NULL;
}

/* the trusted holder of a nickname first */
Peer *wq_peer_nick(const char *nick)
{
	Peer *other = NULL;
	for (int i = 0; i < npeers; i++)
		if (!strcasecmp(peers[i].nick, nick)) {
			if (!peers[i].clash)
				return &peers[i];
			other = &peers[i];
		}
	return other;
}

/* ------------------------------------------------------------ conversations */

static void lists(void)
{
	if (wq_hooks.lists)
		wq_hooks.lists();
}

static void changed(Conv *c)
{
	if (wq_hooks.changed)
		wq_hooks.changed(c);
}

static void status(void)
{
	if (wq_hooks.status)
		wq_hooks.status();
}

static int noHist;	/* addMsg: do not write this one to history yet */
static int addPoll;	/* addMsg: the message being added is a poll with this many options */

static Msg *pushMsg(Conv *c)
{
	if (c->n == c->cap) {
		c->cap = c->cap ? c->cap * 2 : 64;
		Msg *m = realloc(c->m, sizeof(Msg) * (size_t)c->cap);
		if (!m)
			exit(1);
		c->m = m;
	}
	Msg *m = &c->m[c->n++];
	memset(m, 0, sizeof *m);
	return m;
}

Msg *wq_msg(Conv *c, const char *mid)
{
	for (int i = c && *mid ? c->n - 1 : -1; i >= 0; i--)
		if (!strcmp(c->m[i].mid, mid))
			return &c->m[i];
	return NULL;
}

Msg *wq_last(Conv *c, const char *uid, const char *nick)
{
	for (int i = c ? c->n - 1 : -1; i >= 0; i--) {
		Msg *m = &c->m[i];
		if (m->sys || m->deleted || !*m->mid)
			continue;
		if (uid && strcmp(m->uid, uid))
			continue;
		if (nick && strcasecmp(m->nick, nick))
			continue;
		return m;
	}
	return NULL;
}

/* ---- local history: one line per message or change, tab separated
 * ts  uid  nick  flags  mid  op  ref  text      (flags: bit 0 mine, bits 1-2 trust) */

static void historyPath(Conv *c, char *out, size_t n)
{
	char dir[512];
	spaceDir(dir, sizeof dir);
	snprintf(out, n, "%s/%s%s.log", dir, c->isRoom ? "room-" : "dm-", c->key + 1);
}

static void histWrite(Conv *c, long ts, const char *uid, const char *nick, int flags, const char *mid, const char *op,
		      const char *ref, const char *text)
{
	char path[600];
	if (!wq_keep_history)
		return;
	historyPath(c, path, sizeof path);
	char *line = NULL;
	size_t ll = 0;
	FILE *m = open_memstream(&line, &ll);
	fprintf(m, "%ld\t%s\t%s\t%d\t%s\t%s\t%s\t", ts, *uid ? uid : "-", *nick ? nick : "-", flags, *mid ? mid : "-",
		op && *op ? op : "-", ref && *ref ? ref : "-");
	for (const char *p = text; p && *p; p++)
		fputc(*p == '\n' || *p == '\t' || *p == '\r' ? ' ' : *p, m);
	fclose(m);
	char *enc = histEncode(line);
	free(line);
	mode_t old = umask(077);
	FILE *f = fopen(path, "a");
	umask(old);
	if (f) {
		fprintf(f, "%s\n", enc);
		fclose(f);
	}
	free(enc);
}

/* apply an edit, deletion or reaction to the message it refers to */
static int applyOp(Conv *c, const char *op, const char *ref, const char *uid, const char *nick, const char *text, int viaMod)
{
	Msg *t = wq_msg(c, ref);
	if (!t || t->sys)
		return 0;
	if (!strcmp(op, "edit")) {
		if (strcmp(t->uid, uid) || t->deleted)
			return 0;	/* only the author edits */
		free(t->text);
		t->text = xstrdup(text);
		t->edited = 1;
	} else if (!strcmp(op, "delete") || !strcmp(op, "moddelete")) {
		int author = !strcmp(t->uid, uid);
		if (!author && !viaMod && strcmp(op, "moddelete"))
			return 0;	/* only the author, or a moderator through the moderator topic */
		t->deleted = author ? 1 : 2;
		scopy(t->deletedBy, sizeof t->deletedBy, nick);
		free(t->text);
		t->text = xstrdup("");
		free(t->file);
		t->file = NULL;
		free(t->votes);
		t->votes = NULL;
		t->nvotes = 0;
		t->nreact = 0;
	} else if (!strcmp(op, "vote")) {	/* one vote each; a new one replaces the old */
		int choice = atoi(text);
		if (!t->poll || t->deleted || choice < 1 || choice > t->poll)
			return 0;
		int k;
		for (k = 0; k < t->nvotes && strcmp(t->votes[k].uid, uid); k++) ;
		if (k == t->nvotes) {
			if (t->nvotes >= 200)
				return 0;
			t->votes = realloc(t->votes, sizeof *t->votes * (size_t)(t->nvotes + 1));
			if (!t->votes)
				abort();
			t->nvotes++;
			scopy(t->votes[k].uid, sizeof t->votes[0].uid, uid);
		} else if (t->votes[k].choice == choice)
			return 0;
		scopy(t->votes[k].nick, sizeof t->votes[0].nick, nick);
		t->votes[k].choice = choice;
	} else if (!strcmp(op, "react")) {
		if (t->deleted || !*text)
			return 0;
		for (int i = 0; i < t->nreact; i++)	/* the same reaction again takes it back */
			if (!strcmp(t->react[i].uid, uid) && !strcmp(t->react[i].what, text)) {
				memmove(&t->react[i], &t->react[i + 1], sizeof(Reaction) * (size_t)(t->nreact - i - 1));
				t->nreact--;
				return 1;
			}
		if (t->nreact == 12)
			return 0;
		Reaction *r = &t->react[t->nreact++];
		scopy(r->what, sizeof r->what, text);
		scopy(r->uid, sizeof r->uid, uid);
		scopy(r->nick, sizeof r->nick, nick);
	} else
		return 0;
	return 1;
}

static void historyLoad(Conv *c)
{
	char path[600], raw[24000], line[12000];
	if (!wq_keep_history)
		return;
	historyPath(c, path, sizeof path);
	FILE *f = fopen(path, "r");
	if (!f)
		return;
	int total = 0;
	while (fgets(raw, sizeof raw, f))
		total++;
	rewind(f);
	for (int i = 0; fgets(raw, sizeof raw, f); i++) {
		if (i < total - HISTORY_LOAD * 2)
			continue;
		raw[strcspn(raw, "\n")] = 0;
		if (!histDecode(raw, line, sizeof line))
			continue;
		char *fld[8] = { 0 }, *s = line;
		int nf = 0;
		for (; nf < 8 && s; nf++) {
			fld[nf] = s;
			s = nf < 7 ? strchr(s, '\t') : NULL;
			if (s)
				*s++ = 0;
		}
		if (nf == 6) {	/* 0.4 format: ts uid nick flags mid text */
			fld[7] = fld[5];
			fld[5] = "-";
			fld[6] = "-";
		} else if (nf != 8)
			continue;
		const char *op = strcmp(fld[5], "-") ? fld[5] : "";
		const char *mid = strcmp(fld[4], "-") ? fld[4] : "";
		if (*op) {
			applyOp(c, op, fld[6], fld[1], fld[2], fld[7], 0);
			continue;
		}
		Msg *m = pushMsg(c);
		scopy(m->mid, sizeof m->mid, mid);
		if (strcmp(fld[6], "-"))
			scopy(m->ref, sizeof m->ref, fld[6]);
		m->ts = (time_t)atol(fld[0]);
		scopy(m->uid, sizeof m->uid, fld[1]);
		scopy(m->nick, sizeof m->nick, fld[2]);
		m->mine = atoi(fld[3]) & 1;
		m->trust = atoi(fld[3]) >> 1 & 3;
		m->poll = atoi(fld[3]) >> 4 & 15;
		m->acked = 1;
		m->text = xstrdup(fld[7]);
		const char *sv = strstr(m->text, ", saved as /");	/* pictures show again after a restart */
		if (sv)
			m->file = xstrdup(sv + 11);
		else if (m->mine && (sv = strstr(m->text, "), from /")))
			m->file = xstrdup(sv + 8);
	}
	fclose(f);
	for (int i = 1; i < c->n; i++) {	/* archive replays are appended late: order by time */
		Msg t = c->m[i];
		int j = i;
		for (; j > 0 && c->m[j - 1].ts > t.ts; j--)
			c->m[j] = c->m[j - 1];
		c->m[j] = t;
	}
	if (total > HISTORY_LOAD * 2 && c->n)	/* the file has more, further back than what is loaded */
		c->histFrom = c->m[0].ts;
}

Conv *wq_find(const char *key)
{
	for (int i = 0; i < nconvs; i++)
		if (!strcmp(convs[i]->key, key))
			return convs[i];
	return NULL;
}

static Conv *getConv(const char *key, const char *name)
{
	Conv *c = wq_find(key);
	if (c || nconvs >= 128)
		return c;
	c = xmalloc(sizeof *c);
	memset(c, 0, sizeof *c);
	scopy(c->key, sizeof c->key, key);
	scopy(c->name, sizeof c->name, name);
	c->isRoom = key[0] == '#';
	if (c->isRoom)
		c->keyEpoch = rkNewest(c->name);
	convs[nconvs++] = c;
	historyLoad(c);
	lists();
	return c;
}

Conv *wq_room(const char *room)
{
	char key[80], r[40];
	level(r, sizeof r, room, 1);
	if (!*r)
		return NULL;
	snprintf(key, sizeof key, "#%s", r);
	return getConv(key, r);
}

Conv *wq_dm(const char *uid, const char *nick)
{
	char key[80];
	snprintf(key, sizeof key, "@%s", uid);
	Conv *c = getConv(key, nick && *nick ? nick : uid);
	if (c && nick && *nick)
		scopy(c->name, sizeof c->name, nick);
	return c;
}

int wq_no_access(void)
{
	return noAccess;
}

int totalUnread(void)
{
	int n = 0;
	for (int i = 0; i < nconvs; i++)
		n += convs[i]->unread;
	return n;
}

void wq_seen(Conv *c)
{
	if (c && c->unread) {
		c->unread = 0;
		lists();
	}
	if (c) {
		pubRead(c);	/* our other computers stop counting it unread too */
		time_t last = 0;
		for (int i = c->n - 1; i >= 0 && !last; i--)
			if (!c->m[i].sys && !c->m[i].waiting)
				last = c->m[i].ts;
		pubSeen(c, last);	/* and the room sees how far we have read */
	}
}

static Msg *addMsg(Conv *c, const char *uid, const char *nick, const char *text, int mine, int sys, time_t burnAt,
		   const char *mid, int trust, const char *ref, time_t ts, int live)
{
	/* a replay older than anything loaded (browsing the archive) may already be in
	 * the history file further back: shown, not written again */
	int older = !live && ts && c->histFrom && ts < c->histFrom;
	Msg *m = pushMsg(c);
	scopy(m->mid, sizeof m->mid, mid);
	scopy(m->ref, sizeof m->ref, ref);
	m->trust = trust;
	m->poll = addPoll;
	scopy(m->uid, sizeof m->uid, uid);
	scopy(m->nick, sizeof m->nick, nick);
	m->text = xstrdup(text);
	const char *sv = sys ? NULL : strstr(text, ", saved as /");
	if (sv)
		m->file = xstrdup(sv + 11);
	else if (!sys && mine && (sv = strstr(text, "), from /")))
		m->file = xstrdup(sv + 8);
	m->ts = ts ? ts : time(NULL);
	m->mine = mine;
	m->sys = sys;
	m->burnAt = burnAt;
	m->acked = live ? 0 : 1;
	if (!sys && !burnAt && !noHist && !older)
		histWrite(c, (long)m->ts, uid, nick, mine | trust << 1 | addPoll << 4, mid, NULL, ref, text);
	if (!live) {	/* a replay from an archive: slot it in by time */
		Msg t = *m;
		int j = c->n - 1;
		for (; j > 0 && c->m[j - 1].ts > t.ts; j--)
			c->m[j] = c->m[j - 1];
		c->m[j] = t;
		m = &c->m[j];
	}
	if (wq_hooks.msg)
		wq_hooks.msg(c, m, live);
	return m;
}

void wq_sys(Conv *c, const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	if (!c)
		c = cur;
	if (!c && nconvs)
		c = convs[0];
	if (c) {
		Msg *m = addMsg(c, "", "", buf, 0, 1, 0, "", 0, "", 0, 1);
		m->acked = 1;
	} else
		fprintf(stderr, "%s\n", buf);
}

/* ---------------------------------------------------------------- MQTT plumbing */

static mosquitto_property *idProps(const char *mid)
{
	mosquitto_property *p = NULL;
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "uid", myUid);
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "nick", myNick);
	if (mid)
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "mid", mid);
	return p;
}

static void textProps(mosquitto_property **p)
{
	mosquitto_property_add_byte(p, MQTT_PROP_PAYLOAD_FORMAT_INDICATOR, 1);
	mosquitto_property_add_string(p, MQTT_PROP_CONTENT_TYPE, "text/plain");
}

/* sign and attach our key; receivers check the sender without any lookup.
 * ctx says where it goes (room, recipient, status); extra holds key material. */
static void signProps(mosquitto_property **p, const char *mid, const char *ctx, const char *op, const char *ref,
		      const char *extra, const void *payload, int len)
{
	char sig[129], ts[24];
	snprintf(ts, sizeof ts, "%ld", now_());
	const char *f[] = { "wmqtt1", mid, ctx, myXk, ts, op ? op : "", ref ? ref : "", extra ? extra : "" };
	signHex(sig, f, 8, payload, (size_t)len);
	mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "ts", ts);
	mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "pk", myPk);
	mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "xk", myXk);
	if (op && *op)
		mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "op", op);
	if (ref && *ref)
		mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "ref", ref);
	mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "sig", sig);
}

/* publish and free the property list.  alias=1 lets a QoS 0 topic be sent
 * as a two byte topic alias after its first use on this connection. */
static int pubn(const char *topic, const void *payload, int len, int qos, int retain, mosquitto_property *p, int *mid, int alias)
{
	int rc = MOSQ_ERR_NO_CONN;
	if (mosq) {
		const char *t = topic;
		if (alias && qos == 0 && !retain && connState == 2 && aliasMax > 0) {
			int i;
			for (i = 0; i < nAlias && strcmp(aliasTopic[i], topic); i++) ;
			if (i < nAlias) {
				t = NULL;
				mosquitto_property_add_int16(&p, MQTT_PROP_TOPIC_ALIAS, (uint16_t)(i + 1));
			} else if (nAlias < 8 && nAlias < aliasMax && strlen(topic) < sizeof aliasTopic[0]) {
				strcpy(aliasTopic[nAlias++], topic);
				mosquitto_property_add_int16(&p, MQTT_PROP_TOPIC_ALIAS, (uint16_t)nAlias);
			}
		}
		rc = mosquitto_publish_v5(mosq, mid, t, payload ? len : 0, payload, qos, retain, p);
	}
	mosquitto_property_free_all(&p);
	return rc;
}

static int pub(const char *topic, const char *payload, int qos, int retain, mosquitto_property *p, int *mid, int alias)
{
	return pubn(topic, payload, payload ? (int)strlen(payload) : 0, qos, retain, p, mid, alias);
}

static int sub(const char *filter, int qos, int opts, int id)
{
	int mid = 0;
	mosquitto_property *p = NULL;
	if (subIdAvail)
		mosquitto_property_add_varint(&p, MQTT_PROP_SUBSCRIPTION_IDENTIFIER, (uint32_t)id);
	mosquitto_subscribe_v5(mosq, &mid, filter, qos, opts, p);
	mosquitto_property_free_all(&p);
	return mid;
}

static void subRoom(Conv *c, int on)
{
	static const char *leaf[] = { "msg", "pin", "typing/+", "mod", "lock", "sticker/+", "seen/+" };
	static const int ids[] = { SUB_ROOMMSG, SUB_PIN, SUB_TYPING, SUB_MOD, SUB_LOCK, SUB_STICKER, SUB_SEEN };
	char t[200];
	for (int i = 0; i < 7; i++) {
		snprintf(t, sizeof t, "%s/room/%s/%s", base, c->name, leaf[i]);
		if (!on) {
			mosquitto_unsubscribe_v5(mosq, NULL, t, NULL);
			continue;
		}
		/* No Local: the broker does not echo our own lines back to us */
		int opts = i == 1 || i == 4 || i == 5 || i == 6 ? MQTT_SUB_OPT_SEND_RETAIN_ALWAYS : MQTT_SUB_OPT_NO_LOCAL | MQTT_SUB_OPT_SEND_RETAIN_NEVER;
		int mid = sub(t, i == 2 ? 0 : 1, opts, ids[i]);
		if (i == 0) {	/* remember it: a refusal means the room is private */
			subMids[nSubMids % 64].mid = mid;
			scopy(subMids[nSubMids % 64].key, sizeof subMids[0].key, c->key);
			nSubMids++;
		}
	}
}

static void subscribeAll(void)
{
	char t[200];
	snprintf(t, sizeof t, "%s/presence/+/+", base);	/* person / computer */
	spaceSubMid = sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_PRESENCE);
	noAccess = refusalsNoted = 0;
	snprintf(t, sizeof t, "%s/room/+/meta", base);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_META);
	snprintf(t, sizeof t, "%s/user/%s/#", base, myUid);
	sub(t, 2, MQTT_SUB_OPT_SEND_RETAIN_NEVER, SUB_INBOX);
	snprintf(t, sizeof t, "%s/name/+", base);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_NAME);
	snprintf(t, sizeof t, "%s/profile/+", base);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_PROFILE);
	snprintf(t, sizeof t, "%s/avatar/+", base);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_AVATAR);
	snprintf(t, sizeof t, "%s/read/%s/+", base, myUid);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_READ);
	snprintf(t, sizeof t, "%s/report", base);	/* only moderators are allowed this one */
	wq_is_moderator = 0;
	reportSubMid = sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_NEVER, SUB_REPORT);
	for (int i = 0; i < nconvs; i++)
		if (convs[i]->isRoom && convs[i]->joined)
			subRoom(convs[i], 1);
	subsDone = 1;
}

/* presence carries our current prekey and its place in the order of our presence updates */
static mosquitto_property *presenceProps(const char *word, long seq)
{
	char extra[200], cs[24], ss[24];
	Prekey *k = nprek ? &prek[nprek - 1] : NULL;
	snprintf(cs, sizeof cs, "%ld", connTime);
	snprintf(ss, sizeof ss, "%ld", seq);
	snprintf(extra, sizeof extra, "%s:%s:%s:%s:%s", myDevice, cs, ss, k ? k->id : "", k ? k->pub : "");
	mosquitto_property *p = idProps("presence");
	textProps(&p);
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "dev", myDevice);
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "conn", cs);
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "seq", ss);
	if (k) {
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "preid", k->id);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "pre", k->pub);
	}
	signProps(&p, "presence", myNick, NULL, NULL, extra, word, (int)strlen(word));
	return p;
}

static void publishPresence(int st)
{
	char t[200];
	const char *word = st == ST_ON ? "online" : st == ST_AWAY ? "away" : "offline";
	if (wq_quiet) {
		stopAcked = 1;
		return;
	}
	mosquitto_property *p = presenceProps(word, ++presSeq);
	if (st == ST_OFF)	/* stale "offline" records clean themselves up */
		mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, SESSION_EXPIRY);
	snprintf(t, sizeof t, "%s/presence/%s/%s", base, myUid, myDevice);
	pub(t, word, 1, 1, p, st == ST_OFF ? &stopMid : NULL, 0);
}

/* Last Will: if we vanish, the broker marks us offline after a short grace period.
 * Set again before each connection, so it belongs to that connection. */
static void setWill(void)
{
	char t[200];
	connTime = (long)time(NULL);
	presSeq = 0;
	if (wq_quiet)
		return;
	mosquitto_property *wp = presenceProps("offline", SEQ_WILL);
	mosquitto_property_add_int32(&wp, MQTT_PROP_WILL_DELAY_INTERVAL, WILL_DELAY);
	mosquitto_property_add_int32(&wp, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, SESSION_EXPIRY);
	snprintf(t, sizeof t, "%s/presence/%s/%s", base, myUid, myDevice);
	if (mosquitto_will_set_v5(mosq, t, 7, "offline", 1, true, wp))
		mosquitto_property_free_all(&wp);
}

void wq_presence(int st)
{
	myStatus = st;
	if (connState == 2)
		publishPresence(st);
	status();
}

/* signed room state (topic line, pin), sealed when the space has a passphrase */
static void pubState(Conv *c, const char *what, const char *text)
{
	char t[200];
	if (!c || !c->isRoom)
		return;
	snprintf(t, sizeof t, "%s/room/%s/%s", base, c->name, what);
	mosquitto_property *p = idProps(what);
	if (text && *text && haveSpaceKey) {
		int n;
		unsigned char *ct = seal(spaceKey, what, text, (int)strlen(text), &n);
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, CT_SPACE);
		signProps(&p, what, c->key, NULL, NULL, NULL, ct, n);
		pubn(t, ct, n, 1, 1, p, NULL, 0);
		free(ct);
	} else {
		textProps(&p);
		int n = text ? (int)strlen(text) : 0;
		signProps(&p, what, c->key, NULL, NULL, NULL, text, n);
		pubn(t, n ? text : NULL, n, 1, 1, p, NULL, 0);	/* empty retained payload deletes it */
	}
}

void wq_set_topic(Conv *c, const char *text)
{
	pubState(c, "meta", text);
}

void wq_set_pin(Conv *c, const char *text)
{
	pubState(c, "pin", text);
}

/* Ask for what a room said since our last line.  Archive services listen on
 * a shared subscription, so exactly one of them answers each request. */
static int requestRange(Conv *c, long since, long until)
{
	char t[200], rt[200], num[24];
	if (connState != 2 || !c->isRoom || !c->joined || c->denied)
		return 0;
	mosquitto_property *p = idProps(NULL);
	snprintf(num, sizeof num, "%ld", since);
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "since", num);
	if (until) {	/* archives before 0.9 ignore it and send the newest lines since then */
		snprintf(num, sizeof num, "%ld", until);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "until", num);
	}
	snprintf(rt, sizeof rt, "%s/user/%s/hist", base, myUid);
	mosquitto_property_add_string(&p, MQTT_PROP_RESPONSE_TOPIC, rt);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 30);
	snprintf(t, sizeof t, "%s/svc/history", base);
	return pub(t, c->name, 1, 0, p, NULL, 0) == 0;
}

static void requestHistory(Conv *c)
{
	long last = 0;
	if (!wq_want_history)
		return;
	for (int i = c->n - 1; i >= 0 && !last; i--)
		if (!c->m[i].sys)
			last = (long)c->m[i].ts;
	requestRange(c, last, 0);
}

int wq_request_range(Conv *c, time_t since, time_t until)
{
	return c ? requestRange(c, (long)since, (long)until) : 0;
}

/* ------------------------------------------------------------ receiving */

typedef struct {
	char uid[20], nick[40], mid[24], pk[65], xk[65], sig[129], room[40], file[80];
	char ts[24], op[12], ref[24], eph[65], preid[20], pre[65], conn[24], seq[24], dev[16];
	char fid[24], sha[65], epoch[24], to[20], wraps[2400], rooms[400];
	int burn, part, parts, poll;
	long size;
} Hdr;

static int sendItem(Conv *c, const char *op, const char *ref, const void *data, int dlen, const Hdr *fx, int burn, int asMod,
		    char mid[24], int *pmid);
static void msgExtra(const Hdr *h, char *out, size_t n);
static int fileSha(const char *path, char out[65], long *size);
static void uploadPump(void);
static int nuploads;


static void readHdr(const mosquitto_property *props, Hdr *h)
{
	const mosquitto_property *it = props;
	char *k, *v;
	memset(h, 0, sizeof *h);
	/* skip_first must be false exactly once, or a list that starts with a user property never advances */
	for (int first = 1; (it = mosquitto_property_read_string_pair(it, MQTT_PROP_USER_PROPERTY, &k, &v, !first)); first = 0) {
		struct { const char *name; char *dst; size_t n; } f[] = {
			{ "nick", h->nick, sizeof h->nick }, { "mid", h->mid, sizeof h->mid }, { "pk", h->pk, sizeof h->pk },
			{ "xk", h->xk, sizeof h->xk }, { "sig", h->sig, sizeof h->sig }, { "file", h->file, sizeof h->file },
			{ "ts", h->ts, sizeof h->ts }, { "op", h->op, sizeof h->op }, { "ref", h->ref, sizeof h->ref },
			{ "eph", h->eph, sizeof h->eph }, { "preid", h->preid, sizeof h->preid }, { "pre", h->pre, sizeof h->pre },
			{ "conn", h->conn, sizeof h->conn }, { "seq", h->seq, sizeof h->seq }, { "dev", h->dev, sizeof h->dev },
			{ "fid", h->fid, sizeof h->fid }, { "sha", h->sha, sizeof h->sha }, { "epoch", h->epoch, sizeof h->epoch },
			{ "wraps", h->wraps, sizeof h->wraps }, { "to", h->to, sizeof h->to }, { "rooms", h->rooms, sizeof h->rooms },
		};
		if (!strcmp(k, "uid"))
			level(h->uid, sizeof h->uid, v, 0);
		else if (!strcmp(k, "room"))
			level(h->room, sizeof h->room, v, 1);
		else if (!strcmp(k, "burn"))
			h->burn = atoi(v);
		else if (!strcmp(k, "part"))
			h->part = atoi(v);
		else if (!strcmp(k, "parts"))
			h->parts = atoi(v);
		else if (!strcmp(k, "poll"))
			h->poll = atoi(v);
		else if (!strcmp(k, "size"))
			h->size = atol(v);
		else
			for (size_t i = 0; i < sizeof f / sizeof f[0]; i++)
				if (!strcmp(k, f[i].name))
					scopy(f[i].dst, f[i].n, v);
		free(k);
		free(v);
	}
	/* a nickname is shown as text: no control characters */
	for (char *p = h->nick; *p; p++)
		if ((unsigned char)*p < 32)
			*p = '?';
}

/* check who sent it.  Returns a TRUST_ value; *stale is set for a live message older than any queue keeps one. */
static int checkSender(const Hdr *h, const char *mid, const char *ctx, const char *extra, const void *payload, int len, int *stale)
{
	char u[20];
	*stale = 0;
	uidOf(h->pk, u);
	const char *f[] = { "wmqtt1", mid, ctx, h->xk, h->ts, h->op, h->ref, extra };
	if (!*h->sig || !*u || strcmp(u, h->uid) || !verifyHex(h->pk, h->sig, f, 8, payload, (size_t)len))
		return TRUST_UNSIGNED;
	long ts = atol(h->ts), now = now_();
	if (ts < now - MSG_EXPIRY - CLOCK_SLACK)
		*stale = 1;
	if (knownCheck(h->nick, h->uid))
		return TRUST_CLASH;
	if (ts > now + CLOCK_SLACK)
		return TRUST_CLOCK;
	return TRUST_OK;
}

/* payload as plain bytes, opened with the right key; NULL and a reason if it cannot be */
static unsigned char *openBytes(const struct mosquitto_message *msg, const mosquitto_property *props, const char *aad,
				const Hdr *h, int *len, const char **why)
{
	char *ct = NULL;
	unsigned char key[32], *out = NULL;
	mosquitto_property_read_string(props, MQTT_PROP_CONTENT_TYPE, &ct, false);
	*why = "";
	*len = 0;
	if (ct && !strcmp(ct, CT_SPACE)) {
		if (haveSpaceKey)
			out = unseal(spaceKey, aad, msg->payload, msg->payloadlen, len);
		if (!out)
			*why = haveSpaceKey ? "[encrypted with a different passphrase]" : "[encrypted: enter the space passphrase]";
	} else if (ct && !strcmp(ct, CT_ROOM)) {
		RoomKey *k = rkFind(aad + 1, atoi(h->epoch));
		const char *dot = strchr(h->epoch, '.');
		unsigned char dk[32];
		int have = k && dot && dayKey(k, atol(dot + 1), dk);
		if (have)
			out = unseal(dk, aad, msg->payload, msg->payloadlen, len);
		memset(dk, 0, sizeof dk);
		if (!out)
			*why = have ? "[could not decrypt this locked-room message]" : k ? "[locked room: this day's key was forgotten or not given to you]"
				: "[locked room: you do not have the key for this message]";
	} else if (ct && !strcmp(ct, CT_DM)) {
		/* find the wrap made for one of this computer's prekeys, open the content key, then the message */
		unsigned char eph[32];
		int haveKey = 0;
		char w[2400], *sv = NULL;
		scopy(w, sizeof w, h->wraps);
		for (char *e = strtok_r(w, ",", &sv); e && !haveKey && unhex(eph, 32, h->eph); e = strtok_r(NULL, ",", &sv)) {
			char *eq = strchr(e, '=');
			if (!eq)
				continue;
			*eq++ = 0;
			Prekey *k = prekFind(e);
			unsigned char secret[32], wk[32], wb[128];
			size_t wl = strlen(eq) / 2;
			if (!k || wl > sizeof wb || !unhex(wb, wl, eq) || !x25519(k->priv, eph, secret))
				continue;
			fsKdf(secret, h->eph, k->pub, h->uid, myUid, wk);
			int kl;
			unsigned char *kk = unseal(wk, "wmqtt-wrap", wb, (int)wl, &kl);
			if (kk && kl == 32) {
				memcpy(key, kk, 32);
				haveKey = 1;
			}
			free(kk);
			memset(wk, 0, sizeof wk);
			memset(secret, 0, sizeof secret);
		}
		if (haveKey) {
			out = unseal(key, aad, msg->payload, msg->payloadlen, len);
			memset(key, 0, sizeof key);
		}
		if (!out)
			*why = haveKey ? "[could not decrypt this direct message]"
				: "[this direct message was not sealed for this computer, or its key has since been destroyed]";
	} else if (ct && !strncmp(ct, "application/vnd.wmqtt", 21)) {
		*why = "[sent by a different WMQtt version]";
	} else {
		out = xmalloc((size_t)msg->payloadlen + 1);
		if (msg->payloadlen)
			memcpy(out, msg->payload, (size_t)msg->payloadlen);
		out[msg->payloadlen] = 0;
		*len = msg->payloadlen;
	}
	free(ct);
	return out;
}

static char *openText(const struct mosquitto_message *msg, const mosquitto_property *props, const char *aad, const Hdr *h)
{
	int n;
	const char *why;
	unsigned char *b = openBytes(msg, props, aad, h, &n, &why);
	if (!b)
		return xstrdup(why);
	for (int i = 0; i < n; i++)	/* text is shown, not run: tabs and control characters become spaces */
		if (b[i] < 32 && b[i] != '\n')
			b[i] = ' ';
	return (char *)b;
}

/* a file someone sent: saved under ~/GNUstep/Library/WMQtt/<space>/files, never opened */
static char *receiveFile(const struct mosquitto_message *msg, const mosquitto_property *props, const Hdr *h, const char *ctx, int trust)
{
	char name[64], path[700], size[24], buf[1000];
	int n = 0;
	const char *why;
	safeName(name, sizeof name, h->file);
	if (trust == TRUST_UNSIGNED) {
		snprintf(buf, sizeof buf, "tried to send the file %s. Not saved, because the message is not signed.", name);
		return xstrdup(buf);
	}
	unsigned char *b = openBytes(msg, props, ctx, h, &n, &why);
	if (!b) {
		snprintf(buf, sizeof buf, "sent the file %s %s", name, why);
		return xstrdup(buf);
	}
	spaceDir(path, sizeof path);
	strncat(path, "/files", sizeof path - strlen(path) - 1);
	mkdir(path, 0700);
	char mid[24];
	level(mid, sizeof mid, h->mid, 0);
	snprintf(path + strlen(path), sizeof path - strlen(path), "/%s-%s", mid, name);
	FILE *f = fopen(path, "wb");
	sizeText(size, sizeof size, n);
	if (f && fwrite(b, 1, (size_t)n, f) == (size_t)n)
		snprintf(buf, sizeof buf, "sent the file %s (%s), saved as %s", name, size, path);
	else
		snprintf(buf, sizeof buf, "sent the file %s (%s), but it could not be saved", name, size);
	if (f)
		fclose(f);
	free(b);
	return xstrdup(buf);
}

static int ownUserTopic(const char *t, const char *leaf)
{
	char pre[128];
	snprintf(pre, sizeof pre, "%s/user/", base);
	return t && !strncmp(t, pre, strlen(pre)) && endsWith(t, leaf) && !strpbrk(t, "+#");
}

static time_t lastDropNote;


/* one part of a big file: written into place in <fid>-<name>.part, which parts are here kept in .got */
static void receiveChunk(Conv *c, const struct mosquitto_message *msg, const mosquitto_property *props, const Hdr *h,
			 const char *ctx, int trust, int live)
{
	char name[64], fid[24], dir[600], fin[720], part[760], got[760], mid[28], size[24], buf[1000];
	safeName(name, sizeof name, h->file);
	level(fid, sizeof fid, h->fid, 0);
	long expect = h->size;
	int parts = h->parts, idx = h->part;
	if (trust == TRUST_UNSIGNED || strlen(fid) < 8 || expect <= 0 || expect > FILE_MAX ||
	    parts != (int)((expect + CHUNK - 1) / CHUNK) || idx < 0 || idx >= parts || strlen(h->sha) != 64)
		return;
	spaceDir(dir, sizeof dir);
	strncat(dir, "/files", sizeof dir - strlen(dir) - 1);
	mkdir(dir, 0700);
	snprintf(fin, sizeof fin, "%s/%s-%s", dir, fid, name);
	/* the parts in progress belong to their sender: nobody else's can be written into them */
	char who[20];
	level(who, sizeof who, h->uid, 0);
	snprintf(part, sizeof part, "%s.%s.part", fin, who);
	snprintf(got, sizeof got, "%s.%s.got", fin, who);
	snprintf(mid, sizeof mid, "f%s", fid);
	struct stat st;
	if (!stat(fin, &st))
		return;		/* already complete: a replay */
	Msg *m = wq_msg(c, mid);
	if (m && strcmp(m->uid, h->uid))
		return;		/* someone else's file id */
	sizeText(size, sizeof size, (int)expect);
	if (!m) {
		snprintf(buf, sizeof buf, "sent the file %s (%s)", name, size);
		noHist = 1;
		m = addMsg(c, h->uid, h->nick, buf, !strcmp(h->uid, myUid) && trust == TRUST_OK, 0, 0, mid, trust, "",
			   live ? 0 : (time_t)atol(h->ts), live);
		noHist = 0;
		m->parts = parts;
	}
	int n;
	const char *why;
	unsigned char *b = openBytes(msg, props, ctx, h, &n, &why);
	long want = expect - (long)idx * CHUNK;
	if (want > CHUNK)
		want = CHUNK;
	if (!b || n != want) {
		if (!b && !m->partsGot) {
			snprintf(buf, sizeof buf, "sent the file %s %s", name, why);
			free(m->text);
			m->text = xstrdup(buf);
			m->parts = 0;
			changed(c);
		}
		free(b);
		return;
	}
	unsigned char *have = xmalloc((size_t)parts);
	memset(have, 0, (size_t)parts);
	FILE *g = fopen(got, "rb");
	if (g) {
		if (fread(have, 1, (size_t)parts, g)) {}
		fclose(g);
	}
	if (!have[idx]) {
		mode_t old = umask(077);
		FILE *f = fopen(part, "r+b");
		if (!f)
			f = fopen(part, "w+b");
		umask(old);
		int ok = f && !fseek(f, (long)idx * CHUNK, SEEK_SET) && fwrite(b, 1, (size_t)n, f) == (size_t)n;
		if (f && fclose(f))
			ok = 0;
		if (ok) {
			have[idx] = 1;
			if ((g = fopen(got, "wb"))) {
				fwrite(have, 1, (size_t)parts, g);
				fclose(g);
			}
		}
		int count = 0;
		for (int i = 0; i < parts; i++)
			count += have[i];
		m->partsGot = count;
		m->parts = parts;
		if (count == parts) {
			char sha[65];
			long sz;
			if (fileSha(part, sha, &sz) && sz == expect && !strcmp(sha, h->sha) && !rename(part, fin)) {
				snprintf(buf, sizeof buf, "sent the file %s (%s), saved as %s", name, size, fin);
				free(m->file);
				m->file = xstrdup(fin);
			} else {
				unlink(part);
				snprintf(buf, sizeof buf, "sent the file %s (%s), but it arrived damaged and was deleted", name, size);
			}
			unlink(got);
			free(m->text);
			m->text = xstrdup(buf);
			m->parts = 0;
			histWrite(c, (long)m->ts, m->uid, m->nick, m->mine | m->trust << 1, m->mid, NULL, "", buf);
			if (wq_hooks.msg)
				wq_hooks.msg(c, m, live);
			if (live && m->file && !m->mine && wq_hooks.event)
				wq_hooks.event(c, "file");
		}
		changed(c);
	}
	free(have);
	free(b);
}

/* someone gave us (or our other computer passed on) the key of a locked room: "generation:key:holders" */
static void takeRoomKey(const Hdr *h, const char *text)
{
	char room[40], hold[2200] = "";
	unsigned char key[32];
	level(room, sizeof room, h->ref, 1);
	/* "generation:day:key:holders" (0.6 sent "generation:key:holders") */
	const char *a = strchr(text, ':'), *b = a ? strchr(a + 1, ':') : NULL;
	int epoch = atoi(text);
	long day = today();
	if (a && b && b - a - 1 < 64) {
		day = atol(a + 1);
		a = b;
		b = strchr(a + 1, ':');
	}
	if (!*room || !a || epoch < 1 || (b ? b - a - 1 : (long)strlen(a + 1)) != 64)
		return;
	char hx[65];
	memcpy(hx, a + 1, 64);
	hx[64] = 0;
	if (!unhex(key, 32, hx))
		return;
	if (b)
		scopy(hold, sizeof hold, b + 1);
	for (char *p = hold; *p; p++)	/* uids and commas only */
		if (!isxdigit((unsigned char)*p) && *p != ',')
			*p = ',';
	RoomKey *old = rkFind(room, epoch);
	int fresh = !old, newest = rkNewest(room);
	RoomKey *curk = newest ? rkFind(room, newest) : NULL;
	char ck0[80];
	snprintf(ck0, sizeof ck0, "#%s", room);
	if (curk && strcmp(h->uid, myUid) && !holderHas(curk->holders, h->uid)) {
		/* someone outside the room's current key holders: never let them replace or add a
		 * generation, or we would seal the room's messages with a key they chose */
		wq_sys(wq_find(ck0) ? wq_find(ck0) : cur, "Ignored a key for #%s from %s, who does not hold its current key.", room, h->nick);
		return;
	}
	if (old) {	/* the same generation again: only the holders list may change, never the key */
		unsigned char c1[32];
		int same = chainAt(old, day > old->day ? day : old->day, c1) && (day < old->day || !memcmp(c1, key, 32));
		memset(c1, 0, sizeof c1);
		if (!same && day >= old->day) {
			wq_sys(wq_find(ck0) ? wq_find(ck0) : cur, "Ignored a different key for #%s generation %d from %s.", room, epoch, h->nick);
			return;
		}
		scopy(old->holders, sizeof old->holders, hold);
		rkSave();
		return;
	}
	rkStore(room, epoch, day, key, hold);
	char ck[80];
	snprintf(ck, sizeof ck, "#%s", room);
	Conv *c = wq_find(ck);
	if (fresh && strcmp(h->uid, myUid) && wq_hooks.event)
		wq_hooks.event(c ? c : cur, "key");
	if (fresh && strcmp(h->uid, myUid))
		wq_sys(c ? c : cur, "%s gave you the key to the locked room #%s (generation %d).%s", h->nick, room, epoch,
		       c && c->joined ? "" : " /join it to read along.");
	if (c)
		changed(c);
	lists();
}


/* a chat item arrived: a message, or a change to one.  live = 0 for an archive replay. */
static void chatArrived(Conv *c, const struct mosquitto_message *msg, const mosquitto_property *props,
			const Hdr *h, const char *ctx, int live, int viaMod)
{
	char extra[3000];
	int stale;
	if (isIgnored(h->uid))
		return;		/* nothing from them, not even their changes */
	if (live && strcmp(h->uid, myUid) && !*h->fid && flooding(h->uid, *h->nick ? h->nick : "someone", c))
		return;
	msgExtra(h, extra, sizeof extra);
	int trust = checkSender(h, h->mid, ctx, extra, msg->payload, msg->payloadlen, &stale);
	if (live && stale) {	/* signed long ago, delivered now: a replay */
		if (time(NULL) - lastDropNote > 60) {
			wq_sys(c, "Dropped an old message from %s that was sent again (possible replay).", *h->nick ? h->nick : "someone");
			lastDropNote = time(NULL);
		}
		return;
	}
	if (*h->op) {
		/* changes need a verified sender; the target and author rules are in applyOp */
		if (trust != TRUST_OK && trust != TRUST_CLOCK)
			return;
		if (!strcmp(h->op, "roomkey")) {	/* only ever inside a direct message */
			if (ctx[0] == '@' && !viaMod) {
				char *text = openText(msg, props, ctx, h);
				takeRoomKey(h, text);
				free(text);
			}
			return;
		}
		if (viaMod && strcmp(h->op, "delete"))
			return;
		char *text = openText(msg, props, ctx, h);
		const char *op = viaMod ? "moddelete" : h->op;
		if (applyOp(c, op, h->ref, h->uid, h->nick, text, viaMod)) {
			histWrite(c, atol(h->ts), h->uid, h->nick, 0, h->mid, op, h->ref, text);
			changed(c);
		}
		free(text);
		return;
	}
	if (viaMod)
		return;
	if (*h->fid && h->parts) {
		receiveChunk(c, msg, props, h, ctx, trust, live);
		return;
	}
	for (int j = c->n - 1; j >= 0 && (!live || j > c->n - 300); j--)	/* QoS 1 may deliver twice */
		if (*h->mid && !strcmp(c->m[j].mid, h->mid))
			return;
	char *text = *h->file ? receiveFile(msg, props, h, ctx, trust) : openText(msg, props, ctx, h);
	time_t burnAt = 0;
	if (h->burn && live) {	/* the broker forwards the lifetime that is left */
		uint32_t left = (uint32_t)h->burn;
		mosquitto_property_read_int32(props, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, &left, false);
		burnAt = time(NULL) + (time_t)left;
	}
	int mine = !strcmp(h->uid, myUid) && trust == TRUST_OK;
	time_t ts = live ? 0 : (time_t)atol(h->ts);
	addPoll = h->poll >= 2 && h->poll <= 10 && !*h->file ? h->poll : 0;
	Msg *added = addMsg(c, h->uid, h->nick, text, mine, 0, burnAt, h->mid, trust, h->ref, ts, live);
	addPoll = 0;
	free(text);
	if (live && added->file && !mine && wq_hooks.event)
		wq_hooks.event(c, "file");
	if (!live)
		return;
	c->typingUntil = 0;

	/* delivery receipt: reply on the sender's response topic, echoing the correlation data */
	char *rt = NULL;
	void *corr = NULL;
	uint16_t clen = 0;
	mosquitto_property_read_string(props, MQTT_PROP_RESPONSE_TOPIC, &rt, false);
	mosquitto_property_read_binary(props, MQTT_PROP_CORRELATION_DATA, &corr, &clen, false);
	if (ownUserTopic(rt, "/ack") && corr) {
		mosquitto_property *p = idProps(NULL);
		mosquitto_property_add_binary(&p, MQTT_PROP_CORRELATION_DATA, corr, clen);
		mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 3600);
		pub(rt, NULL, 1, 0, p, NULL, 0);
	}
	free(rt);
	free(corr);
}

static int bestStatus(Peer *p)
{
	int st = ST_OFF;
	for (int i = 0; i < p->ndev; i++)
		if (p->dev[i].status == ST_ON || (p->dev[i].status == ST_AWAY && st == ST_OFF))
			st = p->dev[i].status;
	return st;
}

/* presence of one of someone's computers */
static void onPresence(const struct mosquitto_message *msg, const Hdr *h, const char *uid, const char *devTopic, const char *body)
{
	char u[20], extra[240], dev[12];
	int stale;
	level(dev, sizeof dev, devTopic, 1);
	int self = !strcmp(uid, myUid);
	if (!*dev || (self && !strcmp(dev, myDevice)))
		return;
	/* presence must be signed by the key the uid is derived from; anything else is dropped */
	uidOf(h->pk, u);
	snprintf(extra, sizeof extra, "%s:%s:%s:%s:%s", h->dev, h->conn, h->seq, h->preid, h->pre);
	if (!*u || strcmp(u, uid) || strcmp(h->uid, uid) || strcmp(h->dev, dev) ||
	    checkSender(h, "presence", h->nick, extra, msg->payload, msg->payloadlen, &stale) == TRUST_UNSIGNED)
		return;
	long cn = atol(h->conn), sq = atol(h->seq);
	int st = !strcmp(body, "online") ? ST_ON : !strcmp(body, "away") ? ST_AWAY : ST_OFF;
	Peer *p = self ? &selfPeer : wq_peer(uid);
	if (self && !*p->uid)
		scopy(p->uid, sizeof p->uid, myUid);
	if (!p) {
		if (st == ST_OFF && !*h->pre)
			return;
		if (npeers >= 256)
			return;
		p = &peers[npeers++];
		memset(p, 0, sizeof *p);
		scopy(p->uid, sizeof p->uid, uid);
		if (!self)
			profToPeer(p);
	}
	Device *d = NULL;
	for (int i = 0; i < p->ndev; i++)
		if (!strcmp(p->dev[i].dev, dev))
			d = &p->dev[i];
	if (d && (cn < d->conn || (cn == d->conn && sq <= d->seq)))
		return;		/* older than what we know: out of order, or replayed */
	if (!d) {
		if (p->ndev == 8) {	/* forget the computer heard from longest ago */
			int old = 0;
			for (int i = 1; i < 8; i++)
				if (p->dev[i].conn < p->dev[old].conn)
					old = i;
			p->dev[old] = p->dev[--p->ndev];
		}
		d = &p->dev[p->ndev++];
		memset(d, 0, sizeof *d);
		scopy(d->dev, sizeof d->dev, dev);
	}
	int before = p->status;
	d->conn = cn;
	d->seq = sq;
	d->status = st;
	if (*h->pre) {
		scopy(d->pre, sizeof d->pre, h->pre);
		scopy(d->preid, sizeof d->preid, h->preid);
	}
	if (self) {
		p->status = bestStatus(p);
		return;
	}
	if (*h->nick)
		scopy(p->nick, sizeof p->nick, h->nick);
	scopy(p->pk, sizeof p->pk, h->pk);
	scopy(p->xk, sizeof p->xk, h->xk);
	int clash = knownCheck(p->nick, p->uid);
	if (clash && !p->clash)
		keyHistAdd(p->nick, knownUid(p->nick), p->uid, "seen");
	if (clash && !p->clash)
		wq_sys(cur, knownWasVerified(p->nick)
		       ? "WARNING: someone is using the name %s with a different key than the one you verified. Do not trust them until you have checked with %s in person. /trust %s accepts the new key."
		       : "Careful: someone new is using the name %s with a different key. /trust %s accepts the new key.%s",
		       p->nick, p->nick, knownWasVerified(p->nick) ? p->nick : "");
	if (clash && !p->clash && wq_hooks.event)
		wq_hooks.event(cur, "warning");
	p->clash = clash;
	p->verified = !clash && knownVerified(p->nick, p->uid);
	p->status = bestStatus(p);
	/* the retain flag is only set on stored state replayed at subscribe, not on live changes */
	if (!msg->retain && before != p->status && (p->status == ST_OFF || before == ST_OFF)) {
		wq_sys(cur, "%s is %s", p->nick, p->status == ST_OFF ? "offline" : "online");
		if (p->status != ST_OFF && wq_hooks.joined)
			wq_hooks.joined(p);
		if (p->status == ST_OFF && wq_hooks.left)
			wq_hooks.left(p);
	}
	char key[80];
	snprintf(key, sizeof key, "@%s", p->uid);
	Conv *c = wq_find(key);
	if (c)
		scopy(c->name, sizeof c->name, p->nick);
	lists();
}

/* ---------------------------------------------------------------- ignoring */

static char ignoredList[64][20];
static int nignored;

static void ignorePath(char *p, size_t n)
{
	spaceDir(p, n);
	strncat(p, "/ignored", n - strlen(p) - 1);
}

static void ignoreLoad(void)
{
	char path[600];
	size_t len = 0;
	nignored = 0;
	ignorePath(path, sizeof path);
	unsigned char *b = loadFile(path, &len, NULL);
	char *sv = NULL;
	for (char *l = b ? strtok_r((char *)b, "\n", &sv) : NULL; l && nignored < 64; l = strtok_r(NULL, "\n", &sv))
		if (strlen(l) == 16)
			scopy(ignoredList[nignored++], sizeof ignoredList[0], l);
	free(b);
}

static void ignoreSave(void)
{
	char path[600], buf[64 * 18 + 1] = "";
	for (int i = 0; i < nignored; i++)
		snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s\n", ignoredList[i]);
	ignorePath(path, sizeof path);
	saveFile(path, buf, strlen(buf));
}

static int isIgnored(const char *uid)
{
	for (int i = 0; i < nignored; i++)
		if (!strcmp(ignoredList[i], uid))
			return 1;
	return 0;
}

int wq_ignore(const char *nick, int on)
{
	Peer *p = wq_peer_nick(nick);
	if (!p) {
		wq_sys(cur, "Nobody called %s has been seen.", nick);
		return 0;
	}
	int k;
	for (k = 0; k < nignored && strcmp(ignoredList[k], p->uid); k++) ;
	if (on && k == nignored && nignored < 64)
		scopy(ignoredList[nignored++], sizeof ignoredList[0], p->uid);
	else if (!on && k < nignored)
		memmove(ignoredList[k], ignoredList[k + 1], sizeof ignoredList[0] * (size_t)(--nignored - k));
	p->ignored = on;
	ignoreSave();
	wq_sys(cur, on ? "Ignoring %s: you will not see their messages. /unignore %s undoes it." : "No longer ignoring %s.%s",
	       p->nick, on ? p->nick : "");
	lists();
	return 1;
}

/* ------------------------------------------------------- flood protection */

/* sending: 2 a second, bursts of 8 (wmqtt-bot paces itself under this) */
static double rateTokens = 8;
static struct timeval rateLast;

static void rateRefill(void)
{
	static int unpaced = -1;
	if (unpaced < 0)
		unpaced = getenv("WMQTT_TEST_UNPACED") != NULL;	/* lets the test suite flood */
	if (unpaced) {
		rateTokens = 8;
		return;
	}
	struct timeval now;
	gettimeofday(&now, NULL);
	if (rateLast.tv_sec) {
		double dt = (double)(now.tv_sec - rateLast.tv_sec) + (double)(now.tv_usec - rateLast.tv_usec) / 1e6;
		rateTokens += dt * 2.0;
		if (rateTokens > 8)
			rateTokens = 8;
	}
	rateLast = now;
}

int wq_rate_wait(void)
{
	rateRefill();
	return rateTokens >= 0.999 ? 0 : (int)((1 - rateTokens) / 2.0 * 1000) + 2;
}

/* arriving: someone sending more than 30 in 10 seconds is hidden until they calm down */
#define FLOOD_COUNT 30
#define FLOOD_WINDOW 10
static struct { char uid[20]; time_t start; int count; } floods[64];

static int flooding(const char *uid, const char *nick, Conv *c)
{
	time_t now = time(NULL);
	int k, old = 0;
	for (k = 0; k < 64 && strcmp(floods[k].uid, uid); k++)
		if (floods[k].start < floods[old].start)
			old = k;
	if (k == 64) {
		k = old;
		scopy(floods[k].uid, sizeof floods[0].uid, uid);
		floods[k].start = now;
		floods[k].count = 0;
	}
	if (now - floods[k].start >= FLOOD_WINDOW) {
		floods[k].start = now;
		floods[k].count = 0;
		Peer *p = wq_peer(uid);
		if (p && p->flooding) {
			p->flooding = 0;
			lists();
		}
	}
	if (++floods[k].count <= FLOOD_COUNT)
		return 0;
	Peer *p = wq_peer(uid);
	if (floods[k].count == FLOOD_COUNT + 1) {
		wq_sys(c, "Hiding messages from %s for a moment: more than %d in %d seconds.", nick, FLOOD_COUNT, FLOOD_WINDOW);
		if (p) {
			p->flooding = 1;
			lists();
		}
	}
	return 1;
}

/* ---------------------------------------------------------------- reports */

int wq_is_moderator;

int wq_report(Conv *c, const char *nick, const char *reason)
{
	char text[2000], t[200];
	Peer *p = wq_peer_nick(nick);
	if (!p || !c) {
		wq_sys(c, "Nobody called %s has been seen.", nick);
		return 0;
	}
	snprintf(text, sizeof text, "%s reports %s (%s) in %s%s: %s", myNick, p->nick, p->uid, c->isRoom ? "#" : "@", c->name,
		 reason && *reason ? reason : "(no reason given)");
	int shown = 0;
	for (int i = c->n - 1; i >= 0 && shown < 3; i--)	/* what they said last, as evidence */
		if (!strcmp(c->m[i].uid, p->uid) && !c->m[i].sys && !c->m[i].deleted) {
			snprintf(text + strlen(text), sizeof text - strlen(text), " | said: \"%.200s\"", c->m[i].text);
			shown++;
		}
	unsigned char *ct = NULL;
	int len = (int)strlen(text);
	if (haveSpaceKey)
		ct = seal(spaceKey, "report", text, len, &len);
	mosquitto_property *pr = idProps("report");
	if (ct)
		mosquitto_property_add_string(&pr, MQTT_PROP_CONTENT_TYPE, CT_SPACE);
	else
		textProps(&pr);
	mosquitto_property_add_string_pair(&pr, MQTT_PROP_USER_PROPERTY, "about", p->uid);
	signProps(&pr, "report", "report", NULL, NULL, p->uid, ct ? (void *)ct : text, len);
	mosquitto_property_add_int32(&pr, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 7 * 86400);
	snprintf(t, sizeof t, "%s/report", base);
	int rc = pubn(t, ct ? (void *)ct : text, len, 1, 0, pr, NULL, 0);
	free(ct);
	wq_sys(c, rc ? "Could not send the report." : "Reported %s to the moderators of this space.", p->nick);
	return rc == 0;
}

static void onReport(const struct mosquitto_message *msg, const Hdr *h, const mosquitto_property *props)
{
	int stale;
	char about[20] = "";
	const mosquitto_property *it = props;
	char *k, *v;
	for (int first = 1; (it = mosquitto_property_read_string_pair(it, MQTT_PROP_USER_PROPERTY, &k, &v, !first)); first = 0) {
		if (!strcmp(k, "about"))
			level(about, sizeof about, v, 0);
		free(k);
		free(v);
	}
	if (checkSender(h, "report", "report", about, msg->payload, msg->payloadlen, &stale) == TRUST_UNSIGNED)
		return;
	char *text = openText(msg, props, "report", h);
	wq_sys(cur, "REPORT: %s", text);
	free(text);
	if (wq_hooks.event)
		wq_hooks.event(cur, "report");
}

/* ------------------------------------------------------------------- emoji */

static const struct { const char *code, *e; } emoji[] = {
	{ "smile", "\xf0\x9f\x98\x84" }, { "grin", "\xf0\x9f\x98\x81" }, { "joy", "\xf0\x9f\x98\x82" }, { "wink", "\xf0\x9f\x98\x89" },
	{ "blush", "\xf0\x9f\x98\x8a" }, { "heart_eyes", "\xf0\x9f\x98\x8d" }, { "cool", "\xf0\x9f\x98\x8e" }, { "thinking", "\xf0\x9f\xa4\x94" },
	{ "neutral", "\xf0\x9f\x98\x90" }, { "sad", "\xf0\x9f\x98\xa2" }, { "cry", "\xf0\x9f\x98\xad" }, { "angry", "\xf0\x9f\x98\xa0" },
	{ "scream", "\xf0\x9f\x98\xb1" }, { "sleep", "\xf0\x9f\x98\xb4" }, { "nerd", "\xf0\x9f\xa4\x93" }, { "shrug", "\xf0\x9f\xa4\xb7" },
	{ "wave", "\xf0\x9f\x91\x8b" }, { "thumbsup", "\xf0\x9f\x91\x8d" }, { "+1", "\xf0\x9f\x91\x8d" }, { "thumbsdown", "\xf0\x9f\x91\x8e" },
	{ "-1", "\xf0\x9f\x91\x8e" }, { "clap", "\xf0\x9f\x91\x8f" }, { "pray", "\xf0\x9f\x99\x8f" }, { "ok", "\xf0\x9f\x91\x8c" },
	{ "muscle", "\xf0\x9f\x92\xaa" }, { "eyes", "\xf0\x9f\x91\x80" }, { "heart", "\xe2\x9d\xa4\xef\xb8\x8f" }, { "broken_heart", "\xf0\x9f\x92\x94" },
	{ "fire", "\xf0\x9f\x94\xa5" }, { "star", "\xe2\xad\x90" }, { "sparkles", "\xe2\x9c\xa8" }, { "zap", "\xe2\x9a\xa1" },
	{ "boom", "\xf0\x9f\x92\xa5" }, { "100", "\xf0\x9f\x92\xaf" }, { "tada", "\xf0\x9f\x8e\x89" }, { "rocket", "\xf0\x9f\x9a\x80" },
	{ "check", "\xe2\x9c\x85" }, { "x", "\xe2\x9d\x8c" }, { "warning", "\xe2\x9a\xa0\xef\xb8\x8f" }, { "question", "\xe2\x9d\x93" },
	{ "bulb", "\xf0\x9f\x92\xa1" }, { "lock", "\xf0\x9f\x94\x92" }, { "key", "\xf0\x9f\x94\x91" }, { "bell", "\xf0\x9f\x94\x94" },
	{ "computer", "\xf0\x9f\x92\xbb" }, { "robot", "\xf0\x9f\xa4\x96" }, { "bug", "\xf0\x9f\x90\x9b" }, { "wrench", "\xf0\x9f\x94\xa7" },
	{ "satellite", "\xf0\x9f\x93\xa1" }, { "radio", "\xf0\x9f\x93\xbb" }, { "musical_note", "\xf0\x9f\x8e\xb5" }, { "headphones", "\xf0\x9f\x8e\xa7" },
	{ "joystick", "\xf0\x9f\x95\xb9\xef\xb8\x8f" }, { "ghost", "\xf0\x9f\x91\xbb" }, { "alien", "\xf0\x9f\x91\xbd" }, { "skull", "\xf0\x9f\x92\x80" },
	{ "cat", "\xf0\x9f\x90\xb1" }, { "dog", "\xf0\x9f\x90\xb6" }, { "coffee", "\xe2\x98\x95" }, { "tea", "\xf0\x9f\x8d\xb5" },
	{ "pizza", "\xf0\x9f\x8d\x95" }, { "beer", "\xf0\x9f\x8d\xba" }, { "cake", "\xf0\x9f\x8e\x82" }, { "sun", "\xe2\x98\x80\xef\xb8\x8f" },
	{ "moon", "\xf0\x9f\x8c\x99" }, { "cloud", "\xe2\x98\x81\xef\xb8\x8f" }, { "rain", "\xf0\x9f\x8c\xa7\xef\xb8\x8f" }, { "snow", "\xe2\x9d\x84\xef\xb8\x8f" },
	{ "rainbow", "\xf0\x9f\x8c\x88" }, { "earth", "\xf0\x9f\x8c\x8d" }, { "palm", "\xf0\x9f\x8c\xb4" }, { "wave_water", "\xf0\x9f\x8c\x8a" },
	{ "100pct", "\xf0\x9f\x92\xaf" }, { "party", "\xf0\x9f\xa5\xb3" }, { "facepalm", "\xf0\x9f\xa4\xa6" }, { "salute", "\xf0\x9f\xab\xa1" },
};

void wq_emojify(const char *in, char *out, size_t n)
{
	size_t j = 0;
	for (const char *p = in; *p && j + 1 < n; ) {
		if (*p == ':') {
			const char *e = strchr(p + 1, ':');
			size_t len = e ? (size_t)(e - p - 1) : 0;
			int done = 0;
			for (size_t k = 0; len && len < 20 && k < sizeof emoji / sizeof emoji[0]; k++)
				if (strlen(emoji[k].code) == len && !strncmp(p + 1, emoji[k].code, len) && j + strlen(emoji[k].e) + 1 < n) {
					strcpy(out + j, emoji[k].e);
					j += strlen(emoji[k].e);
					p = e + 1;
					done = 1;
					break;
				}
			if (done)
				continue;
		}
		out[j++] = *p++;
	}
	out[j] = 0;
}

const char *wq_emoji_list(void)
{
	static char buf[2400];
	buf[0] = 0;
	for (size_t k = 0; k < sizeof emoji / sizeof emoji[0]; k++)
		snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s:%s: %s", k ? "  " : "", emoji[k].code, emoji[k].e);
	return buf;
}

/* --------------------------------------------------- stickers and avatars
 *   B/room/<r>/sticker/<name>  retained, signed: a small picture for ":name:" in that room
 *   B/avatar/<uid>             retained, signed: someone's picture */

#define PICTURE_MAX (48 * 1024)

static int pictureOk(const unsigned char *b, int n)
{
	return n >= 8 && n <= PICTURE_MAX &&
	       (!memcmp(b, "\x89PNG", 4) || !memcmp(b, "GIF8", 4) || !memcmp(b, "\xff\xd8\xff", 3) ||
		!memcmp(b, "/* XPM */", 9) || (!memcmp(b, "RIFF", 4) && !memcmp(b + 8, "WEBP", 4)));
}

static void pictureDir(char *out, size_t n, const char *sub)
{
	spaceDir(out, n);
	strncat(out, "/", n - strlen(out) - 1);
	strncat(out, sub, n - strlen(out) - 1);
	mkdir(out, 0700);
}

const char *wq_sticker_path(const char *room, const char *name)
{
	static char path[800];
	char dir[600], r[40], nm[40];
	level(r, sizeof r, room, 1);
	level(nm, sizeof nm, name, 1);
	if (!*r || !*nm)
		return NULL;
	pictureDir(dir, sizeof dir, "stickers");
	snprintf(path, sizeof path, "%s/%s-%s.img", dir, r, nm);
	return access(path, R_OK) ? NULL : path;
}

const char *wq_avatar_path(const char *uid)
{
	static char path[800];
	char dir[600], u[20];
	level(u, sizeof u, uid, 0);
	if (strlen(u) != 16)
		return NULL;
	pictureDir(dir, sizeof dir, "avatars");
	snprintf(path, sizeof path, "%s/%s.img", dir, u);
	return access(path, R_OK) ? NULL : path;
}

static unsigned char *readSmall(const char *path, int *n)
{
	struct stat st;
	if (stat(path, &st) || st.st_size > PICTURE_MAX)
		return NULL;
	FILE *f = fopen(path, "rb");
	if (!f)
		return NULL;
	unsigned char *b = xmalloc((size_t)st.st_size + 1);
	*n = (int)fread(b, 1, (size_t)st.st_size, f);
	fclose(f);
	return b;
}

static int pubPicture(const char *topic, const char *mid, const char *ctx, const char *extra, const unsigned char *b, int n)
{
	mosquitto_property *p = idProps(mid);
	mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, "application/octet-stream");
	signProps(&p, mid, ctx, NULL, NULL, extra, b, n);
	return pubn(topic, b, n, 1, 1, p, NULL, 0);
}

int wq_set_sticker(Conv *c, const char *name, const char *path)
{
	char t[200], nm[40];
	level(nm, sizeof nm, name, 1);
	if (!c || !c->isRoom || !c->joined || !*nm) {
		wq_sys(c, "Stickers belong to a room you have joined: /sticker add name file");
		return 0;
	}
	snprintf(t, sizeof t, "%s/room/%s/sticker/%s", base, c->name, nm);
	if (!path) {	/* an empty retained message removes it; signed, so receivers know who did */
		int rc = pubPicture(t, "sticker", c->key, nm, (const unsigned char *)"", 0);
		wq_sys(c, rc ? "Could not remove the sticker." : "Removed :%s: from #%s.", nm, c->name);
		return rc == 0;
	}
	int n = 0;
	unsigned char *b = readSmall(path, &n);
	if (!b || !pictureOk(b, n)) {
		free(b);
		wq_sys(c, "A sticker is a PNG, GIF, JPEG, WebP or XPM picture of 48 KB at most.");
		return 0;
	}
	int rc = pubPicture(t, "sticker", c->key, nm, b, n);
	free(b);
	wq_sys(c, rc ? "Could not add the sticker." : "Added :%s: to #%s.", nm, c->name);
	return rc == 0;
}

int wq_set_avatar(const char *path)
{
	char t[200];
	snprintf(t, sizeof t, "%s/avatar/%s", base, myUid);
	if (!path)	/* signed even when empty, so nobody else can remove it on others' screens */
		return pubPicture(t, "avatar", "avatar", "", (const unsigned char *)"", 0) == 0;
	int n = 0;
	unsigned char *b = readSmall(path, &n);
	if (!b || !pictureOk(b, n)) {
		free(b);
		wq_sys(cur, "A picture is a PNG, GIF, JPEG, WebP or XPM file of 48 KB at most (the window client shrinks bigger ones).");
		return 0;
	}
	int rc = pubPicture(t, "avatar", "avatar", "", b, n);
	char mine[800];	/* our own copy, so we see it too */
	const char *have = wq_avatar_path(myUid);
	if (!have) {
		pictureDir(mine, sizeof mine, "avatars");
		strncat(mine, "/", sizeof mine - strlen(mine) - 1);
		strncat(mine, myUid, sizeof mine - strlen(mine) - 1);
		strncat(mine, ".img", sizeof mine - strlen(mine) - 1);
		have = mine;
	}
	FILE *f = fopen(have, "wb");
	if (f) {
		fwrite(b, 1, (size_t)n, f);
		fclose(f);
	}
	free(b);
	return rc == 0;
}

static void onPicture(const struct mosquitto_message *msg, const Hdr *h, int sticker, const char *room, const char *name)
{
	char dir[600], path[800], u[20], r[40], nm[40];
	int stale;
	if (sticker) {
		level(r, sizeof r, room, 1);
		level(nm, sizeof nm, name, 1);
		pictureDir(dir, sizeof dir, "stickers");
		snprintf(path, sizeof path, "%s/%s-%s.img", dir, r, nm);
	} else {
		level(u, sizeof u, name, 0);
		uidOf(h->pk, u);	/* only the key's owner may set its picture */
		if (strcmp(u, name) || strcmp(h->uid, name))
			return;
		pictureDir(dir, sizeof dir, "avatars");
		snprintf(path, sizeof path, "%s/%s.img", dir, u);
	}
	char ctx[80];
	snprintf(ctx, sizeof ctx, "#%s", sticker ? r : "");
	if (checkSender(h, sticker ? "sticker" : "avatar", sticker ? ctx : "avatar", sticker ? nm : "",
			msg->payloadlen ? msg->payload : "", msg->payloadlen, &stale) == TRUST_UNSIGNED)
		return;	/* adding and removing both need a signature */
	if (!msg->payloadlen) {
		unlink(path);
	} else {
		if (!pictureOk(msg->payload, msg->payloadlen))
			return;
		char tmp[820];
		snprintf(tmp, sizeof tmp, "%s.new", path);
		FILE *f = fopen(tmp, "wb");
		if (!f)
			return;
		int ok = fwrite(msg->payload, 1, (size_t)msg->payloadlen, f) == (size_t)msg->payloadlen;
		if (fclose(f) || !ok || rename(tmp, path)) {
			unlink(tmp);
			return;
		}
	}
	if (wq_hooks.event)
		wq_hooks.event(cur, sticker ? "sticker" : "avatar");
	if (cur)
		changed(cur);
	lists();
}

/* ------------------------------------------------------------ read markers
 *   B/read/<our uid>/<hash of the conversation>  retained, sealed with a key only our
 *   identity can make: where we read up to, so our other computers stop counting it unread */

static void readTopic(const Conv *c, char *t, size_t n)
{
	unsigned char md[32];
	char hx[17];
	unsigned char in[96];
	size_t kl = strlen(c->key);
	memcpy(in, readKey, 32);
	memcpy(in + 32, c->key, kl > 60 ? 60 : kl);
	SHA256(in, 32 + (kl > 60 ? 60 : kl), md);	/* the room or person is not readable from the topic */
	tohex(hx, md, 8);
	snprintf(t, n, "%s/read/%s/%s", base, myUid, hx);
}

static void countUnread(Conv *c)
{
	int n = 0;
	for (int i = 0; i < c->n; i++)
		if (!c->m[i].mine && !c->m[i].sys && !c->m[i].deleted && c->m[i].ts > c->readTs)
			n++;
	if (n != c->unread) {
		c->unread = n;
		lists();
	}
}

static void pubRead(Conv *c)
{
	char t[200], plain[120];
	time_t last = 0;
	for (int i = 0; i < c->n; i++)
		if (!c->m[i].sys && c->m[i].ts > last)
			last = c->m[i].ts;
	if (!last || last <= c->readTs || connState != 2)
		return;
	c->readTs = last;
	readTopic(c, t, sizeof t);
	snprintf(plain, sizeof plain, "%s\t%ld", c->key, (long)last);
	int len;
	unsigned char *ct = seal(readKey, "wmqtt-read", plain, (int)strlen(plain), &len);
	mosquitto_property *p = idProps("read");
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 30 * 86400);
	pubn(t, ct, len, 1, 1, p, NULL, 0);
	free(ct);
}

static void onRead(const struct mosquitto_message *msg)
{
	int len;
	unsigned char *p = unseal(readKey, "wmqtt-read", msg->payload, msg->payloadlen, &len);
	if (!p)
		return;		/* not made by our identity */
	char plain[160];
	snprintf(plain, sizeof plain, "%.*s", len, (char *)p);
	free(p);
	char *tab = strchr(plain, '\t');
	if (!tab)
		return;
	*tab = 0;
	Conv *c = wq_find(plain);
	if (!c && plain[0] == '@')
		c = wq_dm(plain + 1, plain + 1);
	if (!c)
		return;
	time_t ts = atol(tab + 1);
	if (ts > c->readTs) {
		c->readTs = ts;
		countUnread(c);
	}
}

/* ---- the outbox: lines typed while the connection is down wait here, shown as
 * waiting, and go out in order, at the usual pace, once it is back */

typedef struct {
	char conv[80], mid[24], ref[24];
	char *data;
	int len, burn;
} Outgoing;
static Outgoing outbox[100];
static int nout;
static char presetMid[24];	/* sendItem uses this id instead of a new one */

int wq_waiting(void)
{
	return nout;
}

static Msg *findMine(Conv *c, const char *mid)
{
	for (int i = c->n - 1; i >= 0; i--)
		if (c->m[i].mine && !strcmp(c->m[i].mid, mid))
			return &c->m[i];
	return NULL;
}

static int sendItem(Conv *c, const char *op, const char *ref, const void *data, int dlen, const Hdr *fx, int burn, int asMod,
		    char mid[24], int *pmid);

static void outboxPump(void)
{
	while (nout && connState == 2) {
		rateRefill();
		if (rateTokens < 0.999)
			return;
		Outgoing o = outbox[0];
		Conv *c = wq_find(o.conv);
		Msg *m = c ? findMine(c, o.mid) : NULL;
		char mid[24];
		int pmid = 0, rc;
		if (c && m) {
			scopy(presetMid, sizeof presetMid, o.mid);
			rc = sendItem(c, "", o.ref, o.data, o.len, NULL, o.burn, 0, mid, &pmid);
			presetMid[0] = 0;
			if (rc == MOSQ_ERR_NO_CONN)
				return;	/* down again: it stays first in line */
			rateTokens -= 1;
			m->waiting = 0;
			m->pubmid = pmid;
			if (rc)
				m->acked = -1;
			changed(c);
		}
		free(o.data);
		memmove(outbox, outbox + 1, (size_t)--nout * sizeof outbox[0]);
	}
}

static Msg *outboxAdd(Conv *c, const char *ref, const void *data, int len, int burn, const char *shown)
{
	if (nout == (int)(sizeof outbox / sizeof outbox[0])) {
		wq_sys(c, "Not connected, and %d lines are already waiting: this one was not kept.", nout);
		return NULL;
	}
	Outgoing *o = &outbox[nout];
	memset(o, 0, sizeof *o);
	o->data = malloc((size_t)len + 1);
	if (!o->data)
		return NULL;
	scopy(o->conv, sizeof o->conv, c->key);
	scopy(o->ref, sizeof o->ref, ref);
	randhex(o->mid, 6);
	memcpy(o->data, data, (size_t)len);
	o->data[len] = 0;
	o->len = len;
	o->burn = burn;
	nout++;
	Msg *m = addMsg(c, myUid, myNick, shown ? shown : o->data, 1, 0, burn ? time(NULL) + burn : 0, o->mid, 0, ref, 0, 1);
	m->waiting = 1;
	changed(c);
	return m;
}

/* ---- seen marks: how far each person has read in a room, signed and retained
 * on room/<r>/seen/<uid> so newcomers see them too.  wq_share_seen=0 keeps ours to us. */

static void pubSeen(Conv *c, time_t upto)
{
	if (!wq_share_seen || !c->isRoom || !c->joined || connState != 2 || upto <= c->seenSent)
		return;
	char t[200], body[24];
	snprintf(body, sizeof body, "%ld", (long)upto);
	snprintf(t, sizeof t, "%s/room/%s/seen/%s", base, c->name, myUid);
	mosquitto_property *p = idProps(NULL);
	signProps(&p, "seen", c->key, NULL, NULL, "", body, (int)strlen(body));
	if (!pubn(t, body, (int)strlen(body), 1, 1, p, NULL, 0))
		c->seenSent = upto;
}

static void onSeen(Conv *c, const char *uid, const struct mosquitto_message *msg, const Hdr *h)
{
	char u[20], body[24];
	int stale;
	if (!msg->payloadlen || msg->payloadlen >= (int)sizeof body)
		return;
	uidOf(h->pk, u);
	if (strcmp(u, uid) || checkSender(h, "seen", c->key, "", msg->payload, msg->payloadlen, &stale) == TRUST_UNSIGNED)
		return;
	memcpy(body, msg->payload, (size_t)msg->payloadlen);
	body[msg->payloadlen] = 0;
	time_t ts = (time_t)atol(body);
	if (ts <= 0 || ts > time(NULL) + 300)
		return;
	int i;
	for (i = 0; i < c->nseenBy && strcmp(c->seenBy[i].uid, uid); i++)
		;
	if (i == c->nseenBy) {
		if (c->nseenBy == (int)(sizeof c->seenBy / sizeof c->seenBy[0]))
			return;
		c->nseenBy++;
		scopy(c->seenBy[i].uid, sizeof c->seenBy[i].uid, uid);
		c->seenBy[i].ts = 0;
		c->seenBy[i].nick[0] = 0;
	}
	if (*h->nick)	/* signed with it: names people who are not around now */
		scopy(c->seenBy[i].nick, sizeof c->seenBy[i].nick, h->nick);
	if (ts > c->seenBy[i].ts) {
		c->seenBy[i].ts = ts;
		changed(c);
	}
}

int wq_seen_by(Conv *c, const Msg *m, char *out, size_t n)
{
	int count = 0;
	if (n)
		out[0] = 0;
	if (!c || !m || !c->isRoom)
		return 0;
	for (int i = 0; i < c->nseenBy; i++) {
		if (!strcmp(c->seenBy[i].uid, myUid) || c->seenBy[i].ts < m->ts || !strcmp(c->seenBy[i].uid, m->uid))
			continue;
		Peer *p = wq_peer(c->seenBy[i].uid);
		const char *nick = p && *p->nick ? p->nick : c->seenBy[i].nick;
		if (!*nick || isIgnored(c->seenBy[i].uid))
			continue;
		if (count < 6)
			snprintf(out + strlen(out), n - strlen(out), "%s%s", count ? ", " : "", nick);
		count++;
	}
	if (count > 6)
		snprintf(out + strlen(out), n - strlen(out), " and %d more", count - 6);
	return count;
}

/* ---- the history of key changes: when a name turned up with another key, and
 * what was done about it, kept per space in "keyhistory" */

static void keyHistPath(char *p, size_t n)
{
	char d[500];
	spaceDir(d, sizeof d);
	snprintf(p, n, "%s/keyhistory", d);
}

static void keyHistAdd(const char *nick, const char *olduid, const char *newuid, const char *what)
{
	char path[600], line[200];
	size_t len = 0;
	keyHistPath(path, sizeof path);
	unsigned char *buf = loadFile(path, &len, NULL);
	snprintf(line, sizeof line, "%ld\t%s\t%s\t%s\t%s\n", (long)time(NULL), nick, *olduid ? olduid : "-", newuid, what);
	size_t keep = len > 60000 ? len - 60000 : 0;	/* the newest few hundred */
	char *all = malloc(len - keep + strlen(line) + 1);
	if (all) {
		if (buf)
			memcpy(all, (char *)buf + keep, len - keep);
		memcpy(all + len - keep, line, strlen(line) + 1);
		saveFile(path, all, strlen(all));
		free(all);
	}
	free(buf);
}

int wq_key_history(const char *nick, char *out, size_t n)
{
	char path[600];
	size_t len = 0;
	int count = 0;
	if (n)
		out[0] = 0;
	keyHistPath(path, sizeof path);
	unsigned char *raw = loadFile(path, &len, NULL);
	if (!raw)
		return 0;
	char *buf = malloc(len + 1);
	if (!buf) {
		free(raw);
		return 0;
	}
	memcpy(buf, raw, len);
	buf[len] = 0;
	free(raw);
	char *save = NULL;
	for (char *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
		char nk[40], ou[20], nu[20], what[24], when[32];
		long ts;
		if (sscanf(l, "%ld\t%39[^\t]\t%19[^\t]\t%19[^\t]\t%23s", &ts, nk, ou, nu, what) != 5)
			continue;
		if (nick && *nick && strcasecmp(nk, nick))
			continue;
		time_t t = (time_t)ts;
		strftime(when, sizeof when, "%Y-%m-%d %H:%M", localtime(&t));
		snprintf(out + strlen(out), n - strlen(out), "%s  %s: key %.8s -> %.8s, %s\n", when, nk, ou, nu,
			 !strcmp(what, "seen") ? "noticed" : !strcmp(what, "trusted") ? "you accepted it" :
			 !strcmp(what, "account") ? "the broker's account for the name says so" :
			 !strcmp(what, "verified") ? "you verified it" : what);
		count++;
	}
	free(buf);
	return count;
}

/* ---- export: a conversation to a file, for keeping or moving */

static void jsonStr(FILE *f, const char *s)
{
	fputc('"', f);
	for (; s && *s; s++) {
		unsigned char ch = (unsigned char)*s;
		if (ch == '"' || ch == '\\')
			fprintf(f, "\\%c", ch);
		else if (ch == '\n')
			fputs("\\n", f);
		else if (ch < 32)
			fprintf(f, "\\u%04x", ch);
		else
			fputc(ch, f);
	}
	fputc('"', f);
}

static void htmlStr(FILE *f, const char *s)
{
	for (; s && *s; s++)
		switch (*s) {
		case '<': fputs("&lt;", f); break;
		case '>': fputs("&gt;", f); break;
		case '&': fputs("&amp;", f); break;
		case '"': fputs("&quot;", f); break;
		case '\n': fputs("<br>", f); break;
		default: fputc(*s, f);
		}
}

int wq_export(Conv *c, const char *path, const char *format)
{
	if (!c || !path || !*path)
		return 0;
	int json = format && !strcasecmp(format, "json"), html = format && !strcasecmp(format, "html");
	FILE *f = fopen(path, "w");
	if (!f)
		return 0;
	char when[32], title[120];
	snprintf(title, sizeof title, "%s%s in %s", c->isRoom ? "#" : "", c->name, cfgSpace);
	if (json) {
		fputs("{\"conversation\":", f);
		jsonStr(f, title);
		fputs(",\"messages\":[\n", f);
	} else if (html) {
		fputs("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>", f);
		htmlStr(f, title);
		fputs("</title><style>body{font:14px sans-serif;max-width:50em;margin:2em auto}"
		      ".t{color:#888;font-size:12px}.n{font-weight:bold}.s{color:#777;font-style:italic}</style></head><body>\n<h1>", f);
		htmlStr(f, title);
		fputs("</h1>\n", f);
	} else
		fprintf(f, "%s\n\n", title);
	int first = 1;
	for (int i = 0; i < c->n; i++) {
		Msg *m = &c->m[i];
		if (m->deleted || (m->sys && json))
			continue;
		time_t t = m->ts;
		strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", localtime(&t));
		const char *text = m->text ? m->text : "";
		const char *who = m->mine ? myNick : m->nick;
		if (json) {
			fprintf(f, "%s{\"time\":%ld,\"id\":", first ? "" : ",\n", (long)m->ts);
			jsonStr(f, m->mid);
			fputs(",\"from\":", f);
			jsonStr(f, who);
			fputs(",\"uid\":", f);
			jsonStr(f, m->mine ? myUid : m->uid);
			if (*m->ref) {
				fputs(",\"reply_to\":", f);
				jsonStr(f, m->ref);
			}
			fputs(",\"text\":", f);
			jsonStr(f, text);
			if (m->file) {
				fputs(",\"file\":", f);
				jsonStr(f, m->file);
			}
			fprintf(f, ",\"edited\":%s,\"signed\":%s}", m->edited ? "true" : "false",
				m->trust == TRUST_UNSIGNED ? "false" : "true");
		} else if (html) {
			fprintf(f, "<p%s><span class=t>%s</span> ", m->sys ? " class=s" : "", when);
			if (!m->sys) {
				fputs("<span class=n>", f);
				htmlStr(f, who);
				fputs("</span>: ", f);
			}
			htmlStr(f, text);
			fputs("</p>\n", f);
		} else
			fprintf(f, "[%s] %s%s%s\n", when, m->sys ? "* " : who, m->sys ? "" : ": ", text);
		first = 0;
	}
	if (json)
		fputs("\n]}\n", f);
	else if (html)
		fputs("</body></html>\n", f);
	return fclose(f) == 0;
}

/* ------------------------------------------------ account names and profiles
 *   B/name/<account>   retained, the uid that account's owner uses.  The broker
 *                      lets only that account publish there (wmqtt-signup
 *                      --setup), and wmqtt/_broker/names says it does.
 *   B/profile/<uid>    retained, signed: status text, and the public rooms we are in */

static struct { char account[64]; char uid[20]; } names[512];
static int nnames;

static const char *regUid(const char *nick)
{
	for (int i = 0; wq_names_enforced && i < nnames; i++)
		if (!strcasecmp(names[i].account, nick))
			return names[i].uid;
	return NULL;
}

const char *wq_name_owner(const char *nick)
{
	for (int i = 0; wq_names_enforced && nick && i < nnames; i++)
		if (!strcasecmp(names[i].account, nick))
			return names[i].account;
	return NULL;
}

static void accountsToPeers(void)
{
	for (int i = 0; i < npeers; i++) {
		Peer *p = &peers[i];
		p->account[0] = 0;
		for (int k = 0; wq_names_enforced && k < nnames; k++)
			if (!strcmp(names[k].uid, p->uid))
				scopy(p->account, sizeof p->account, names[k].account);
		p->clash = knownCheck(p->nick, p->uid);
	}
}

static void onName(const struct mosquitto_message *msg, const Hdr *h, const char *account, const char *body)
{
	char acc[64], uid[20];
	int stale;
	scopy(acc, sizeof acc, account);
	level(uid, sizeof uid, body, 0);
	int k;
	for (k = 0; k < nnames && strcmp(names[k].account, acc); k++) ;
	if (!msg->payloadlen) {	/* the binding was removed */
		if (k < nnames)
			names[k] = names[--nnames];
		accountsToPeers();
		lists();
		return;
	}
	/* signed by the key it names: the account's owner agreed to this key */
	if (strlen(uid) != 16 || strcmp(h->uid, uid) || checkSender(h, "name", acc, "", msg->payload, msg->payloadlen, &stale) == TRUST_UNSIGNED)
		return;
	if (k == nnames) {
		if (nnames == 512)
			return;
		nnames++;
	}
	scopy(names[k].account, sizeof names[0].account, acc);
	scopy(names[k].uid, sizeof names[0].uid, uid);
	accountsToPeers();
	lists();
}

/* Does this broker really keep each account to its own name?  Publish to a name no account
 * can have (wmqtt-signup refuses user names starting with "wmqtt-"): refused means yes.
 * Asking the broker itself, rather than believing a message, works on open brokers too. */
static int probeMid;

static void probeNames(void)
{
	char t[200];
	wq_names_enforced = 0;
	snprintf(t, sizeof t, "%s/name/wmqtt-probe", base);
	pubn(t, NULL, 0, 1, 0, idProps(NULL), &probeMid, 0);
}

static void pubName(void)
{
	char t[200];
	if (!wq_claim_name || !*conn.user || strpbrk(conn.user, "/+#") || connState != 2)
		return;
	snprintf(t, sizeof t, "%s/name/%s", base, conn.user);
	mosquitto_property *p = idProps("name");
	textProps(&p);
	signProps(&p, "name", conn.user, NULL, NULL, "", myUid, (int)strlen(myUid));
	pubn(t, myUid, (int)strlen(myUid), 1, 1, p, NULL, 0);	/* refused unless the account is ours: that is the point */
}

static void sharedRooms(char *out, size_t n)
{
	out[0] = 0;
	for (int i = 0; wq_share_rooms && i < nconvs; i++) {
		Conv *c = convs[i];
		if (!c->isRoom || !c->joined || c->denied || c->lockEpoch)
			continue;	/* private and locked rooms stay private */
		if (strlen(out) + strlen(c->name) + 2 >= n)
			break;
		if (*out)
			strcat(out, ",");
		strcat(out, c->name);
	}
}

static void pubProfileNow(int force)
{
	char t[200], rooms[400];
	if ((wq_quiet && !force) || connState != 2)
		return;
	sharedRooms(rooms, sizeof rooms);
	snprintf(t, sizeof t, "%s/profile/%s", base, myUid);
	mosquitto_property *p = idProps("profile");
	textProps(&p);
	if (*rooms)
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "rooms", rooms);
	/* a format byte first: an empty retained payload would delete the profile */
	char body[110];
	snprintf(body, sizeof body, "1%s", myNote);
	signProps(&p, "profile", "profile", NULL, NULL, rooms, body, (int)strlen(body));
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 30 * 86400);
	pubn(t, body, (int)strlen(body), 1, 1, p, NULL, 0);
}

static void pubProfile(void)
{
	pubProfileNow(0);
}

/* profiles are kept apart from the people list, so a flood of identities that never
 * show up cannot crowd real people out of it; a person gets theirs once they are seen */
static struct { char uid[20]; char note[100]; char rooms[400]; } profs[512];
static int nprofs, profNext;

static void profToPeer(Peer *p)
{
	for (int i = 0; i < nprofs; i++)
		if (!strcmp(profs[i].uid, p->uid)) {
			scopy(p->note, sizeof p->note, profs[i].note);
			scopy(p->rooms, sizeof p->rooms, profs[i].rooms);
		}
	for (int k = 0; wq_names_enforced && k < nnames; k++)
		if (!strcmp(names[k].uid, p->uid))
			scopy(p->account, sizeof p->account, names[k].account);
}

static void onProfile(const struct mosquitto_message *msg, const Hdr *h, const char *uid, const char *body)
{
	char u[20];
	int stale;
	if (!strcmp(uid, myUid) || msg->payloadlen < 1 || body[0] != '1')
		return;
	uidOf(h->pk, u);
	if (strcmp(u, uid) || strcmp(h->uid, uid) || checkSender(h, "profile", "profile", h->rooms, msg->payload, msg->payloadlen, &stale) == TRUST_UNSIGNED)
		return;
	int k;
	for (k = 0; k < nprofs && strcmp(profs[k].uid, uid); k++) ;
	if (k == nprofs) {
		if (nprofs < 512)
			nprofs++;
		else
			k = profNext++ % 512;	/* full: reuse the oldest slots in turn */
	}
	scopy(profs[k].uid, sizeof profs[0].uid, uid);
	scopy(profs[k].note, sizeof profs[0].note, body + 1);
	for (char *c = profs[k].note; *c; c++)
		if ((unsigned char)*c < 32)
			*c = ' ';
	size_t j = 0;	/* room names and the commas between them, nothing else */
	for (const char *q = h->rooms; *q && j + 1 < sizeof profs[0].rooms; q++)
		if (isalnum((unsigned char)*q) || *q == '-' || *q == '_' || *q == ',')
			profs[k].rooms[j++] = (char)tolower((unsigned char)*q);
	profs[k].rooms[j] = 0;
	Peer *p = wq_peer(uid);
	if (p) {
		profToPeer(p);
		lists();
	}
}

void wq_set_note(const char *text)
{
	scopy(myNote, sizeof myNote, text ? text : "");
	for (char *c = myNote; *c; c++)
		if ((unsigned char)*c < 32)
			*c = ' ';
	pubProfileNow(1);
}

static int inList(const char *list, const char *item)
{
	size_t n = strlen(item);
	for (const char *p = list; (p = strstr(p, item)); p += n)
		if ((p == list || p[-1] == ',') && (p[n] == ',' || !p[n]))
			return 1;
	return 0;
}

int wq_directory(WqRoomInfo *out, int max)
{
	int n = 0;
	for (int i = 0; i < nconvs && n < max; i++) {
		Conv *c = convs[i];
		if (!c->isRoom)
			continue;
		WqRoomInfo *r = &out[n++];
		memset(r, 0, sizeof *r);
		scopy(r->room, sizeof r->room, c->name);
		scopy(r->topic, sizeof r->topic, c->topic);
		r->joined = c->joined;
		r->locked = c->lockEpoch > 0;
		r->private_ = c->denied;
		r->here = c->joined && !c->denied;
		for (int k = 0; k < npeers; k++)
			if (peers[k].status != ST_OFF && inList(peers[k].rooms, c->name))
				r->here++;
	}
	for (int k = 0; k < npeers; k++) {	/* rooms only others mention */
		if (peers[k].status == ST_OFF)
			continue;
		char list[400], *sv = NULL;
		scopy(list, sizeof list, peers[k].rooms);
		for (char *name = strtok_r(list, ",", &sv); name && n < max; name = strtok_r(NULL, ",", &sv)) {
			int j;
			for (j = 0; j < n && strcmp(out[j].room, name); j++) ;
			if (j < n)
				continue;
			char key[80];
			snprintf(key, sizeof key, "#%s", name);
			if (wq_find(key))
				continue;
			WqRoomInfo *r = &out[n++];
			memset(r, 0, sizeof *r);
			scopy(r->room, sizeof r->room, name);
			for (int q = 0; q < npeers; q++)
				if (peers[q].status != ST_OFF && inList(peers[q].rooms, name))
					r->here++;
		}
	}
	for (int i = 1; i < n; i++) {	/* busiest first, then by name */
		WqRoomInfo t = out[i];
		int j = i;
		for (; j > 0 && (out[j - 1].here < t.here || (out[j - 1].here == t.here && strcmp(out[j - 1].room, t.room) > 0)); j--)
			out[j] = out[j - 1];
		out[j] = t;
	}
	return n;
}

/* ------------------------------------------------------------ polls, threads */

int wq_in_thread(Conv *c, const Msg *m, const char *root)
{
	const char *ref = m->ref;
	for (int hop = 0; c && *ref && hop < 30; hop++) {
		if (!strcmp(ref, root))
			return 1;
		Msg *up = wq_msg(c, ref);
		if (!up)
			return 0;
		ref = up->ref;
	}
	return 0;
}

int wq_replies(Conv *c, const char *root)
{
	int n = 0;
	for (int i = 0; c && *root && i < c->n; i++)
		if (!c->m[i].sys && !c->m[i].deleted && wq_in_thread(c, &c->m[i], root))
			n++;
	return n;
}


Msg *wq_send_poll(Conv *c, const char *question, const char **options, int n)
{
	char text[1500], mid[24];
	if (n < 2 || n > 10) {
		wq_sys(c, "A poll needs 2 to 10 options: /poll question | option | option");
		return NULL;
	}
	scopy(text, sizeof text, question);
	for (int i = 0; i < n; i++)
		snprintf(text + strlen(text), sizeof text - strlen(text), " | %s", options[i]);
	for (char *p = text; *p; p++)
		if ((unsigned char)*p < 32)
			*p = ' ';
	if (!c || (c->isRoom && !c->joined) || c->denied || !mosq) {
		wq_sys(c, !mosq ? "Not connected." : "Join this room first.");
		return NULL;
	}
	Hdr fx;
	memset(&fx, 0, sizeof fx);
	fx.poll = n;
	int pmid = 0;
	int rc = sendItem(c, "", "", text, (int)strlen(text), &fx, 0, 0, mid, &pmid);
	if (rc < 0)
		return NULL;
	addPoll = n;
	Msg *m = addMsg(c, myUid, myNick, text, 1, 0, 0, mid, 0, "", 0, 1);
	addPoll = 0;
	m->pubmid = pmid;
	return m;
}

int wq_vote(Conv *c, Msg *poll, int choice)
{
	char v[8];
	if (!poll || !poll->poll || choice < 1 || choice > poll->poll) {
		wq_sys(c, poll && poll->poll ? "That poll has options 1 to %d." : "No poll here to vote in.", poll ? poll->poll : 0);
		return 0;
	}
	snprintf(v, sizeof v, "%d", choice);
	wq_send(c, "vote", poll->mid, v, (int)strlen(v), NULL, 0, NULL, 0);
	return 1;
}

static Msg *lastPoll(Conv *c, const char *nick)
{
	for (int i = c ? c->n - 1 : -1; i >= 0; i--)
		if (c->m[i].poll && !c->m[i].deleted && (!nick || !strcasecmp(c->m[i].nick, nick)))
			return &c->m[i];
	return NULL;
}

static void on_message(struct mosquitto *mq, void *o, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	(void)mq; (void)o;
	size_t bl = strlen(base);
	if (strncmp(msg->topic, base, bl) || msg->topic[bl] != '/')
		return;
	char rest[256], *lv[5] = { 0 }, *save = NULL;
	scopy(rest, sizeof rest, msg->topic + bl + 1);
	int nl = 0;
	for (char *s = strtok_r(rest, "/", &save); s && nl < 5; s = strtok_r(NULL, "/", &save))
		lv[nl++] = s;
	if (nl < 2 && !(nl == 1 && !strcmp(lv[0], "report")))	/* B/report is the one topic one level deep */
		return;
	Hdr h;
	readHdr(props, &h);
	uint32_t sid = 0;
	mosquitto_property_read_varint(props, MQTT_PROP_SUBSCRIPTION_IDENTIFIER, &sid, false);
	if (!sid) {		/* broker without subscription identifiers */
		if (!strcmp(lv[0], "presence"))
			sid = SUB_PRESENCE;
		else if (!strcmp(lv[0], "name"))
			sid = SUB_NAME;
		else if (!strcmp(lv[0], "profile"))
			sid = SUB_PROFILE;
		else if (!strcmp(lv[0], "avatar"))
			sid = SUB_AVATAR;
		else if (!strcmp(lv[0], "read"))
			sid = SUB_READ;
		else if (!strcmp(lv[0], "report") && nl == 1)
			sid = SUB_REPORT;
		else if (!strcmp(lv[0], "user"))
			sid = SUB_INBOX;
		else if (nl >= 3 && !strcmp(lv[2], "meta"))
			sid = SUB_META;
		else if (nl >= 3 && !strcmp(lv[2], "pin"))
			sid = SUB_PIN;
		else if (nl >= 3 && !strcmp(lv[2], "typing"))
			sid = SUB_TYPING;
		else if (nl >= 3 && !strcmp(lv[2], "mod"))
			sid = SUB_MOD;
		else if (nl >= 3 && !strcmp(lv[2], "lock"))
			sid = SUB_LOCK;
		else if (nl >= 4 && !strcmp(lv[2], "sticker"))
			sid = SUB_STICKER;
		else if (nl >= 4 && !strcmp(lv[2], "seen"))
			sid = SUB_SEEN;
		else
			sid = SUB_ROOMMSG;
	}
	char body[400];
	int blen = msg->payloadlen < (int)sizeof body - 1 ? msg->payloadlen : (int)sizeof body - 1;
	if (blen > 0 && msg->payload)	/* an empty message (a retained clear) has no payload at all */
		memcpy(body, msg->payload, (size_t)blen);
	else
		blen = 0;
	body[blen] = 0;
	char uid[20];
	level(uid, sizeof uid, lv[1] ? lv[1] : "", 0);

	switch (sid) {
	case SUB_PRESENCE:
		if (nl >= 3)
			onPresence(msg, &h, uid, lv[2], body);
		break;
	case SUB_META:
	case SUB_PIN: {
		if (nl < 3)
			return;
		Conv *c = wq_room(lv[1]);
		if (!c)
			return;
		const char *what = sid == SUB_META ? "meta" : "pin";
		int stale, trust = msg->payloadlen ? checkSender(&h, what, c->key, "", msg->payload, msg->payloadlen, &stale) : TRUST_OK;
		char *text = msg->payloadlen ? openText(msg, props, what, &h) : xstrdup("");
		const char *who = trust == TRUST_UNSIGNED ? "unsigned" : *h.nick ? h.nick : "someone";
		if (sid == SUB_META) {
			char shown[400];	/* a topic nobody signed says so wherever it is shown */
			snprintf(shown, sizeof shown, "%s%s", trust == TRUST_UNSIGNED && *text ? "(unsigned) " : "", text);
			if (strcmp(c->topic, shown)) {
				scopy(c->topic, sizeof c->topic, shown);
				if (!msg->retain && c->joined && *text)
					wq_sys(c, "%s set the topic: %s", who, text);
			}
		} else if (*text)
			snprintf(c->pin, sizeof c->pin, "%s: %s", who, text);
		else
			c->pin[0] = 0;
		free(text);
		lists();
		break;
	}
	case SUB_NAME:
		onName(msg, &h, lv[1], body);
		break;
	case SUB_REPORT:
		onReport(msg, &h, props);
		break;
	case SUB_STICKER:
		onPicture(msg, &h, 1, lv[1], lv[3]);
		break;
	case SUB_SEEN:
		if (nl >= 4) {
			char k[80];
			snprintf(k, sizeof k, "#%s", lv[1]);
			Conv *sc = wq_find(k);
			if (sc)
				onSeen(sc, lv[3], msg, &h);
		}
		break;
	case SUB_AVATAR:
		if (nl >= 2)
			onPicture(msg, &h, 0, NULL, lv[1]);
		break;
	case SUB_READ:
		if (nl >= 3 && !strcmp(lv[1], myUid))
			onRead(msg);
		break;
	case SUB_PROFILE:
		onProfile(msg, &h, uid, body);
		break;
	case SUB_LOCK: {	/* a locked room announces the generation of its key */
		Conv *c = nl >= 3 ? wq_room(lv[1]) : NULL;
		int stale, ep = atoi(body);
		if (!c || !msg->payloadlen || ep <= c->lockEpoch ||
		    checkSender(&h, "lock", c->key, "", msg->payload, msg->payloadlen, &stale) == TRUST_UNSIGNED)
			break;
		int held = rkNewest(c->name);
		RoomKey *hk = held ? rkFind(c->name, held) : NULL;
		if (hk && strcmp(h.uid, myUid) && !holderHas(hk->holders, h.uid))
			break;	/* only a key holder may announce a new key */
		int first = !c->lockEpoch;
		c->lockEpoch = ep;
		if (!msg->retain && c->joined)
			wq_sys(c, first ? "%s locked #%s: only people given its key can read it from now on."
			       : "%s changed the key of #%s.", *h.nick ? h.nick : "someone", c->name);
		if (c->joined && rkNewest(c->name) < ep)
			wq_sys(c, first ? "You do not have the key of #%s. Ask someone in it to /invite you."
			       : "You were not given the new key of #%s.", c->name);
		changed(c);
		lists();
		break;
	}
	case SUB_TYPING: {
		char key[80];
		snprintf(key, sizeof key, "#%s", lv[1]);
		Conv *c = wq_find(key);
		if (c && *h.nick) {
			scopy(c->typing, sizeof c->typing, h.nick);
			c->typingUntil = time(NULL) + 4;
			if (wq_hooks.typing)
				wq_hooks.typing(c);
		}
		break;
	}
	case SUB_ROOMMSG:
	case SUB_MOD: {
		char key[80];
		snprintf(key, sizeof key, "#%s", lv[1]);
		Conv *c = wq_find(key);
		if (c && c->joined && *h.uid)
			chatArrived(c, msg, props, &h, key, 1, sid == SUB_MOD);
		break;
	}
	case SUB_INBOX: {
		if (nl < 3)
			return;
		if (!strcmp(lv[2], "dm") && *h.uid) {
			char ctx[40], to[20];
			level(to, sizeof to, h.to, 0);
			int copy = !strcmp(h.uid, myUid) && *to && !strcmp(lv[1], myUid);	/* sent from our other computer */
			if (!strcmp(h.uid, myUid) && !copy && strcmp(h.op, "roomkey"))
				return;
			const char *other = copy ? to : h.uid;
			snprintf(ctx, sizeof ctx, "@%s", copy ? to : myUid);
			if (!strcmp(h.op, "roomkey")) {	/* a room key: no chat window for it */
				Conv tmp;
				memset(&tmp, 0, sizeof tmp);
				snprintf(tmp.key, sizeof tmp.key, "@%s", other);
				chatArrived(&tmp, msg, props, &h, ctx, 1, 0);
				return;
			}
			Peer *p = wq_peer(other);
			Conv *c = wq_dm(other, p && !p->clash ? p->nick : copy ? to : h.nick);
			if (c)
				chatArrived(c, msg, props, &h, ctx, 1, 0);
			lists();
		} else if (!strcmp(lv[2], "hist") && *h.room && *h.uid) {
			char key[80];	/* an archive replaying what a room said while we were gone */
			snprintf(key, sizeof key, "#%s", h.room);
			Conv *c = wq_find(key);
			if (c && c->joined)
				chatArrived(c, msg, props, &h, key, 0, 0);
		} else if (!strcmp(lv[2], "ack")) {
			void *corr = NULL;
			uint16_t clen = 0;
			mosquitto_property_read_binary(props, MQTT_PROP_CORRELATION_DATA, &corr, &clen, false);
			for (int i = 0; corr && i < nconvs; i++)
				for (int j = convs[i]->n - 1; j >= 0 && j > convs[i]->n - 200; j--) {
					Msg *m = &convs[i]->m[j];
					if (m->mine && strlen(m->mid) == clen && !memcmp(m->mid, corr, clen)) {
						m->nrecv++;
						changed(convs[i]);
					}
				}
			free(corr);
		} else if (!strcmp(lv[2], "rpc") || !strcmp(lv[2], "reply")) {
			char *rt = NULL;
			void *corr = NULL;
			uint16_t clen = 0;
			mosquitto_property_read_string(props, MQTT_PROP_RESPONSE_TOPIC, &rt, false);
			mosquitto_property_read_binary(props, MQTT_PROP_CORRELATION_DATA, &corr, &clen, false);
			if (!strcmp(lv[2], "rpc") && !strcmp(body, "ping") && ownUserTopic(rt, "/reply") && corr) {
				mosquitto_property *p = idProps(NULL);
				mosquitto_property_add_binary(&p, MQTT_PROP_CORRELATION_DATA, corr, clen);
				pub(rt, "pong", 0, 0, p, NULL, 0);
			} else if (!strcmp(lv[2], "reply") && corr && *pingCorr && clen == strlen(pingCorr) && !memcmp(corr, pingCorr, clen)) {
				struct timeval now;
				gettimeofday(&now, NULL);
				long ms = (now.tv_sec - pingAt.tv_sec) * 1000 + (now.tv_usec - pingAt.tv_usec) / 1000;
				wq_sys(cur, "pong from %s in %ld ms (two hops through the broker each way)", h.nick, ms);
				pingCorr[0] = 0;
			}
			free(rt);
			free(corr);
		} else if (!strcmp(lv[2], "typing") && nl >= 4) {
			char key[80];
			snprintf(key, sizeof key, "@%s", lv[3]);
			Conv *c = wq_find(key);
			if (c && *h.nick) {
				scopy(c->typing, sizeof c->typing, h.nick);
				c->typingUntil = time(NULL) + 4;
				if (wq_hooks.typing)
					wq_hooks.typing(c);
			}
		}
		break;
	}
	}
}

/* ---------------------------------------------------------- connection */

static void on_connect(struct mosquitto *m, void *o, int rc, int flags, const mosquitto_property *props)
{
	(void)m; (void)o;
	if (rc) {
		if (rc == MQTT_RC_NOT_AUTHORIZED || rc == MQTT_RC_BAD_USERNAME_OR_PASSWORD)
			snprintf(statusExtra, sizeof statusExtra, *conn.user ? "refused: wrong user name or password"
				 : "refused: this broker needs a user name and password");
		else
			snprintf(statusExtra, sizeof statusExtra, "refused: %s", mosquitto_reason_string(rc));
		connState = 0;
		if (rc == MQTT_RC_NOT_AUTHORIZED || rc == MQTT_RC_BAD_USERNAME_OR_PASSWORD)
			wantConn = 0;	/* retrying the same login will not help */
		status();
		return;
	}
	uint8_t maxQos = 2, retainAvail = 1, sidAvail = 1, shared = 1;
	uint16_t keep = 0, amax = 0, rmax = 65535;
	uint32_t sexp = conn.persistent ? SESSION_EXPIRY : 0;
	mosquitto_property_read_byte(props, MQTT_PROP_MAXIMUM_QOS, &maxQos, false);
	mosquitto_property_read_byte(props, MQTT_PROP_RETAIN_AVAILABLE, &retainAvail, false);
	mosquitto_property_read_byte(props, MQTT_PROP_SUBSCRIPTION_ID_AVAILABLE, &sidAvail, false);
	mosquitto_property_read_byte(props, MQTT_PROP_SHARED_SUB_AVAILABLE, &shared, false);
	mosquitto_property_read_int16(props, MQTT_PROP_SERVER_KEEP_ALIVE, &keep, false);
	mosquitto_property_read_int16(props, MQTT_PROP_TOPIC_ALIAS_MAXIMUM, &amax, false);
	mosquitto_property_read_int16(props, MQTT_PROP_RECEIVE_MAXIMUM, &rmax, false);
	mosquitto_property_read_int32(props, MQTT_PROP_SESSION_EXPIRY_INTERVAL, &sexp, false);
	aliasMax = amax;
	nAlias = 0;		/* aliases live and die with the connection */
	subIdAvail = sidAvail;
	connState = 2;
	backoff = 2;
	int resumed = flags & 1;
	char caps[400];
	snprintf(caps, sizeof caps,
		 "Session %s (expires after %us)  -  max QoS %d  -  retain %s  -  subscription ids %s\n"
		 "Topic alias max %d  -  receive max %d  -  keep alive %s%d s  -  shared subscriptions %s",
		 resumed ? "resumed" : "new", sexp, maxQos, retainAvail ? "yes" : "no", sidAvail ? "yes" : "no",
		 amax, rmax, keep ? "(server) " : "", keep ? keep : 30, shared ? "yes" : "no");
	snprintf(statusExtra, sizeof statusExtra, "%s", resumed ? "session resumed, queued messages delivered" : "new session");
	/* A resumed session still holds our subscriptions on the broker.  A fresh
	 * process subscribes anyway, to be sent the retained presence and room state. */
	if (!resumed || !subsDone)
		subscribeAll();
	publishPresence(myStatus);
	probeNames();
	pubName();
	pubProfile();
	for (int i = 0; i < nconvs; i++)
		requestHistory(convs[i]);
	if (wq_hooks.connected)
		wq_hooks.connected(resumed, caps);
	status();
}

static void on_disconnect(struct mosquitto *m, void *o, int rc, const mosquitto_property *props)
{
	(void)m; (void)o; (void)props;
	connState = 0;
	if (rc == MQTT_RC_SESSION_TAKEN_OVER) {
		wantConn = 0;
		snprintf(statusExtra, sizeof statusExtra, "this identity connected from somewhere else");
	} else if (rc && wantConn) {
		snprintf(statusExtra, sizeof statusExtra, "connection lost, retrying");
	} else if (!rc)
		statusExtra[0] = 0;
	for (int i = 0; i < npeers; i++) {
		peers[i].status = ST_OFF;
		for (int k = 0; k < peers[i].ndev; k++)
			peers[i].dev[k].status = ST_OFF;
	}
	nextRetry = time(NULL) + backoff;
	lists();
	status();
}

static int refusedNote;
static int uploadAcked(int mid);
static void accountsToPeers(void);

static void on_publish(struct mosquitto *m, void *o, int mid, int reason, const mosquitto_property *props)
{
	(void)m; (void)o; (void)props;
	if (mid && mid == stopMid)
		stopAcked = 1;
	if (mid && mid == probeMid) {	/* the answer to probeNames */
		probeMid = 0;
		wq_names_enforced = reason == MQTT_RC_NOT_AUTHORIZED;
		accountsToPeers();
		lists();
		return;
	}
	if (uploadAcked(mid)) {
		if (reason >= 128 && refusedNote++ < 3)
			wq_sys(cur, "The broker refused part of a file: %s.", mosquitto_reason_string(reason));
		return;
	}
	for (int i = 0; i < nconvs; i++) {
		Conv *c = convs[i];
		for (int j = c->n - 1; j >= 0 && j > c->n - 200; j--) {
			if (c->m[j].pubmid == mid && c->m[j].acked == 0) {
				c->m[j].acked = reason < 128 ? 1 : -1;
				c->m[j].refusedWhy = reason;
				c->m[j].pubmid = 0;
				changed(c);
				return;
			}
		}
	}
	if (reason >= 128 && reason != MQTT_RC_NO_MATCHING_SUBSCRIBERS && !noAccess && refusalsNoted++ < 3)
		wq_sys(cur, "The broker refused that: %s.", mosquitto_reason_string(reason));
}

static void on_subscribe(struct mosquitto *m, void *o, int mid, int n, const int *granted, const mosquitto_property *props)
{
	(void)m; (void)o; (void)props;
	if (mid && mid == reportSubMid) {	/* only moderators may read reports */
		wq_is_moderator = n >= 1 && granted[0] < 128;
		reportSubMid = 0;
		return;
	}
	if (mid == spaceSubMid && (n < 1 || granted[0] >= 128)) {
		noAccess = 1;
		if (!*conn.user)
			wq_sys(cur, "This broker does not let guests chat: you need an account. In the Connect panel fill in a user name "
			       "and password and press Create account... (or ask the broker's admin for one), then connect with them.");
		else
			wq_sys(cur, "The account \"%s\" may log in but is not allowed to chat in the space \"%s\". Accounts made with "
			       "Create account... get that right. For an account made by hand, the admin runs: "
			       "mosquitto_ctrl -u admin dynsec addClientRole %s wmqtt-chat", conn.user, cfgSpace, conn.user);
		status();
		return;
	}
	for (int i = 0; i < 64 && i < nSubMids; i++) {
		if (subMids[i].mid != mid || !*subMids[i].key)
			continue;
		Conv *c = wq_find(subMids[i].key);
		subMids[i].key[0] = 0;
		if (!c)
			return;
		int deny = n < 1 || granted[0] >= 128;
		if (noAccess)	/* not a private room: the whole space is closed to this account */
			return;
		if (deny && !c->denied)
			wq_sys(c, "#%s is a private room and you are not a member. An admin can add you with wmqtt-admin.", c->name);
		c->denied = deny;
		lists();
		return;
	}
}

void wq_stop(int endSession)
{
	if (!mosq)
		return;
	wantConn = 0;
	if (connState == 2) {
		/* Say goodbye, and wait for the broker to confirm before DISCONNECT, so the
		 * socket is not closed with broker data still unread (that would turn a clean
		 * disconnect into a dropped one and lose the session-expiry request). */
		stopAcked = 0;
		stopMid = -1;
		publishPresence(ST_OFF);
		for (int i = 0; i < 40 && !stopAcked && connState == 2; i++)
			mosquitto_loop(mosq, 50, 1);
		mosquitto_property *p = NULL;
		if (endSession)	/* tell the broker to forget subscriptions and queued messages */
			mosquitto_property_add_int32(&p, MQTT_PROP_SESSION_EXPIRY_INTERVAL, 0);
		mosquitto_disconnect_v5(mosq, 0, p);
		mosquitto_property_free_all(&p);
		for (int i = 0; i < 20 && connState == 2; i++)
			mosquitto_loop(mosq, 50, 1);
		stopMid = -1;
	}
	mosquitto_destroy(mosq);
	mosq = NULL;
	connState = 0;
	if (endSession)
		subsDone = 0;
	status();
}

void wq_set_space(const char *space, const char *phrase)
{
	char sp[40];
	level(sp, sizeof sp, space, 1);
	if (*sp && strcmp(sp, cfgSpace)) {	/* another space is another set of rooms and people */
		for (int i = 0; i < nconvs; i++) {
			for (int j = 0; j < convs[i]->n; j++) {
				free(convs[i]->m[j].text);
				free(convs[i]->m[j].file);
				free(convs[i]->m[j].votes);
			}
			free(convs[i]->m);
			free(convs[i]);
		}
		nconvs = 0;
		cur = NULL;
	}
	if (*sp)
		scopy(cfgSpace, sizeof cfgSpace, sp);
	if (phrase && phrase != cfgPhrase)	/* the client may hand us our own buffer */
		scopy(cfgPhrase, sizeof cfgPhrase, phrase);
	snprintf(base, sizeof base, "wmqtt/%s", cfgSpace);
	npeers = 0;
	knownLoad();
	rkLoad();
	ignoreLoad();
	deriveSpaceKey();
	prekLoad();
	prekMaintain();
	lastMaint = time(NULL);
	lists();
}

/* a nickname travels as an MQTT string property: valid UTF-8 without control
 * characters, or the broker refuses the whole connection (the Will carries it) */
static void cleanNick(char *n)
{
	unsigned char *p = (unsigned char *)n;
	while (*p) {
		int len = *p < 0x80 ? 1 : (*p & 0xe0) == 0xc0 ? 2 : (*p & 0xf0) == 0xe0 ? 3 : (*p & 0xf8) == 0xf0 ? 4 : 0;
		int ok = len > 0;
		for (int k = 1; ok && k < len; k++)
			ok = (p[k] & 0xc0) == 0x80;
		if (ok && len == 2 && *p < 0xc2)
			ok = 0;	/* overlong */
		if (!ok) {
			*p++ = '?';
			continue;
		}
		if (len == 1 && (*p < 32 || *p == 127))
			*p = ' ';
		p += len;
	}
	char *s = n, *e;
	while (*s == ' ')
		s++;
	memmove(n, s, strlen(s) + 1);
	for (e = n + strlen(n); e > n && e[-1] == ' '; )
		*--e = 0;
	if (!*n)
		scopy(n, 40, "guest");
}

void wq_set_nick(const char *nick)
{
	char n[40];
	scopy(n, sizeof n, nick);
	cleanNick(n);
	if (!strcmp(n, myNick))
		return;
	scopy(myNick, sizeof myNick, n);
	if (*base)
		knownSet(myNick, myUid);
	if (connState == 2) {
		publishPresence(myStatus);
		setWill();	/* applies from the next connection */
	}
	status();
}

int wq_start(const char *host, int port, int tls, const char *cafile, const char *user, const char *pass, int persistent)
{
	wq_stop(0);
	cleanNick(myNick);	/* programs may have set it directly */
	scopy(conn.host, sizeof conn.host, host && *host ? host : "localhost");
	scopy(conn.ca, sizeof conn.ca, cafile);
	scopy(conn.user, sizeof conn.user, user);
	scopy(conn.pass, sizeof conn.pass, pass);
	conn.port = port > 0 ? port : 1883;
	conn.tls = tls;
	conn.persistent = persistent;
	if (persistent)
		snprintf(conn.cid, sizeof conn.cid, "wmqtt-%s-%s-%s", myUid, cfgSpace, myDevice);
	else {
		char r[12];
		randhex(r, 4);
		snprintf(conn.cid, sizeof conn.cid, "wmqtt-%s-%s-%s", myUid, cfgSpace, r);
	}
	subsDone = 0;
	backoff = 2;

	mosq = mosquitto_new(conn.cid, !persistent, NULL);	/* clean start off: resume our session */
	mosquitto_int_option(mosq, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (tls && *conn.ca)
		mosquitto_tls_set(mosq, conn.ca, NULL, NULL, NULL, NULL);
	else if (tls)
		mosquitto_int_option(mosq, MOSQ_OPT_TLS_USE_OS_CERTS, 1);
	if (*conn.user)
		mosquitto_username_pw_set(mosq, conn.user, *conn.pass ? conn.pass : NULL);
	if (wq_log)
		mosquitto_log_callback_set(mosq, wq_log);
	mosquitto_connect_v5_callback_set(mosq, on_connect);
	mosquitto_disconnect_v5_callback_set(mosq, on_disconnect);
	mosquitto_message_v5_callback_set(mosq, on_message);
	mosquitto_publish_v5_callback_set(mosq, on_publish);
	mosquitto_subscribe_v5_callback_set(mosq, on_subscribe);
	setWill();

	mosquitto_property *cp = NULL;
	if (persistent)
		mosquitto_property_add_int32(&cp, MQTT_PROP_SESSION_EXPIRY_INTERVAL, SESSION_EXPIRY);
	mosquitto_property_add_int16(&cp, MQTT_PROP_RECEIVE_MAXIMUM, 20);
	wantConn = 1;
	connState = 1;
	snprintf(statusExtra, sizeof statusExtra, "connecting");
	status();
	int rc = mosquitto_connect_bind_v5(mosq, conn.host, conn.port, 30, NULL, cp);
	mosquitto_property_free_all(&cp);
	if (rc) {
		connState = 0;
		nextRetry = time(NULL) + backoff;
		snprintf(statusExtra, sizeof statusExtra, "%s, retrying", mosquitto_strerror(rc));
	}
	status();
	return rc;
}

/* network pump: libmosquitto runs inside the client's own loop, no threads */
void wq_loop(void)
{
	time_t now = time(NULL);
	if (nout)
		outboxPump();
	if (now - lastMaint >= 60) {	/* rotate and destroy prekeys on schedule */
		lastMaint = now;
		if (*base && nrks && rkAdvance())	/* and forget locked rooms' old days */
			rkSave();
		if (*base && prekMaintain() && connState == 2) {
			publishPresence(myStatus);
			setWill();
		}
	}
	if (!mosq)
		return;
	int rc = mosquitto_loop(mosq, 0, 1);
	for (int i = 0; !rc && mosq && i < 200; i++) {	/* drain whatever else is waiting */
		struct pollfd pfd = { mosquitto_socket(mosq), POLLIN, 0 };
		if (pfd.fd < 0 || (poll(&pfd, 1, 0) <= 0 && !mosquitto_want_write(mosq)))
			break;
		rc = mosquitto_loop(mosq, 0, 1);
	}
	if (rc && connState == 2)
		on_disconnect(mosq, NULL, rc, NULL);
	if (nuploads)
		uploadPump();
	if (rc && wantConn && connState != 2 && time(NULL) >= nextRetry) {
		connState = 1;
		setWill();	/* a fresh Last Will for the fresh connection */
		if (mosquitto_reconnect(mosq)) {
			connState = 0;
			if (backoff < 30)
				backoff *= 2;
		}
		nextRetry = time(NULL) + backoff;
		status();
	}
}

/* ---------------------------------------------------------------- sending */

/* sign, seal and publish one chat item: a line, a file (file set), or a change to
 * an earlier message (op set: edit, delete, react).  asMod sends a deletion through
 * the room's moderator topic, which the broker only lets moderators publish to. */
/* the parts of a message beyond the usual fields that its signature also covers */
static void msgExtra(const Hdr *h, char *out, size_t n)
{
	snprintf(out, n, "%s|%s|%s|%s|%s|%d|%d|%ld|%s|%s", h->file, h->eph, h->wraps, h->epoch, h->fid, h->part, h->parts,
		 h->size, h->sha, h->to);
	if (h->poll)	/* added only when set, so other messages are signed as 0.6 signs them */
		snprintf(out + strlen(out), n - strlen(out), "|poll=%d", h->poll);
}

static int hasPrekey(const Peer *p)
{
	for (int i = 0; p && i < p->ndev; i++)
		if (*p->dev[i].pre)
			return 1;
	return 0;
}

/* the content key, sealed for each computer of one person: "preid=sealed,preid=sealed" */
static int addWraps(char *out, size_t n, const Peer *p, const unsigned char epriv[32], const char *eph, const unsigned char K[32])
{
	int count = 0;
	for (int i = 0; p && i < p->ndev; i++) {
		const Device *d = &p->dev[i];
		unsigned char pre[32], secret[32], wk[32];
		char hx[200];
		int wl;
		if (!*d->pre || !unhex(pre, 32, d->pre) || !x25519(epriv, pre, secret))
			continue;
		fsKdf(secret, eph, d->pre, myUid, p->uid, wk);
		unsigned char *w = seal(wk, "wmqtt-wrap", K, 32, &wl);
		memset(wk, 0, sizeof wk);
		memset(secret, 0, sizeof secret);
		tohex(hx, w, (size_t)wl);
		free(w);
		if (strlen(out) + strlen(d->preid) + strlen(hx) + 3 > n)
			break;
		if (*out)
			strcat(out, ",");
		strcat(out, d->preid);
		strcat(out, "=");
		strcat(out, hx);
		count++;
	}
	return count;
}

static mosquitto_property *itemProps(const char *mid, const char *ctype, const Hdr *x, const char *ctx, const char *op,
				     const char *ref, const void *wire, int len, int burn, int receipt)
{
	char extra[3000], num[24], rt[200];
	msgExtra(x, extra, sizeof extra);
	mosquitto_property *p = idProps(mid);
	if (ctype)
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, ctype);
	else if (*x->file)
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, "application/octet-stream");
	else
		textProps(&p);
	struct { const char *k; const char *v; } s[] = {
		{ "file", x->file }, { "eph", x->eph }, { "wraps", x->wraps }, { "epoch", x->epoch },
		{ "fid", x->fid }, { "sha", x->sha }, { "to", x->to },
	};
	for (size_t i = 0; i < sizeof s / sizeof s[0]; i++)
		if (*s[i].v)
			mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, s[i].k, s[i].v);
	if (x->poll) {
		snprintf(num, sizeof num, "%d", x->poll);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "poll", num);
	}
	if (x->parts) {
		snprintf(num, sizeof num, "%d", x->part);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "part", num);
		snprintf(num, sizeof num, "%d", x->parts);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "parts", num);
		snprintf(num, sizeof num, "%ld", x->size);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "size", num);
	}
	signProps(&p, mid, ctx, op, ref, extra, wire, len);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, burn ? (uint32_t)burn : MSG_EXPIRY);
	if (burn) {
		snprintf(num, sizeof num, "%d", burn);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "burn", num);
	}
	if (receipt) {	/* ask for a delivery receipt */
		snprintf(rt, sizeof rt, "%s/user/%s/ack", base, myUid);
		mosquitto_property_add_string(&p, MQTT_PROP_RESPONSE_TOPIC, rt);
		mosquitto_property_add_binary(&p, MQTT_PROP_CORRELATION_DATA, mid, (uint16_t)strlen(mid));
	}
	return p;
}

/* seal, sign and publish one item.  x carries file name and chunk fields (or NULL).
 * Returns the MQTT result, or -1 when it could not be sealed (the reason is shown). */
static int sendItem(Conv *c, const char *op, const char *ref, const void *data, int dlen, const Hdr *fx, int burn, int asMod,
		    char mid[24], int *pmid)
{
	char t[200], ctx[80];
	unsigned char K[32], epriv[32], epub[32], *ct = NULL;
	const char *ctype = NULL;
	int len = dlen, rc;
	Hdr x;
	op = op ? op : "";
	ref = ref ? ref : "";
	memset(&x, 0, sizeof x);
	if (fx) {
		scopy(x.file, sizeof x.file, fx->file);
		scopy(x.fid, sizeof x.fid, fx->fid);
		scopy(x.sha, sizeof x.sha, fx->sha);
		x.part = fx->part;
		x.parts = fx->parts;
		x.size = fx->size;
		x.poll = fx->poll;
	}
	scopy(ctx, sizeof ctx, c->key);
	int toSelf = !c->isRoom && !strcmp(c->key + 1, myUid);	/* to our own other computers (room keys) */
	Peer *pp = c->isRoom ? NULL : toSelf ? &selfPeer : wq_peer(c->key + 1);
	if (c->isRoom) {
		int ep = rkNewest(c->name);
		if (c->lockEpoch > ep) {
			wq_sys(c, ep ? "The key of #%s was changed and you were not given the new one."
			       : "#%s is locked. Ask someone in it to /invite you.", c->name);
			return -1;
		}
		RoomKey *rk = ep ? rkFind(c->name, ep) : NULL;
		if (rk) {
			long d = today() > rk->day ? today() : rk->day;
			unsigned char dk[32];
			dayKey(rk, d, dk);
			ct = seal(dk, ctx, data, dlen, &len);
			memset(dk, 0, sizeof dk);
			ctype = CT_ROOM;
			snprintf(x.epoch, sizeof x.epoch, "%d.%ld", ep, d);
		} else if (haveSpaceKey) {
			ct = seal(spaceKey, ctx, data, dlen, &len);
			ctype = CT_SPACE;
		}
	} else {
		if (!hasPrekey(pp)) {
			wq_sys(c, "Cannot encrypt for %s yet: none of their computers has been seen (they need WMQtt 0.6 and to have been online).", c->name);
			return -1;
		}
		RAND_bytes(K, 32);
		RAND_bytes(epriv, 32);
		x25519Pub(epriv, epub);
		tohex(x.eph, epub, 32);
		if (!addWraps(x.wraps, sizeof x.wraps, pp, epriv, x.eph, K)) {
			wq_sys(c, "Key agreement with %s failed.", c->name);
			return -1;
		}
		ct = seal(K, ctx, data, dlen, &len);
		ctype = CT_DM;
	}
	const void *wire = ct ? (const void *)ct : data;
	if (*presetMid)	/* a waiting line keeps the id it was shown with */
		scopy(mid, 24, presetMid);
	else
		randhex(mid, 6);
	mosquitto_property *p = itemProps(mid, ctype, &x, ctx, op, ref, wire, len, burn, !*op && !x.parts);
	if (c->isRoom) {
		snprintf(t, sizeof t, "%s/room/%s/%s", base, c->name, asMod ? "mod" : "msg");
		rc = pubn(t, wire, len, 1, 0, p, pmid, 0);	/* QoS 1: at least once */
	} else {
		snprintf(t, sizeof t, "%s/user/%s/dm", base, c->key + 1);
		rc = pubn(t, wire, len, 2, 0, p, pmid, 0);	/* QoS 2: exactly once */
		/* a copy for our own other computers, so they show the conversation too */
		Hdr y = x;
		y.wraps[0] = 0;
		scopy(y.to, sizeof y.to, pp->uid);
		if (rc == MOSQ_ERR_SUCCESS && !toSelf && addWraps(y.wraps, sizeof y.wraps, &selfPeer, epriv, y.eph, K)) {
			mosquitto_property *q = itemProps(mid, ctype, &y, ctx, op, ref, wire, len, burn, 0);
			snprintf(t, sizeof t, "%s/user/%s/dm", base, myUid);
			pubn(t, wire, len, 2, 0, q, NULL, 0);
		}
		memset(K, 0, sizeof K);
		memset(epriv, 0, sizeof epriv);
	}
	free(ct);
	return rc;
}

Msg *wq_send(Conv *c, const char *op, const char *ref, const void *data, int dlen, const char *file, int burn, const char *shown, int asMod)
{
	char mid[24];
	op = op ? op : "";
	ref = ref ? ref : "";
	if (!c || (c->isRoom && !c->joined)) {
		wq_sys(c, "Join this room first (/join %s).", c ? c->name : "room");
		return NULL;
	}
	if (c->denied) {
		wq_sys(c, "#%s is private and you are not a member.", c->name);
		return NULL;
	}
	if (!mosq) {
		wq_sys(c, "Not connected.");
		return NULL;
	}
	if (*op || file)
		burn = 0;
	char emo[4100];
	if (!file && data && dlen < 4000 && (!*op || !strcmp(op, "edit"))) {	/* :wave: and friends */
		char plain[4001];
		snprintf(plain, sizeof plain, "%.*s", dlen, (const char *)data);
		wq_emojify(plain, emo, sizeof emo);
		if (strcmp(emo, plain)) {
			data = emo;
			dlen = (int)strlen(emo);
			if (shown && !strcmp(shown, plain))
				shown = emo;
		}
	}
	if (!*op && !file) {	/* a pace everyone can keep up with */
		rateRefill();
		if (rateTokens < 0.999) {
			wq_sys(c, "Slow down: two messages a second at most.");
			return NULL;
		}
		rateTokens -= 1;
	}
	if (connState != 2 && !*op && !file && !asMod && data)	/* the connection is down: it waits */
		return outboxAdd(c, ref, data, dlen, burn, shown);
	Hdr fx;
	memset(&fx, 0, sizeof fx);
	if (file)
		scopy(fx.file, sizeof fx.file, file);
	int pmid = 0;
	int rc = sendItem(c, op, ref, data, dlen, file ? &fx : NULL, burn, asMod, mid, &pmid);
	if (rc < 0)
		return NULL;
	typingLast = 0;
	if (*op) {	/* our own change applies here at once */
		char text[200] = "";
		if (dlen && data)
			snprintf(text, sizeof text, "%.*s", dlen, (const char *)data);
		const char *lop = asMod ? "moddelete" : op;
		if (rc == MOSQ_ERR_SUCCESS && applyOp(c, lop, ref, myUid, myNick, text, asMod)) {
			histWrite(c, (long)time(NULL), myUid, myNick, 1, mid, lop, ref, text);
			changed(c);
		}
		return NULL;
	}
	Msg *m = addMsg(c, myUid, myNick, shown ? shown : (const char *)data, 1, 0, burn ? time(NULL) + burn : 0, mid, 0, ref, 0, 1);
	m->pubmid = pmid;
	if (rc && rc != MOSQ_ERR_NO_CONN) {
		m->acked = -1;
		changed(c);
	}
	return m;
}

Msg *wq_say(Conv *c, const char *text, int burn)
{
	return wq_send(c, NULL, NULL, text, (int)strlen(text), NULL, burn, text, 0);
}

/* ---- files.  Small ones travel as one message; bigger ones in CHUNK sized parts,
 * a few in flight at a time, each part signed and sealed on its own. */

typedef struct {
	char convKey[80], path[600], name[64], fid[24], sha[65];
	long size;
	int parts, next, inflight, mids[16];
	Msg *shownMsg;
	char shownMid[24];
} Upload;

static Upload *uploads[8];

static int fileSha(const char *path, char out[65], long *size)
{
	unsigned char buf[65536], md[32];
	unsigned int mdl = 32;
	FILE *f = fopen(path, "rb");
	if (!f)
		return 0;
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
	size_t n;
	*size = 0;
	while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
		EVP_DigestUpdate(ctx, buf, n);
		*size += (long)n;
	}
	EVP_DigestFinal_ex(ctx, md, &mdl);
	EVP_MD_CTX_free(ctx);
	fclose(f);
	tohex(out, md, 32);
	return 1;
}

static void uploadDone(int i)
{
	free(uploads[i]);
	uploads[i] = uploads[--nuploads];
}

static Msg *findMid(Conv *c, const char *mid)
{
	for (int j = c->n - 1; c && j >= 0; j--)
		if (!strcmp(c->m[j].mid, mid))
			return &c->m[j];
	return NULL;
}

/* send the next parts while few are waiting for the broker */
static void uploadPump(void)
{
	for (int i = 0; i < nuploads; i++) {
		Upload *u = uploads[i];
		Conv *c = wq_find(u->convKey);
		if (!c || !mosq) {
			uploadDone(i--);
			continue;
		}
		if (connState != 2)
			continue;
		while (u->next < u->parts && u->inflight < 8) {
			unsigned char *buf = xmalloc(CHUNK);
			FILE *f = fopen(u->path, "rb");
			size_t n = 0;
			if (f && !fseek(f, (long)u->next * CHUNK, SEEK_SET))
				n = fread(buf, 1, CHUNK, f);
			if (f)
				fclose(f);
			long want = u->size - (long)u->next * CHUNK;
			if ((long)n != (want < CHUNK ? want : CHUNK)) {
				free(buf);
				wq_sys(c, "%s changed while it was being sent; stopped.", u->name);
				u->next = u->parts = 0;
				break;
			}
			Hdr fx;
			memset(&fx, 0, sizeof fx);
			scopy(fx.file, sizeof fx.file, u->name);
			scopy(fx.fid, sizeof fx.fid, u->fid);
			scopy(fx.sha, sizeof fx.sha, u->sha);
			fx.part = u->next;
			fx.parts = u->parts;
			fx.size = u->size;
			char mid[24];
			int pmid = 0;
			int rc = sendItem(c, NULL, NULL, buf, (int)n, &fx, 0, 0, mid, &pmid);
			free(buf);
			if (rc) {
				if (rc > 0)
					wq_sys(c, "Sending %s stopped: %s.", u->name, mosquitto_strerror(rc));
				u->next = u->parts = 0;
				break;
			}
			for (int k = 0; k < 16; k++)
				if (!u->mids[k]) {
					u->mids[k] = pmid;
					break;
				}
			u->inflight++;
			u->next++;
		}
		Msg *m = findMid(c, u->shownMid);
		if (m && m->parts) {
			int done = u->next - u->inflight;
			if (done != m->partsGot) {
				m->partsGot = done;
				changed(c);
			}
		}
		if (u->next >= u->parts && !u->inflight) {
			if (m) {
				m->partsGot = u->parts ? m->parts : m->partsGot;
				m->acked = u->parts ? 1 : -1;
				changed(c);
			}
			uploadDone(i--);
		}
	}
}

static int uploadAcked(int mid)
{
	for (int i = 0; i < nuploads; i++)
		for (int k = 0; k < 16; k++)
			if (uploads[i]->mids[k] == mid) {
				uploads[i]->mids[k] = 0;
				uploads[i]->inflight--;
				return 1;
			}
	return 0;
}

void wq_send_file(Conv *c, const char *path)
{
	char full[600], name[64], size[24], shown[700], sha[65];
	long n;
	if (path[0] == '~' && path[1] == '/')
		snprintf(full, sizeof full, "%s%s", getenv("HOME") ? getenv("HOME") : "", path + 1);
	else
		scopy(full, sizeof full, path);
	struct stat st;
	if (stat(full, &st) || !S_ISREG(st.st_mode)) {
		wq_sys(c, "Cannot open %s.", full);
		return;
	}
	if (st.st_size > FILE_MAX) {
		wq_sys(c, "%s is larger than 100 MB, which is the limit.", full);
		return;
	}
	if (!fileSha(full, sha, &n)) {
		wq_sys(c, "Cannot read %s.", full);
		return;
	}
	safeName(name, sizeof name, full);
	sizeText(size, sizeof size, (int)n);
	snprintf(shown, sizeof shown, "sent the file %s (%s), from %s", name, size, full);
	if (n <= CHUNK) {
		unsigned char *buf = xmalloc((size_t)n + 1);
		FILE *f = fopen(full, "rb");
		size_t got = f ? fread(buf, 1, (size_t)n, f) : 0;
		if (f)
			fclose(f);
		if ((long)got == n)
			wq_send(c, NULL, NULL, buf, (int)n, name, 0, shown, 0);
		free(buf);
		return;
	}
	if (!c || (c->isRoom && !c->joined) || c->denied || !mosq) {
		wq_sys(c, !mosq ? "Not connected." : c && c->denied ? "That room is private and you are not a member." : "Join this room first.");
		return;
	}
	if (nuploads == 8) {
		wq_sys(c, "Too many files are being sent at once; wait for one to finish.");
		return;
	}
	Upload *u = xmalloc(sizeof *u);
	memset(u, 0, sizeof *u);
	scopy(u->convKey, sizeof u->convKey, c->key);
	scopy(u->path, sizeof u->path, full);
	scopy(u->name, sizeof u->name, name);
	scopy(u->sha, sizeof u->sha, sha);
	randhex(u->fid, 8);
	u->size = n;
	u->parts = (int)((n + CHUNK - 1) / CHUNK);
	snprintf(u->shownMid, sizeof u->shownMid, "f%s", u->fid);
	uploads[nuploads++] = u;
	Msg *m = addMsg(c, myUid, myNick, shown, 1, 0, 0, u->shownMid, 0, "", 0, 1);
	m->parts = u->parts;
	m->acked = 0;
	uploadPump();
}

void wq_typing(Conv *c)
{
	char t[200];
	if (!c || connState != 2 || time(NULL) - typingLast < 2 || (c->isRoom && (!c->joined || c->denied)))
		return;
	typingLast = time(NULL);
	mosquitto_property *p = idProps(NULL);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 5);
	if (c->isRoom)
		snprintf(t, sizeof t, "%s/room/%s/typing/%s", base, c->name, myUid);
	else
		snprintf(t, sizeof t, "%s/user/%s/typing/%s", base, c->key + 1, myUid);
	pub(t, NULL, 0, 0, p, NULL, 1);	/* QoS 0, topic alias after first use */
}

void wq_join(const char *name)
{
	Conv *c = wq_room(name);
	if (!c)
		return;
	if (!c->joined) {
		c->joined = 1;
		c->denied = 0;
		if (connState == 2)
			subRoom(c, 1);
		requestHistory(c);
		pubProfile();
	}
	cur = c;
	c->unread = 0;
	lists();
}

void wq_leave(Conv *c)
{
	if (!c || !c->isRoom || !c->joined)
		return;
	c->joined = 0;
	if (connState == 2)
		subRoom(c, 0);
	pubProfile();
	lists();
}

void wq_open_dm(const char *nick)
{
	Peer *p = wq_peer_nick(nick);
	if (!p) {
		wq_sys(cur, "Nobody called %s has been seen in this space.", nick);
		return;
	}
	cur = wq_dm(p->uid, p->nick);
	if (cur)
		cur->unread = 0;
	lists();
}

/* ---------------------------------------------------------------- search */

static int matchAll(const char *text, char *const *words, int nw)
{
	for (int i = 0; i < nw; i++)
		if (!strcasestr(text, words[i]))
			return 0;
	return 1;
}

static void search(Conv *out, const char *query)
{
	char dir[512], q[200], *words[8], *save = NULL;
	int nw = 0;
	scopy(q, sizeof q, query);
	for (char *w = strtok_r(q, " ", &save); w && nw < 8; w = strtok_r(NULL, " ", &save))
		words[nw++] = w;
	if (!nw)
		return;
	spaceDir(dir, sizeof dir);
	DIR *d = opendir(dir);
	char *hits[30] = { 0 };
	long hitTs[30] = { 0 };
	int nhits = 0, total = 0;
	struct dirent *e;
	while (d && (e = readdir(d))) {
		if (!endsWith(e->d_name, ".log"))
			continue;
		char path[800], where[80], line[12000], raw[24000];
		int room = !strncmp(e->d_name, "room-", 5);
		if (!room && strncmp(e->d_name, "dm-", 3))
			continue;
		snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
		snprintf(where, sizeof where, "%s%.*s", room ? "#" : "@", (int)(strlen(e->d_name) - (room ? 9 : 7)), e->d_name + (room ? 5 : 3));
		if (!room) {
			Peer *p = wq_peer(where + 1);
			Conv *c = wq_find(where);
			if (p)
				snprintf(where, sizeof where, "@%s", p->nick);
			else if (c)
				snprintf(where, sizeof where, "@%s", c->name);
		}
		FILE *f = fopen(path, "r");
		while (f && fgets(raw, sizeof raw, f)) {
			raw[strcspn(raw, "\n")] = 0;
			if (!histDecode(raw, line, sizeof line))
				continue;
			char *fld[8] = { 0 }, *s = line;
			int nf = 0;
			for (; nf < 8 && s; nf++) {
				fld[nf] = s;
				s = nf < 7 ? strchr(s, '\t') : NULL;
				if (s)
					*s++ = 0;
			}
			const char *text = nf == 8 ? fld[7] : nf == 6 ? fld[5] : NULL;
			if (!text || (nf == 8 && strcmp(fld[5], "-") && strcmp(fld[5], "edit")) || !matchAll(text, words, nw))
				continue;
			char buf[700], date[32];
			time_t ts = (time_t)atol(fld[0]);
			strftime(date, sizeof date, "%Y-%m-%d %H:%M", localtime(&ts));
			snprintf(buf, sizeof buf, "%s  %s  %s: %s", date, where, fld[2], text);
			total++;
			/* keep the 30 newest */
			int slot = nhits < 30 ? nhits++ : -1;
			if (slot < 0) {
				int old = 0;
				for (int i = 1; i < 30; i++)
					if (hitTs[i] < hitTs[old])
						old = i;
				if (hitTs[old] > (long)ts)
					continue;
				free(hits[old]);
				slot = old;
			}
			hits[slot] = xstrdup(buf);
			hitTs[slot] = (long)ts;
		}
		if (f)
			fclose(f);
	}
	if (d)
		closedir(d);
	for (int i = 1; i < nhits; i++)	/* oldest first */
		for (int j = i; j > 0 && hitTs[j - 1] > hitTs[j]; j--) {
			long t = hitTs[j];
			char *h = hits[j];
			hitTs[j] = hitTs[j - 1];
			hits[j] = hits[j - 1];
			hitTs[j - 1] = t;
			hits[j - 1] = h;
		}
	if (!total)
		wq_sys(out, "Nothing in your history matches \"%s\".", query);
	else
		wq_sys(out, "%d line%s in your history match \"%s\"%s:", total, total == 1 ? "" : "s", query, total > 30 ? " (newest 30)" : "");
	for (int i = 0; i < nhits; i++) {
		wq_sys(out, "  %s", hits[i]);
		free(hits[i]);
	}
}

/* ---------------------------------------------------------------- commands */

/* safety code: both signing keys, in a fixed order, hashed into six groups of five digits */
const char *wq_safety_code(Peer *p)
{
	static char out[48];
	unsigned char a[32], b[32], md[32];
	if (!p || !unhex(a, 32, myPk) || !unhex(b, 32, p->pk))
		return NULL;
	int mineFirst = memcmp(a, b, 32) < 0;
	unsigned char in[13 + 64];
	memcpy(in, "wmqtt-safety1", 13);
	memcpy(in + 13, mineFirst ? a : b, 32);
	memcpy(in + 45, mineFirst ? b : a, 32);
	SHA256(in, sizeof in, md);
	out[0] = 0;
	for (int i = 0; i < 6; i++) {
		unsigned long v = (unsigned long)md[i * 4] << 24 | (unsigned long)md[i * 4 + 1] << 16 |
				  (unsigned long)md[i * 4 + 2] << 8 | md[i * 4 + 3];
		snprintf(out + strlen(out), sizeof out - strlen(out), "%s%05lu", i ? " " : "", v % 100000);
	}
	return out;
}

static void pubLock(Conv *c, int epoch)
{
	char t[200], body[16];
	snprintf(t, sizeof t, "%s/room/%s/lock", base, c->name);
	snprintf(body, sizeof body, "%d", epoch);
	mosquitto_property *p = idProps("lock");
	textProps(&p);
	signProps(&p, "lock", c->key, NULL, NULL, "", body, (int)strlen(body));
	pubn(t, body, (int)strlen(body), 1, 1, p, NULL, 0);
	if (epoch > c->lockEpoch)
		c->lockEpoch = epoch;
}

/* hands one person a room key through a direct message (sealed for each of their computers) */
static int giveKey(Conv *room, const RoomKey *k, const char *uid)
{
	char data[2400], hx[65];
	Peer *p = !strcmp(uid, myUid) ? &selfPeer : wq_peer(uid);
	if (!p || !hasPrekey(p) || !mosq)
		return 0;
	long d = today() > k->day ? today() : k->day;
	unsigned char c[32];
	chainAt(k, d, c);	/* from today on: someone invited now does not read what came before */
	tohex(hx, c, 32);
	memset(c, 0, sizeof c);
	snprintf(data, sizeof data, "%d:%ld:%s:%s", k->epoch, d, hx, k->holders);
	Conv dm;	/* not a chat: nothing appears in the list */
	memset(&dm, 0, sizeof dm);
	snprintf(dm.key, sizeof dm.key, "@%s", p->uid);
	scopy(dm.name, sizeof dm.name, p == &selfPeer ? myNick : p->nick);
	char mid[24];
	int pmid;
	return sendItem(&dm, "roomkey", room->name, data, (int)strlen(data), NULL, 0, 0, mid, &pmid) == MOSQ_ERR_SUCCESS;
}

/* sends a key to every holder but us; the names that could not be reached go into missed */
static int giveKeyAll(Conv *room, const RoomKey *k, char *missed, size_t n)
{
	char h[2200], *sv = NULL;
	int sent = 0;
	scopy(h, sizeof h, k->holders);
	missed[0] = 0;
	for (char *u = strtok_r(h, ",", &sv); u; u = strtok_r(NULL, ",", &sv)) {
		if (!strcmp(u, myUid))
			continue;
		if (giveKey(room, k, u))
			sent++;
		else {
			Peer *p = wq_peer(u);
			snprintf(missed + strlen(missed), n - strlen(missed), "%s%s", *missed ? ", " : "", p ? p->nick : u);
		}
	}
	if (selfPeer.ndev)	/* and our own other computers */
		giveKey(room, k, myUid);
	return sent;
}

static int lockCommand(Conv *c, const char *cmd, char *arg)
{
	char missed[600];
	if (!c || !c->isRoom || !c->joined) {
		wq_sys(c, "Use %s in a room you have joined.", cmd);
		return 1;
	}
	int ep = rkNewest(c->name);
	if (!strcmp(cmd, "/lock")) {
		if (ep || c->lockEpoch) {
			wq_sys(c, "#%s is already locked. /invite nick gives someone its key; /rekey [nick...] changes it.", c->name);
			return 1;
		}
		unsigned char key[32];
		RAND_bytes(key, 32);
		RoomKey *k = rkStore(c->name, 1, today(), key, myUid);
		memset(key, 0, sizeof key);
		(void)k;
		pubLock(c, 1);
		wq_sys(c, "#%s is now locked: new messages are sealed with a key only you have. /invite nick to give it to others.", c->name);
	} else if (!strcmp(cmd, "/invite")) {
		Peer *p = *arg ? wq_peer_nick(arg) : NULL;
		if (!ep) {
			wq_sys(c, c->lockEpoch ? "You do not have the key of #%s." : "#%s is not locked (/lock first).", c->name);
			return 1;
		}
		if (!p || p->clash) {
			wq_sys(c, p ? "%s is using an unexpected key; check with them first (/verify)." : "Nobody called %s has been seen.", arg);
			return 1;
		}
		RoomKey *k = rkFind(c->name, ep);
		if (!k)
			return 1;
		char hold[2200];
		scopy(hold, sizeof hold, k->holders);
		holderAdd(hold, sizeof hold, p->uid);
		k = rkStore(c->name, ep, k->day, k->key, hold);
		int sent = giveKeyAll(c, k, missed, sizeof missed);	/* the new holder included */
		wq_sys(c, "Gave %s the key to #%s%s%s.", p->nick, c->name, sent > 1 ? " and told the other key holders" : "",
		       *missed ? "; could not reach " : "");
		if (*missed)
			wq_sys(c, "Not reached: %s.", missed);
	} else if (!strcmp(cmd, "/rekey")) {
		if (!ep) {
			wq_sys(c, c->lockEpoch ? "You do not have the key of #%s." : "#%s is not locked (/lock first).", c->name);
			return 1;
		}
		RoomKey *old = rkFind(c->name, ep);
		char hold[2200], removed[600] = "", *sv = NULL;
		scopy(hold, sizeof hold, old->holders);
		for (char *nk = strtok_r(arg, " ,", &sv); nk; nk = strtok_r(NULL, " ,", &sv)) {
			char keep[2200] = "", *s2 = NULL, tmp[2200];
			Peer *p = wq_peer_nick(nk);
			if (!p || !holderHas(hold, p->uid)) {
				wq_sys(c, "%s does not have the key of #%s.", nk, c->name);
				continue;
			}
			scopy(tmp, sizeof tmp, hold);
			for (char *u = strtok_r(tmp, ",", &s2); u; u = strtok_r(NULL, ",", &s2))
				if (strcmp(u, p->uid))
					holderAdd(keep, sizeof keep, u);
			scopy(hold, sizeof hold, keep);
			snprintf(removed + strlen(removed), sizeof removed - strlen(removed), "%s%s", *removed ? ", " : "", p->nick);
		}
		holderAdd(hold, sizeof hold, myUid);
		unsigned char key[32];
		RAND_bytes(key, 32);
		int ne = (ep > c->lockEpoch ? ep : c->lockEpoch) + 1;
		RoomKey *k = rkStore(c->name, ne, today(), key, hold);
		memset(key, 0, sizeof key);
		int sent = giveKeyAll(c, k, missed, sizeof missed);
		pubLock(c, ne);
		wq_sys(c, "New key for #%s (generation %d) sent to %d %s.%s%s", c->name, ne, sent, sent == 1 ? "person" : "people",
		       *removed ? " Left out: " : "", removed);
		if (*missed)
			wq_sys(c, "Not reached (run /rekey again once they have been online): %s.", missed);
	} else {	/* /holders */
		RoomKey *k = ep ? rkFind(c->name, ep) : NULL;
		char h[2200], out[1500] = "", *sv = NULL;
		if (!k) {
			wq_sys(c, c->lockEpoch ? "You do not have the key of #%s." : "#%s is not locked.", c->name);
			return 1;
		}
		scopy(h, sizeof h, k->holders);
		for (char *u = strtok_r(h, ",", &sv); u; u = strtok_r(NULL, ",", &sv)) {
			Peer *p = wq_peer(u);
			snprintf(out + strlen(out), sizeof out - strlen(out), "%s%s", *out ? ", " : "",
				 !strcmp(u, myUid) ? myNick : p ? p->nick : u);
		}
		wq_sys(c, "Key holders of #%s (generation %d): %s", c->name, ep, out);
	}
	changed(c);
	lists();
	return 1;
}

static const char *HELP =
	"Commands: /join room  /leave  /rooms  /msg nick [text]  /topic text  /pin text  /unpin\n"
	"  /reply [nick] text  /react emoji [nick]  /edit text  /delete  /remove nick (moderators)\n"
	"  /send path  /search words  /nick name  /who  /away  /back  /ping nick  /trust nick\n"
	"  /verify nick [yes]  /unverify nick  /lock  /invite nick  /rekey [nick...]  /holders  /devices\n"
	"  /status [text]  /whois nick  /poll question | option | option...  /vote n [nick]  /thread [nick]\n"
	"  /ignore nick  /unignore nick  /ignored  /report nick reason  /emoji  /sticker add|remove name [file]  /stickers  /avatar [file]\n"
	"  /read (mark read on all your computers)  /unread  /seen (who read the last line)  /seenmarks on|off\n"
	"  /export [txt|html|json] [file]  /keys [nick] (key changes seen)";

int wq_command(Conv *c, const char *input)
{
	char line[2048];
	if (!input || input[0] != '/')
		return 0;
	scopy(line, sizeof line, input);
	char *arg = strchr(line, ' ');
	if (arg)
		*arg++ = 0;
	else
		arg = line + strlen(line);
	while (*arg == ' ')
		arg++;
	if (!strcmp(line, "/lock") || !strcmp(line, "/invite") || !strcmp(line, "/rekey") || !strcmp(line, "/holders"))
		return lockCommand(c, line, arg);
	if (!strcmp(line, "/join") && *arg)
		wq_join(arg);
	else if (!strcmp(line, "/leave"))
		wq_leave(c);
	else if (!strcmp(line, "/topic"))
		wq_set_topic(c, arg);
	else if (!strcmp(line, "/pin"))
		wq_set_pin(c, arg);
	else if (!strcmp(line, "/unpin"))
		wq_set_pin(c, NULL);
	else if (!strcmp(line, "/send") && *arg)
		wq_send_file(c, arg);
	else if (!strcmp(line, "/away"))
		wq_presence(ST_AWAY);
	else if (!strcmp(line, "/back"))
		wq_presence(ST_ON);
	else if (!strcmp(line, "/nick") && *arg) {
		wq_set_nick(arg);
		wq_sys(c, "You are now %s.", myNick);
	} else if (!strcmp(line, "/search") && *arg)
		search(c, arg);
	else if (!strcmp(line, "/who")) {
		char buf[1500] = "";
		int n = 0;
		for (int i = 0; i < npeers; i++)
			if (peers[i].status != ST_OFF) {
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s%s%s%s%s", n++ ? ", " : "", peers[i].nick,
					 peers[i].status == ST_AWAY ? " (away)" : "", peers[i].clash ? " (other key)" : "",
					 peers[i].verified ? " (verified)" : "");
			}
		wq_sys(c, "%s", n ? buf : "Nobody else is online.");
	} else if (!strcmp(line, "/edit") && *arg) {
		Msg *m = wq_last(c, myUid, NULL);
		if (!m)
			wq_sys(c, "You have no message here to edit.");
		else
			wq_send(c, "edit", m->mid, arg, (int)strlen(arg), NULL, 0, NULL, 0);
	} else if (!strcmp(line, "/delete")) {
		Msg *m = wq_last(c, myUid, NULL);
		if (!m)
			wq_sys(c, "You have no message here to delete.");
		else
			wq_send(c, "delete", m->mid, "", 0, NULL, 0, NULL, 0);
	} else if (!strcmp(line, "/remove") && *arg) {
		Msg *m = c && c->isRoom ? wq_last(c, NULL, arg) : NULL;
		if (!m)
			wq_sys(c, "No message from %s in this room to remove.", arg);
		else
			wq_send(c, "delete", m->mid, "", 0, NULL, 0, NULL, 1);
	} else if (!strcmp(line, "/reply") && *arg) {
		/* "/reply nick text" answers nick's last message; "/reply text" the last one from someone else */
		char who[40] = "", *text = arg;
		char *sp = strchr(arg, ' ');
		if (sp) {
			snprintf(who, sizeof who, "%.*s", (int)(sp - arg), arg);
			if (wq_last(c, NULL, who))
				text = sp + 1;
			else
				who[0] = 0;
		}
		Msg *m = NULL;
		if (*who)
			m = wq_last(c, NULL, who);
		else
			for (int i = c ? c->n - 1 : -1; i >= 0 && !m; i--)
				if (!c->m[i].sys && !c->m[i].mine && !c->m[i].deleted && *c->m[i].mid)
					m = &c->m[i];
		if (!m)
			wq_sys(c, "Nothing here to reply to.");
		else
			wq_send(c, NULL, m->mid, text, (int)strlen(text), NULL, 0, text, 0);
	} else if (!strcmp(line, "/react") && *arg) {
		char what[24], *sp = strchr(arg, ' ');
		snprintf(what, sizeof what, "%.*s", sp ? (int)(sp - arg) : (int)strlen(arg), arg);
		Msg *m = sp ? wq_last(c, NULL, sp + 1) : NULL;
		if (!sp)
			for (int i = c ? c->n - 1 : -1; i >= 0 && !m; i--)
				if (!c->m[i].sys && !c->m[i].deleted && *c->m[i].mid)
					m = &c->m[i];
		if (!m)
			wq_sys(c, "Nothing here to react to.");
		else
			wq_send(c, "react", m->mid, what, (int)strlen(what), NULL, 0, NULL, 0);
	} else if ((!strcmp(line, "/verify") || !strcmp(line, "/unverify")) && *arg) {
		char nick[40], *sp = strchr(arg, ' ');
		snprintf(nick, sizeof nick, "%.*s", sp ? (int)(sp - arg) : (int)strlen(arg), arg);
		Peer *p = wq_peer_nick(nick);
		const char *code = wq_safety_code(p);
		if (!p || !code)
			wq_sys(c, "Nobody called %s has been seen.", nick);
		else if (p->clash)
			wq_sys(c, "%s is using a different key than the one you know; /trust %s first if that is expected.", nick, nick);
		else if (!strcmp(line, "/unverify")) {
			knownMarkVerified(p->nick, p->uid, 0);
			p->verified = 0;
			wq_sys(c, "%s is no longer marked as verified.", p->nick);
		} else if (sp && !strcasecmp(sp + 1, "yes")) {
			knownMarkVerified(p->nick, p->uid, 1);
			keyHistAdd(p->nick, "", p->uid, "verified");
			p->verified = 1;
			wq_sys(c, "%s is verified. You will get a warning if their key ever changes.", p->nick);
		} else
			wq_sys(c, "Safety code for you and %s: %s\nCompare it with %s in person or on a call. If it is the same on both sides: /verify %s yes",
			       p->nick, code, p->nick, p->nick);
		lists();
	} else if (!c && (!strcmp(line, "/export") || !strcmp(line, "/seen"))) {
		wq_sys(NULL, "Open a conversation first.");
	} else if (!strcmp(line, "/export")) {	/* /export [txt|html|json] [file] */
		char fmt[8] = "txt", path[600] = "", *rest = arg;
		if (!strncasecmp(rest, "html", 4) || !strncasecmp(rest, "json", 4) || !strncasecmp(rest, "txt", 3)) {
			int l = !strncasecmp(rest, "txt", 3) ? 3 : 4;
			if (!rest[l] || rest[l] == ' ') {
				snprintf(fmt, sizeof fmt, "%.*s", l, rest);
				rest += l;
				while (*rest == ' ')
					rest++;
			}
		}
		if (*rest)
			scopy(path, sizeof path, rest);
		else {
			const char *home = getenv("HOME");
			snprintf(path, sizeof path, "%s/wmqtt-%s-%s.%s", home ? home : ".", cfgSpace, c->name, fmt);
		}
		for (char *q = fmt; *q; q++)
			*q = (char)tolower((unsigned char)*q);
		if (wq_export(c, path, fmt))
			wq_sys(c, "Saved this conversation to %s", path);
		else
			wq_sys(c, "Could not write %s: %s", path, strerror(errno));
	} else if (!strcmp(line, "/keys")) {	/* /keys [nick]: key changes seen */
		char out[4000];
		int n = wq_key_history(arg, out, sizeof out);
		if (!n)
			wq_sys(c, *arg ? "No key changes seen for %s." : "No key changes seen.%s", *arg ? arg : "");
		else {
			size_t l = strlen(out);
			if (l && out[l - 1] == '\n')
				out[l - 1] = 0;
			wq_sys(c, "Key changes%s%s:\n%s", *arg ? " for " : "", arg, out);
		}
	} else if (!strcmp(line, "/seen")) {	/* who has read the last line here */
		char who[400];
		Msg *last = NULL;
		for (int i = c->n - 1; i >= 0 && !last; i--)
			if (!c->m[i].sys)
				last = &c->m[i];
		if (!c->isRoom)
			wq_sys(c, "Direct messages show delivery and reading as receipts.");
		else if (!last || !wq_seen_by(c, last, who, sizeof who))
			wq_sys(c, "Nobody has said they read the last line yet.");
		else
			wq_sys(c, "Seen by %s.", who);
	} else if (!strcmp(line, "/seenmarks")) {	/* on|off: tell rooms how far we read */
		if (!strcasecmp(arg, "on") || !strcasecmp(arg, "off"))
			wq_share_seen = !strcasecmp(arg, "on");
		wq_sys(c, wq_share_seen ? "Rooms see how far you have read (/seenmarks off to stop)." :
		       "Rooms do not see how far you have read (/seenmarks on to share it).");
	} else if (!strcmp(line, "/rooms")) {	/* the room directory */
		WqRoomInfo ri[160];
		int n = wq_directory(ri, 160);
		char buf[4000] = "";
		for (int i = 0; i < n; i++)
			snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "\n  #%s  %d here%s%s%s%s%s", ri[i].room, ri[i].here,
				 ri[i].joined ? ", joined" : "", ri[i].locked ? ", locked" : "", ri[i].private_ ? ", private" : "",
				 *ri[i].topic ? "  -  " : "", ri[i].topic);
		wq_sys(c, "Rooms:%s%s", n ? buf : " none seen yet", n ? "\n/join a name to go in." : "");
	} else if ((!strcmp(line, "/ignore") || !strcmp(line, "/unignore")) && *arg) {
		wq_ignore(arg, !strcmp(line, "/ignore"));
	} else if (!strcmp(line, "/ignored")) {
		char buf[1200] = "";
		for (int i = 0; i < nignored; i++) {
			Peer *p = wq_peer(ignoredList[i]);
			snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s%s", *buf ? ", " : "", p ? p->nick : ignoredList[i]);
		}
		wq_sys(c, *buf ? "Ignoring: %s" : "You are not ignoring anyone.%s", buf);
	} else if (!strcmp(line, "/report") && *arg) {
		char *sp = strchr(arg, ' ');
		if (sp)
			*sp++ = 0;
		wq_report(c, arg, sp ? sp : "");
	} else if (!strcmp(line, "/read")) {	/* mark this conversation read, on all our computers */
		if (c) {
			wq_seen(c);
			wq_sys(c, "Marked as read.");
		}
	} else if (!strcmp(line, "/unread")) {
		char buf[1500] = "";
		for (int i = 0; i < nconvs; i++) {
			if (convs[i]->readTs)
				countUnread(convs[i]);
			if (convs[i]->unread)
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s%s%s %d", *buf ? ", " : "", convs[i]->isRoom ? "#" : "@",
					 convs[i]->name, convs[i]->unread);
		}
		wq_sys(c, *buf ? "Unread: %s" : "Nothing unread.%s", buf);
	} else if (!strcmp(line, "/emoji")) {
		wq_sys(c, "Type these in any message: %s", wq_emoji_list());
	} else if (!strcmp(line, "/sticker") && *arg) {
		char *a[3] = { 0 }, *sv = NULL;
		int n = 0;
		for (char *t = strtok_r(arg, " ", &sv); t && n < 3; t = strtok_r(NULL, " ", &sv))
			a[n++] = t;
		if (n == 3 && !strcmp(a[0], "add"))
			wq_set_sticker(c, a[1], a[2]);
		else if (n == 2 && !strcmp(a[0], "remove"))
			wq_set_sticker(c, a[1], NULL);
		else
			wq_sys(c, "/sticker add name file   /sticker remove name   (then :name: in a message shows it)");
	} else if (!strcmp(line, "/stickers")) {
		char dir[600], buf[1500] = "", pre[50];
		DIR *d;
		struct dirent *e;
		pictureDir(dir, sizeof dir, "stickers");
		snprintf(pre, sizeof pre, "%s-", c && c->isRoom ? c->name : "");
		if ((d = opendir(dir))) {
			while ((e = readdir(d)))
				if (!strncmp(e->d_name, pre, strlen(pre)) && endsWith(e->d_name, ".img"))
					snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s:%.*s:", *buf ? "  " : "",
						 (int)(strlen(e->d_name) - strlen(pre) - 4), e->d_name + strlen(pre));
			closedir(d);
		}
		wq_sys(c, *buf ? "Stickers here: %s" : "No stickers in this room yet (/sticker add name file).%s", buf);
	} else if (!strcmp(line, "/avatar")) {
		if (*arg && wq_set_avatar(arg))
			wq_sys(c, "Your picture is set.");
		else if (!*arg) {
			wq_set_avatar(NULL);
			wq_sys(c, "Your picture is removed.");
		}
	} else if (!strcmp(line, "/status")) {
		wq_set_note(arg);
		wq_sys(c, *arg ? "Your status: %s" : "Status text cleared.%s", *arg ? arg : "");
	} else if (!strcmp(line, "/poll") && *arg) {
		const char *opts[10];
		char *parts[12], *sv = NULL;
		int n = 0;
		for (char *t = strtok_r(arg, "|", &sv); t && n < 12; t = strtok_r(NULL, "|", &sv)) {
			while (*t == ' ')
				t++;
			char *e = t + strlen(t);
			while (e > t && e[-1] == ' ')
				*--e = 0;
			if (*t)
				parts[n++] = t;
		}
		for (int i = 1; i < n && i <= 10; i++)
			opts[i - 1] = parts[i];
		wq_send_poll(c, n ? parts[0] : "", opts, n - 1 > 10 ? 11 : n - 1);
	} else if (!strcmp(line, "/vote") && *arg) {
		char *sp = strchr(arg, ' ');
		wq_vote(c, lastPoll(c, sp ? sp + 1 : NULL), atoi(arg));
	} else if (!strcmp(line, "/thread")) {	/* the last message's conversation thread (or nick's) */
		Msg *m = NULL;
		for (int i = c ? c->n - 1 : -1; i >= 0 && !m; i--)
			if (!c->m[i].sys && *c->m[i].mid && (!*arg || !strcasecmp(c->m[i].nick, arg)))
				m = &c->m[i];
		while (m && *m->ref && wq_msg(c, m->ref))	/* climb to the start */
			m = wq_msg(c, m->ref);
		if (!m) {
			wq_sys(c, "No thread here.");
			return 1;
		}
		char buf[4000];
		snprintf(buf, sizeof buf, "Thread: %s: %s", m->nick, m->text);
		int n = 0;
		for (int i = 0; i < c->n; i++)
			if (!c->m[i].sys && !c->m[i].deleted && wq_in_thread(c, &c->m[i], m->mid)) {
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "\n  \xe2\x86\xaa %s: %s", c->m[i].nick, c->m[i].text);
				n++;
			}
		snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "\n(%d %s; /reply %s text answers in it)", n, n == 1 ? "reply" : "replies", m->nick);
		wq_sys(c, "%s", buf);
	} else if (!strcmp(line, "/whois") && *arg) {
		Peer *p = wq_peer_nick(arg);
		if (!p) {
			wq_sys(c, "Nobody called %s has been seen.", arg);
			return 1;
		}
		int on = 0;
		for (int i = 0; i < p->ndev; i++)
			on += p->dev[i].status != ST_OFF;
		const char *owner = wq_name_owner(p->nick);
		wq_sys(c, "%s: %s%s%s%s, key %s%s%s%s%s%s%s", p->nick,
		       p->status == ST_ON ? "online" : p->status == ST_AWAY ? "away" : "offline",
		       on > 1 ? " on several computers" : "", *p->note ? " - " : "", p->note, p->uid,
		       *p->account ? ", account " : "", p->account,
		       p->verified ? ", verified" : "", p->clash ? (owner ? ", NAME REGISTERED TO SOMEONE ELSE" : ", unexpected key") : "",
		       *p->rooms ? ", in " : "", p->rooms);
		if (p->ignored || wq_avatar_path(p->uid))
			wq_sys(c, "%s%s", p->ignored ? "(you are ignoring them) " : "", wq_avatar_path(p->uid) ? "(has a picture)" : "");
	} else if (!strcmp(line, "/devices")) {
		char buf[600] = "";
		for (int i = 0; i < selfPeer.ndev; i++)
			if (selfPeer.dev[i].status != ST_OFF)
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), ", %s", selfPeer.dev[i].dev);
		wq_sys(c, "This computer is %s. Your other computers online: %s", myDevice, *buf ? buf + 2 : "none");
	} else if (!strcmp(line, "/trust") && *arg) {
		Peer *p = NULL;
		for (int i = 0; i < npeers; i++)
			if (!strcasecmp(peers[i].nick, arg) && peers[i].clash)
				p = &peers[i];
		if (!p) {
			wq_sys(c, "Nobody is using the name %s with an unexpected key.", arg);
			return 1;
		}
		keyHistAdd(p->nick, knownUid(p->nick), p->uid, "trusted");
		knownSet(p->nick, p->uid);
		for (int i = 0; i < npeers; i++)
			if (!strcasecmp(peers[i].nick, arg))
				peers[i].clash = &peers[i] != p;
		wq_sys(c, "The name %s now belongs to key %s.", p->nick, p->uid);
		lists();
	} else if (!strcmp(line, "/msg") && *arg) {
		char *text = strchr(arg, ' ');
		if (text)
			*text++ = 0;
		wq_open_dm(arg);
		if (text && *text && cur && !cur->isRoom)
			wq_say(cur, text, 0);
	} else if (!strcmp(line, "/ping") && *arg) {
		Peer *p = wq_peer_nick(arg);
		char t[200], rt[200];
		if (!p || connState != 2) {
			wq_sys(c, "Cannot ping %s.", arg);
			return 1;
		}
		randhex(pingCorr, 6);
		gettimeofday(&pingAt, NULL);
		mosquitto_property *pr = idProps(NULL);
		snprintf(rt, sizeof rt, "%s/user/%s/reply", base, myUid);
		mosquitto_property_add_string(&pr, MQTT_PROP_RESPONSE_TOPIC, rt);
		mosquitto_property_add_binary(&pr, MQTT_PROP_CORRELATION_DATA, pingCorr, (uint16_t)strlen(pingCorr));
		mosquitto_property_add_int32(&pr, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 10);
		snprintf(t, sizeof t, "%s/user/%s/rpc", base, p->uid);
		pub(t, "ping", 0, 0, pr, NULL, 0);
	} else
		wq_sys(c, "%s", HELP);
	return 1;
}

/* ---------------------------------------------------- account sign-up */

typedef struct {
	int stage;		/* 1 connected, 2 subscribed and request sent, 3 answered */
	char text[220], topic[96];
	const char *user, *pass, *invite, *op, *newpass;
} Signup;

static void suConnect(struct mosquitto *m, void *o, int rc, int flags, const mosquitto_property *props)
{
	(void)flags; (void)props;
	Signup *su = o;
	if (rc) {
		snprintf(su->text, sizeof su->text, "The broker does not accept sign-up connections (%s).", mosquitto_reason_string(rc));
		su->stage = 3;
		return;
	}
	su->stage = 1;
	mosquitto_subscribe_v5(m, NULL, su->topic, 1, 0, NULL);
}

static void suSubscribed(struct mosquitto *m, void *o, int mid, int n, const int *granted, const mosquitto_property *props)
{
	(void)mid; (void)props;
	Signup *su = o;
	if (n < 1 || granted[0] >= 128) {
		scopy(su->text, sizeof su->text, "Sign-up is not enabled on this broker.");
		su->stage = 3;
		return;
	}
	mosquitto_property *p = NULL;
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "user", su->user);
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "invite", su->invite);
	if (su->op && strcmp(su->op, "create")) {	/* changing or deleting an account: the payload is its current password */
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "op", su->op);
		if (su->newpass)
			mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "new", su->newpass);
	}
	mosquitto_property_add_string(&p, MQTT_PROP_RESPONSE_TOPIC, su->topic);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 30);
	mosquitto_publish_v5(m, NULL, "wmqtt-signup/request", (int)strlen(su->pass), su->pass, 1, false, p);
	mosquitto_property_free_all(&p);
	su->stage = 2;
}

static void suMessage(struct mosquitto *m, void *o, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	(void)m; (void)props;
	Signup *su = o;
	snprintf(su->text, sizeof su->text, "%.*s", msg->payloadlen, (char *)msg->payload);
	su->stage = 3;
}

int wq_signup(const char *host, int port, int tls, const char *cafile, const char *user, const char *pass,
	      const char *invite, char *out, size_t n)
{
	return wq_account("create", host, port, tls, cafile, user, pass, NULL, invite, out, n);
}

int wq_account(const char *op, const char *host, int port, int tls, const char *cafile, const char *user, const char *pass,
	       const char *newpass, const char *invite, char *out, size_t n)
{
	char rnd[20];
	Signup su;
	memset(&su, 0, sizeof su);
	su.op = op;
	su.newpass = newpass;
	randhex(rnd, 8);
	snprintf(su.topic, sizeof su.topic, "wmqtt-signup/reply/%s", rnd);
	su.user = user;
	su.pass = pass;
	su.invite = invite ? invite : "";
	struct mosquitto *m = mosquitto_new(NULL, true, &su);	/* anonymous, throwaway session */
	mosquitto_int_option(m, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (tls && cafile && *cafile)
		mosquitto_tls_set(m, cafile, NULL, NULL, NULL, NULL);
	else if (tls)
		mosquitto_int_option(m, MOSQ_OPT_TLS_USE_OS_CERTS, 1);
	mosquitto_connect_v5_callback_set(m, suConnect);
	mosquitto_subscribe_v5_callback_set(m, suSubscribed);
	mosquitto_message_v5_callback_set(m, suMessage);
	int rc = mosquitto_connect_bind_v5(m, host, port, 30, NULL, NULL);
	if (rc)
		snprintf(su.text, sizeof su.text, "Cannot reach %s:%d (%s).", host, port, mosquitto_strerror(rc));
	for (int i = 0; !rc && i < 100 && su.stage < 3; i++)	/* up to ten seconds */
		if (mosquitto_loop(m, 100, 1))
			break;
	mosquitto_disconnect(m);
	mosquitto_destroy(m);
	if (!*su.text)
		scopy(su.text, sizeof su.text, su.stage == 2 ? "No answer. The sign-up service may not be running on this broker."
		      : "Sign-up is not available on this broker.");
	scopy(out, n, !strncmp(su.text, "error: ", 7) ? su.text + 7 : su.text);
	return !strcmp(su.text, "ok");
}

/* for services: who really sent this room message?  1 and the sender's uid when
 * the signature holds; *chunk says it is a piece of a file rather than a line */
int wq_room_sender(const struct mosquitto_message *msg, const mosquitto_property *props, const char *room, char *uid, int *chunk,
		   char *mid, long *ts)
{
	Hdr h;
	char extra[3000], ctx[64], u[20];
	readHdr(props, &h);
	*chunk = *h.fid != 0;
	uid[0] = 0;
	scopy(mid, 24, h.mid);
	*ts = atol(h.ts);
	msgExtra(&h, extra, sizeof extra);
	snprintf(ctx, sizeof ctx, "#%s", room);
	uidOf(h.pk, u);
	const char *f[] = { "wmqtt1", h.mid, ctx, h.xk, h.ts, h.op, h.ref, extra };
	if (!*h.sig || !*u || strcmp(u, h.uid) || !verifyHex(h.pk, h.sig, f, 8, msg->payload, (size_t)msg->payloadlen))
		return 0;
	scopy(uid, 20, u);
	return 1;
}
