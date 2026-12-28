/*
 * wmqtt-core: protocol, crypto and message model shared by the WMQtt programs.
 *
 * Topic tree (B = wmqtt/<space>):
 *   B/presence/<uid>             retained status, cleared by the Last Will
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
 *   Direct messages: each message uses a fresh X25519 key against the
 *   recipient's current prekey.  Prekeys rotate daily and are destroyed after
 *   eight days, so a stolen identity key cannot open older direct messages.
 */
#define _GNU_SOURCE
#include "wmqtt-core.h"

#include <ctype.h>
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

enum { SUB_PRESENCE = 1, SUB_META, SUB_TYPING, SUB_INBOX, SUB_ROOMMSG, SUB_PIN, SUB_MOD };

WqHooks wq_hooks;
void (*wq_log)(struct mosquitto *, void *, int, const char *);

char myNick[40], myUid[20], myPk[65], base[96], cfgSpace[40] = "lobby", cfgPhrase[128];
int myStatus = ST_ON, haveSpaceKey, connState, wantConn;
char statusExtra[96];
int wq_keep_history = 1, wq_want_history = 1, wq_quiet;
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

void wq_init(const char *keyfile)
{
	unsigned char raw[64], pub[32];
	size_t len = 32;
	if (keyfile && *keyfile)
		scopy(keyPath, sizeof keyPath, keyfile);
	else {
		appDir(keyPath, sizeof keyPath);
		strncat(keyPath, "/identity.key", sizeof keyPath - strlen(keyPath) - 1);
	}
	FILE *f = fopen(keyPath, "rb");
	if (!f || fread(raw, 1, 64, f) != 64) {
		RAND_bytes(raw, 64);
		mode_t old = umask(077);
		FILE *o = fopen(keyPath, "wb");
		umask(old);
		if (o) {
			fwrite(raw, 1, 64, o);
			fclose(o);
		}
	}
	if (f)
		fclose(f);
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
	if (!*myNick)
		level(myNick, sizeof myNick, getenv("USER") ? getenv("USER") : "guest", 0);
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
	char path[640], tmp[660], hex[65];
	prekPath(path, sizeof path);
	snprintf(tmp, sizeof tmp, "%s.new", path);
	mode_t old = umask(077);
	FILE *f = fopen(tmp, "w");
	umask(old);
	if (!f)
		return;
	for (int i = 0; i < nprek; i++) {
		tohex(hex, prek[i].priv, 32);
		fprintf(f, "%s\t%ld\t%s\n", prek[i].id, prek[i].created, hex);
	}
	memset(hex, 0, sizeof hex);
	fclose(f);
	/* overwrite the old file before it goes, so destroyed keys are not left in it */
	FILE *o = fopen(path, "r+");
	if (o) {
		fseek(o, 0, SEEK_END);
		long sz = ftell(o);
		rewind(o);
		for (long i = 0; i < sz; i++)
			fputc(0, o);
		fclose(o);
	}
	rename(tmp, path);
}

static void prekLoad(void)
{
	char path[640], line[256];
	prekPath(path, sizeof path);
	nprek = 0;
	FILE *f = fopen(path, "r");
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

static struct { char nick[40]; char uid[20]; } known[512];
static int nknown;

static void knownPath(char *path, size_t n)
{
	spaceDir(path, n);
	strncat(path, "/known-nicks", n - strlen(path) - 1);
}

static void knownSave(void)
{
	char path[600];
	knownPath(path, sizeof path);
	FILE *f = fopen(path, "w");
	for (int i = 0; f && i < nknown; i++)
		fprintf(f, "%s\t%s\n", known[i].nick, known[i].uid);
	if (f)
		fclose(f);
}

/* 1 if the nickname already belongs to a different key */
static int knownCheck(const char *nick, const char *uid)
{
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

static void knownSet(const char *nick, const char *uid)
{
	int found = 0;
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick)) {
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
	knownPath(path, sizeof path);
	nknown = 0;
	FILE *f = fopen(path, "r");
	while (f && nknown < 512 && fgets(line, sizeof line, f)) {
		char *tab = strchr(line, '\t');
		if (!tab)
			continue;
		*tab++ = 0;
		tab[strcspn(tab, "\n")] = 0;
		scopy(known[nknown].nick, sizeof known[0].nick, line);
		scopy(known[nknown++].uid, sizeof known[0].uid, tab);
	}
	if (f)
		fclose(f);
	knownSet(myNick, myUid);	/* our own name is ours on this machine */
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
	FILE *f = fopen(path, "a");
	if (!f)
		return;
	fprintf(f, "%ld\t%s\t%s\t%d\t%s\t%s\t%s\t", ts, *uid ? uid : "-", *nick ? nick : "-", flags, *mid ? mid : "-",
		op && *op ? op : "-", ref && *ref ? ref : "-");
	for (const char *p = text; p && *p; p++)
		fputc(*p == '\n' || *p == '\t' || *p == '\r' ? ' ' : *p, f);
	fputc('\n', f);
	fclose(f);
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
		t->nreact = 0;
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
	char path[600], line[4096];
	if (!wq_keep_history)
		return;
	historyPath(c, path, sizeof path);
	FILE *f = fopen(path, "r");
	if (!f)
		return;
	int total = 0;
	while (fgets(line, sizeof line, f))
		total++;
	rewind(f);
	for (int i = 0; fgets(line, sizeof line, f); i++) {
		if (i < total - HISTORY_LOAD * 2)
			continue;
		line[strcspn(line, "\n")] = 0;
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
		m->acked = 1;
		m->text = xstrdup(fld[7]);
	}
	fclose(f);
	for (int i = 1; i < c->n; i++) {	/* archive replays are appended late: order by time */
		Msg t = c->m[i];
		int j = i;
		for (; j > 0 && c->m[j - 1].ts > t.ts; j--)
			c->m[j] = c->m[j - 1];
		c->m[j] = t;
	}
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
}

static Msg *addMsg(Conv *c, const char *uid, const char *nick, const char *text, int mine, int sys, time_t burnAt,
		   const char *mid, int trust, const char *ref, time_t ts, int live)
{
	Msg *m = pushMsg(c);
	scopy(m->mid, sizeof m->mid, mid);
	scopy(m->ref, sizeof m->ref, ref);
	m->trust = trust;
	scopy(m->uid, sizeof m->uid, uid);
	scopy(m->nick, sizeof m->nick, nick);
	m->text = xstrdup(text);
	m->ts = ts ? ts : time(NULL);
	m->mine = mine;
	m->sys = sys;
	m->burnAt = burnAt;
	m->acked = live ? 0 : 1;
	if (!sys && !burnAt)
		histWrite(c, (long)m->ts, uid, nick, mine | trust << 1, mid, NULL, ref, text);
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
	static const char *leaf[] = { "msg", "pin", "typing/+", "mod" };
	static const int ids[] = { SUB_ROOMMSG, SUB_PIN, SUB_TYPING, SUB_MOD };
	char t[200];
	for (int i = 0; i < 4; i++) {
		snprintf(t, sizeof t, "%s/room/%s/%s", base, c->name, leaf[i]);
		if (!on) {
			mosquitto_unsubscribe_v5(mosq, NULL, t, NULL);
			continue;
		}
		/* No Local: the broker does not echo our own lines back to us */
		int opts = i == 1 ? MQTT_SUB_OPT_SEND_RETAIN_ALWAYS : MQTT_SUB_OPT_NO_LOCAL | MQTT_SUB_OPT_SEND_RETAIN_NEVER;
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
	snprintf(t, sizeof t, "%s/presence/+", base);
	spaceSubMid = sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_PRESENCE);
	noAccess = refusalsNoted = 0;
	snprintf(t, sizeof t, "%s/room/+/meta", base);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_META);
	snprintf(t, sizeof t, "%s/user/%s/#", base, myUid);
	sub(t, 2, MQTT_SUB_OPT_SEND_RETAIN_NEVER, SUB_INBOX);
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
	snprintf(extra, sizeof extra, "%s:%s:%s:%s", cs, ss, k ? k->id : "", k ? k->pub : "");
	mosquitto_property *p = idProps("presence");
	textProps(&p);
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
	snprintf(t, sizeof t, "%s/presence/%s", base, myUid);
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
	snprintf(t, sizeof t, "%s/presence/%s", base, myUid);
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
static void requestHistory(Conv *c)
{
	char t[200], rt[200], since[24];
	long last = 0;
	if (connState != 2 || !c->isRoom || !c->joined || c->denied || !wq_want_history)
		return;
	for (int i = c->n - 1; i >= 0 && !last; i--)
		if (!c->m[i].sys)
			last = (long)c->m[i].ts;
	mosquitto_property *p = idProps(NULL);
	snprintf(since, sizeof since, "%ld", last);
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "since", since);
	snprintf(rt, sizeof rt, "%s/user/%s/hist", base, myUid);
	mosquitto_property_add_string(&p, MQTT_PROP_RESPONSE_TOPIC, rt);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 30);
	snprintf(t, sizeof t, "%s/svc/history", base);
	pub(t, c->name, 1, 0, p, NULL, 0);
}

/* ------------------------------------------------------------ receiving */

typedef struct {
	char uid[20], nick[40], mid[24], pk[65], xk[65], sig[129], room[40], file[80];
	char ts[24], op[12], ref[24], eph[65], preid[20], pre[65], conn[24], seq[24];
	int burn;
} Hdr;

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
			{ "conn", h->conn, sizeof h->conn }, { "seq", h->seq, sizeof h->seq },
		};
		if (!strcmp(k, "uid"))
			level(h->uid, sizeof h->uid, v, 0);
		else if (!strcmp(k, "room"))
			level(h->room, sizeof h->room, v, 1);
		else if (!strcmp(k, "burn"))
			h->burn = atoi(v);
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
	} else if (ct && !strcmp(ct, CT_DM)) {
		Prekey *k = prekFind(h->preid);
		unsigned char eph[32], secret[32];
		if (!k)
			*why = "[this direct message used a key that has since been destroyed]";
		else if (unhex(eph, 32, h->eph) && x25519(k->priv, eph, secret)) {
			fsKdf(secret, h->eph, k->pub, h->uid, myUid, key);
			out = unseal(key, aad, msg->payload, msg->payloadlen, len);
			memset(key, 0, sizeof key);
			memset(secret, 0, sizeof secret);
		}
		if (!out && !*(*why))
			*why = "[could not decrypt this direct message]";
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

/* a chat item arrived: a message, or a change to one.  live = 0 for an archive replay. */
static void chatArrived(Conv *c, const struct mosquitto_message *msg, const mosquitto_property *props,
			const Hdr *h, const char *ctx, int live, int viaMod)
{
	char extra[100] = "";
	int stale;
	if (*h->eph)
		snprintf(extra, sizeof extra, "%s:%s", h->eph, h->preid);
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
	addMsg(c, h->uid, h->nick, text, mine, 0, burnAt, h->mid, trust, h->ref, ts, live);
	free(text);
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

static void onPresence(const struct mosquitto_message *msg, const Hdr *h, const char *uid, const char *body)
{
	char u[20], extra[200];
	int stale;
	if (!strcmp(uid, myUid))
		return;
	/* presence must be signed by the key the uid is derived from; anything else is dropped */
	uidOf(h->pk, u);
	snprintf(extra, sizeof extra, "%s:%s:%s:%s", h->conn, h->seq, h->preid, h->pre);
	if (!*u || strcmp(u, uid) || strcmp(h->uid, uid) || checkSender(h, "presence", h->nick, extra, msg->payload, msg->payloadlen, &stale) == TRUST_UNSIGNED)
		return;
	long cn = atol(h->conn), sq = atol(h->seq);
	Peer *p = wq_peer(uid);
	int st = !strcmp(body, "online") ? ST_ON : !strcmp(body, "away") ? ST_AWAY : ST_OFF;
	if (p && (cn < p->conn || (cn == p->conn && sq <= p->seq)))
		return;		/* older than what we know: out of order, or replayed */
	if (!p) {
		if (st == ST_OFF && !*h->pre)
			return;
		if (npeers >= 256)
			return;
		p = &peers[npeers++];
		memset(p, 0, sizeof *p);
		scopy(p->uid, sizeof p->uid, uid);
		p->status = ST_OFF;
	}
	p->conn = cn;
	p->seq = sq;
	if (*h->nick)
		scopy(p->nick, sizeof p->nick, h->nick);
	scopy(p->pk, sizeof p->pk, h->pk);
	scopy(p->xk, sizeof p->xk, h->xk);
	if (*h->pre) {
		scopy(p->pre, sizeof p->pre, h->pre);
		scopy(p->preid, sizeof p->preid, h->preid);
	}
	int clash = knownCheck(p->nick, p->uid);
	if (clash && !p->clash)
		wq_sys(cur, "Careful: someone new is using the name %s with a different key. /trust %s accepts the new key.", p->nick, p->nick);
	p->clash = clash;
	/* the retain flag is only set on stored state replayed at subscribe, not on live changes */
	if (!msg->retain && p->status != st && (st == ST_OFF || p->status == ST_OFF)) {
		wq_sys(cur, "%s is %s", p->nick, st == ST_OFF ? "offline" : "online");
		if (st != ST_OFF && wq_hooks.joined)
			wq_hooks.joined(p);
	}
	p->status = st;
	char key[80];
	snprintf(key, sizeof key, "@%s", p->uid);
	Conv *c = wq_find(key);
	if (c)
		scopy(c->name, sizeof c->name, p->nick);
	lists();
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
	if (nl < 2)
		return;
	Hdr h;
	readHdr(props, &h);
	uint32_t sid = 0;
	mosquitto_property_read_varint(props, MQTT_PROP_SUBSCRIPTION_IDENTIFIER, &sid, false);
	if (!sid) {		/* broker without subscription identifiers */
		if (!strcmp(lv[0], "presence"))
			sid = SUB_PRESENCE;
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
		else
			sid = SUB_ROOMMSG;
	}
	char body[400];
	int blen = msg->payloadlen < (int)sizeof body - 1 ? msg->payloadlen : (int)sizeof body - 1;
	memcpy(body, msg->payload, (size_t)(blen > 0 ? blen : 0));
	body[blen > 0 ? blen : 0] = 0;
	char uid[20];
	level(uid, sizeof uid, lv[1], 0);

	switch (sid) {
	case SUB_PRESENCE:
		onPresence(msg, &h, uid, body);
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
			if (strcmp(c->topic, text)) {
				scopy(c->topic, sizeof c->topic, text);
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
			char ctx[40];
			snprintf(ctx, sizeof ctx, "@%s", myUid);
			Peer *p = wq_peer(h.uid);
			Conv *c = wq_dm(h.uid, p && !p->clash ? p->nick : h.nick);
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
	for (int i = 0; i < npeers; i++)
		peers[i].status = ST_OFF;
	nextRetry = time(NULL) + backoff;
	lists();
	status();
}

static void on_publish(struct mosquitto *m, void *o, int mid, int reason, const mosquitto_property *props)
{
	(void)m; (void)o; (void)props;
	if (mid == stopMid)
		stopAcked = 1;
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
			for (int j = 0; j < convs[i]->n; j++)
				free(convs[i]->m[j].text);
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
	deriveSpaceKey();
	prekLoad();
	prekMaintain();
	lastMaint = time(NULL);
	lists();
}

void wq_set_nick(const char *nick)
{
	char n[40];
	scopy(n, sizeof n, nick);
	for (char *p = n; *p; p++)
		if ((unsigned char)*p < 32)
			*p = ' ';
	if (!*n || !strcmp(n, myNick))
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
	scopy(conn.host, sizeof conn.host, host && *host ? host : "localhost");
	scopy(conn.ca, sizeof conn.ca, cafile);
	scopy(conn.user, sizeof conn.user, user);
	scopy(conn.pass, sizeof conn.pass, pass);
	conn.port = port > 0 ? port : 1883;
	conn.tls = tls;
	conn.persistent = persistent;
	if (persistent)
		snprintf(conn.cid, sizeof conn.cid, "wmqtt-%s-%s", myUid, cfgSpace);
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
	if (now - lastMaint >= 60) {	/* rotate and destroy prekeys on schedule */
		lastMaint = now;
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
Msg *wq_send(Conv *c, const char *op, const char *ref, const void *data, int dlen, const char *file, int burn, const char *shown, int asMod)
{
	char t[200], rt[200], mid[24], ctx[80], extra[140] = "";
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
	/* seal first: the signature covers the bytes that travel */
	unsigned char key[32], *ct = NULL;
	const char *ctype = NULL;
	char eph[65] = "", preid[20] = "";
	int len = dlen;
	scopy(ctx, sizeof ctx, c->key);
	if (c->isRoom) {
		if (haveSpaceKey) {
			ct = seal(spaceKey, ctx, data, dlen, &len);
			ctype = CT_SPACE;
		}
	} else {
		Peer *pp = wq_peer(c->key + 1);
		unsigned char pre[32], epriv[32], epub[32], secret[32];
		if (!pp || !unhex(pre, 32, pp->pre)) {
			wq_sys(c, "Cannot encrypt for %s yet: their prekey has not been seen (they need WMQtt 0.5 and to have been online).", c->name);
			return NULL;
		}
		RAND_bytes(epriv, 32);
		x25519Pub(epriv, epub);
		tohex(eph, epub, 32);
		scopy(preid, sizeof preid, pp->preid);
		if (!x25519(epriv, pre, secret)) {
			wq_sys(c, "Key agreement with %s failed.", c->name);
			return NULL;
		}
		fsKdf(secret, eph, pp->pre, myUid, c->key + 1, key);
		ct = seal(key, ctx, data, dlen, &len);
		memset(key, 0, sizeof key);
		memset(epriv, 0, sizeof epriv);
		memset(secret, 0, sizeof secret);
		ctype = CT_DM;
		snprintf(extra, sizeof extra, "%s:%s", eph, preid);
	}
	const void *wire = ct ? (const void *)ct : data;
	if (*op || file)
		burn = 0;
	randhex(mid, 6);
	mosquitto_property *p = idProps(mid);
	if (ctype)
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, ctype);
	else if (file)
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, "application/octet-stream");
	else
		textProps(&p);
	if (file)
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "file", file);
	if (*eph) {
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "eph", eph);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "preid", preid);
	}
	signProps(&p, mid, ctx, op, ref, extra, wire, len);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, burn ? (uint32_t)burn : MSG_EXPIRY);
	if (burn) {
		char b[12];
		snprintf(b, sizeof b, "%d", burn);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "burn", b);
	}
	if (!*op) {	/* ask for a delivery receipt */
		snprintf(rt, sizeof rt, "%s/user/%s/ack", base, myUid);
		mosquitto_property_add_string(&p, MQTT_PROP_RESPONSE_TOPIC, rt);
		mosquitto_property_add_binary(&p, MQTT_PROP_CORRELATION_DATA, mid, (uint16_t)strlen(mid));
	}
	int pmid = 0, rc;
	if (c->isRoom) {
		snprintf(t, sizeof t, "%s/room/%s/%s", base, c->name, asMod ? "mod" : "msg");
		rc = pubn(t, wire, len, 1, 0, p, &pmid, 0);	/* QoS 1: at least once */
	} else {
		snprintf(t, sizeof t, "%s/user/%s/dm", base, c->key + 1);
		rc = pubn(t, wire, len, 2, 0, p, &pmid, 0);	/* QoS 2: exactly once */
	}
	free(ct);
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

/* a file travels as one signed (and sealed) message with a "file" property */
void wq_send_file(Conv *c, const char *path)
{
	char full[600], name[64], size[24], shown[200];
	if (path[0] == '~' && path[1] == '/')
		snprintf(full, sizeof full, "%s%s", getenv("HOME") ? getenv("HOME") : "", path + 1);
	else
		scopy(full, sizeof full, path);
	FILE *f = fopen(full, "rb");
	if (!f) {
		wq_sys(c, "Cannot open %s.", full);
		return;
	}
	unsigned char *buf = xmalloc(FILE_MAX + 1);
	size_t n = fread(buf, 1, FILE_MAX + 1, f);
	fclose(f);
	if (n > FILE_MAX)
		wq_sys(c, "%s is larger than 2 MB, which is the limit for one message.", full);
	else {
		safeName(name, sizeof name, full);
		sizeText(size, sizeof size, (int)n);
		snprintf(shown, sizeof shown, "sent the file %s (%s)", name, size);
		wq_send(c, NULL, NULL, buf, (int)n, name, 0, shown, 0);
	}
	free(buf);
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
		char path[800], where[80], line[4096];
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
		while (f && fgets(line, sizeof line, f)) {
			line[strcspn(line, "\n")] = 0;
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

static const char *HELP =
	"Commands: /join room  /leave  /msg nick [text]  /topic text  /pin text  /unpin\n"
	"  /reply [nick] text  /react emoji [nick]  /edit text  /delete  /remove nick (moderators)\n"
	"  /send path  /search words  /nick name  /who  /away  /back  /ping nick  /trust nick";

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
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s%s%s%s", n++ ? ", " : "", peers[i].nick,
					 peers[i].status == ST_AWAY ? " (away)" : "", peers[i].clash ? " (other key)" : "");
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
	} else if (!strcmp(line, "/trust") && *arg) {
		Peer *p = NULL;
		for (int i = 0; i < npeers; i++)
			if (!strcasecmp(peers[i].nick, arg) && peers[i].clash)
				p = &peers[i];
		if (!p) {
			wq_sys(c, "Nobody is using the name %s with an unexpected key.", arg);
			return 1;
		}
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
	const char *user, *pass, *invite;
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
	char rnd[20];
	Signup su;
	memset(&su, 0, sizeof su);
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
