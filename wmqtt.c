/*
 * WMQtt - an MQTT 5 chat client for the Window Maker desktop.
 *
 * Toolkit: WINGs (Window Maker's own widget set).  MQTT: libmosquitto.
 * Layout idea: one file, four parts - model, MQTT, user interface,
 * Window Maker integration (app icon window, application menu, defaults).
 *
 * Topic tree (B = wmqtt/<space>):
 *   B/presence/<uid>             retained status, cleared by the Last Will
 *   B/room/<room>/meta           retained room topic line (also room discovery)
 *   B/room/<room>/pin            retained pinned message
 *   B/room/<room>/msg            chat messages, QoS 1
 *   B/room/<room>/typing/<uid>   typing pings, QoS 0, expire after 5 s
 *   B/user/<uid>/dm              direct messages, QoS 2
 *   B/user/<uid>/ack             delivery receipts (response topic)
 *   B/user/<uid>/rpc, /reply     request/response (ping)
 *   B/user/<uid>/typing/<from>   typing pings for direct messages
 *   B/user/<uid>/hist            history replayed by an archive service
 *   B/svc/history                history requests (archivers share this subscription)
 *
 * Security: every person has an Ed25519 signing key and an X25519 key in
 * ~/GNUstep/Library/WMQtt/identity.key.  The uid is a hash of the signing
 * key, messages and presence are signed, nicknames are bound to the first
 * key seen using them, direct messages are encrypted between the two keys,
 * and rooms are encrypted with a key derived from the space passphrase.
 */
#include <WINGs/WINGs.h>
#include <WMaker.h>
#include <X11/Xutil.h>
#include <mosquitto.h>
#include <mqtt_protocol.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <signal.h>
#include <poll.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#define APPNAME "WMQtt"
#define VERSION "0.4"
#define SESSION_EXPIRY (7 * 24 * 3600)	/* broker keeps our session a week */
#define MSG_EXPIRY (24 * 3600)		/* queued chat lines older than a day are dropped */
#define WILL_DELAY 10			/* seconds of grace before "offline" is announced */
#define HISTORY_LOAD 200
#define CT_SPACE "application/vnd.wmqtt.aesgcm"	/* sealed with the space passphrase key */
#define CT_DM "application/vnd.wmqtt.x25519"	/* sealed with a key agreed by two people */

/* subscription identifiers: the broker tags each delivery with the
 * subscription that matched, so routing does not depend on string matching */
enum { SUB_PRESENCE = 1, SUB_META, SUB_TYPING, SUB_INBOX, SUB_ROOMMSG, SUB_PIN };

/* ------------------------------------------------------------------ model */

enum { ST_OFF, ST_ON, ST_AWAY };

typedef struct {
	char uid[20];
	char nick[40];
	int status;
	char pk[65], xk[65];	/* signing and key-agreement public keys, hex */
	int clash;		/* nickname already belongs to a different key */
} Peer;

typedef struct {
	char mid[24];		/* our message id, travels as a user property */
	char uid[20];
	char nick[40];
	char *text;
	time_t ts;
	int mine, sys;
	int pubmid;		/* MQTT packet id while unacknowledged */
	int acked;		/* 1 = broker took it, -1 = broker refused */
	int nrecv;		/* delivery receipts received */
	time_t burnAt;		/* 0 = keep */
	int trust;		/* 0 verified, 1 not signed or bad signature, 2 nickname clash */
} Msg;

/* user properties of an incoming message */
typedef struct {
	char uid[20], nick[40], mid[24], pk[65], xk[65], sig[129], room[40], file[80];
	int burn;
	long ts, since;
} Hdr;

typedef struct {
	char key[80];		/* "#room" or "@uid" */
	char name[64];
	int isRoom, joined;
	char topic[256];
	char pin[400];
	Msg *m;
	int n, cap;
	int unread;
	char typing[40];
	time_t typingUntil;
	struct Det *det;	/* the room's own window, if it was torn off */
} Conv;

/* a conversation in its own window */
typedef struct Det {
	WMWindow *w;
	WMLabel *head;
	WMText *text;
	WMTextField *in;
	WMTextFieldDelegate del;
	Conv *c;
	int shown, focused;
} Det;

static Peer peers[256];
static int npeers;
static Conv *convs[128];
static int nconvs;
static Conv *cur;

/* settings (kept in ~/GNUstep/Defaults/WMQtt) */
static char cfgHost[128] = "localhost";
static int cfgPort = 1883;
static int cfgTLS;
static char cfgUser[64];
static char cfgPass[128];	/* memory only, never written to disk */
static char cfgPhrase[128];	/* space passphrase, memory only */
static char cfgCA[256];		/* optional CA file for brokers with a private certificate */
static char cfgSpace[40] = "lobby";
static char myNick[40];
static char myUid[20];
static char base[96];
static int myStatus = ST_ON;

/* ------------------------------------------------------------- UI globals */

static Display *dpy;
static WMScreen *scr;
static WMAppContext *appctx;
static WMWindow *win, *wireWin, *connWin;
static WMLabel *lblRooms, *lblPeople, *lblHead, *lblPath, *lblPin, *lblTyping, *lblStatus, *lblCaps;
static WMList *convList, *peopleList;
static WMText *chat, *wire;
static WMTextField *input;
static WMPopUpButton *keepPop;
static WMButton *sendBtn, *connBtn, *wireBtn;
static WMTextField *cHost, *cPort, *cUser, *cPass, *cSpace, *cNick, *cPhrase;
static WMButton *cTLS;
static WMFont *fNorm, *fBold, *fSmall, *fMono, *fBig;
static WMColor *cBlack, *cGray, *cMine, *cSys, *cBurn, *cIn, *cOut, *cNickCol[6];
static WMColor *icBg, *icHi, *icLo, *icText, *icDim, *icGreen, *icAmber, *icRed;
static Window iconWin;
static Conv *convRows[160];
static int peerRows[256];
static int winFocused = 1;
static int pendingCmd = -1, refocus, wireShown;
static volatile sig_atomic_t gotSignal;
static char statusExtra[96];

/* --------------------------------------------------------------- MQTT globals */

static struct mosquitto *mosq;
static int connState;		/* 0 offline, 1 connecting, 2 connected */
static int wantConn;
static int subsDone;		/* subscribed at least once by this process */
static time_t nextRetry;
static int backoff = 2;
static int aliasMax, subIdAvail = 1, nAlias;
static char aliasTopic[8][160];
static char pingCorr[24];
static time_t typingLast;
static struct timeval pingAt;

static void refreshLists(void);
static void renderChat(void);
static void updateHeader(void);
static void updateStatus(void);
static void drawIcon(void);
static void sysLine(Conv *c, const char *fmt, ...);
static void wireLayout(void *self, WMNotification *n);
static void requestHistory(Conv *c);
static void redraw(Conv *c);
static int seen(Conv *c);
static WMLabel *label(WMWidget *p, WMFont *f, WMColor *c);

/* preferences (Preferences panel, stored with the other defaults) */
static int prefStartHidden, prefLiveIcon = 1, prefTicker = 1, prefQuiet;
static char lastLine[160];	/* newest incoming line, scrolled through the app icon */
static int tickOff, hideSoon;
static Det *refocusDet;

/* ------------------------------------------------------------- small helpers */

static void scopy(char *dst, size_t n, const char *src)
{
	snprintf(dst, n, "%s", src ? src : "");
}

/* keep only characters that are safe inside one MQTT topic level */
static void level(char *dst, size_t n, const char *src, int lower)
{
	size_t j = 0;
	for (; src && *src && j + 1 < n; src++) {
		unsigned char ch = (unsigned char)*src;
		if (isalnum(ch) || ch == '-' || ch == '_')
			dst[j++] = lower ? (char)tolower(ch) : (char)ch;
	}
	dst[j] = 0;
}

static void randhex(char *dst, int bytes)
{
	unsigned char b[16];
	FILE *f = fopen("/dev/urandom", "rb");
	if (!f || fread(b, 1, (size_t)bytes, f) != (size_t)bytes)
		for (int i = 0; i < bytes; i++)
			b[i] = (unsigned char)(rand() ^ (time(NULL) >> i));
	if (f)
		fclose(f);
	for (int i = 0; i < bytes; i++)
		sprintf(dst + i * 2, "%02x", b[i]);
}

static Peer *peerByUid(const char *uid)
{
	for (int i = 0; i < npeers; i++)
		if (!strcmp(peers[i].uid, uid))
			return &peers[i];
	return NULL;
}

static Peer *peerByNick(const char *nick)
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

/* ------------------------------------------------------------------- crypto */

static EVP_PKEY *signKey, *dhKey;
static char myPk[65], myXk[65];
static unsigned char spaceKey[32];
static int haveSpaceKey;
static struct { char nick[40]; char uid[20]; } known[512];
static int nknown;

static void tohex(char *dst, const unsigned char *b, size_t n)
{
	for (size_t i = 0; i < n; i++)
		sprintf(dst + i * 2, "%02x", b[i]);
}

static int unhex(unsigned char *dst, size_t n, const char *hex)
{
	if (strlen(hex) != n * 2)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (!isxdigit((unsigned char)hex[i * 2]) || !isxdigit((unsigned char)hex[i * 2 + 1]) || sscanf(hex + i * 2, "%2x", &v) != 1)
			return 0;
		dst[i] = (unsigned char)v;
	}
	return 1;
}

static void appDir(char *dir, size_t n)
{
	snprintf(dir, n, "%s/Library", wusergnusteppath());
	mkdir(dir, 0700);
	strncat(dir, "/" APPNAME, n - strlen(dir) - 1);
	mkdir(dir, 0700);
}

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

static void identityLoad(void)
{
	char path[600];
	unsigned char raw[64], pub[32];
	size_t len = 32;
	appDir(path, sizeof path);
	strncat(path, "/identity.key", sizeof path - strlen(path) - 1);
	FILE *f = fopen(path, "rb");
	if (!f || fread(raw, 1, 64, f) != 64) {
		RAND_bytes(raw, 64);
		FILE *o = fopen(path, "wb");
		if (o) {
			chmod(path, 0600);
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
}

/* what a signature covers: message id, context (room, recipient or status), the
 * sender's key-agreement key, and the payload exactly as it travels */
static unsigned char *sigInput(const char *mid, const char *ctx, const char *xk, const void *payload, size_t len, size_t *out)
{
	size_t a = strlen(mid), b = strlen(ctx), c = strlen(xk);
	unsigned char *buf = wmalloc(a + b + c + len + 4);
	memcpy(buf, mid, a + 1);
	memcpy(buf + a + 1, ctx, b + 1);
	memcpy(buf + a + b + 2, xk, c + 1);
	if (len)
		memcpy(buf + a + b + c + 3, payload, len);
	*out = a + b + c + 3 + len;
	return buf;
}

static void signHex(char *out, const char *mid, const char *ctx, const char *xk, const void *payload, size_t len)
{
	unsigned char sig[64];
	size_t n, slen = sizeof sig;
	unsigned char *in = sigInput(mid, ctx, xk, payload, len, &n);
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	out[0] = 0;
	if (EVP_DigestSignInit(md, NULL, NULL, NULL, signKey) == 1 && EVP_DigestSign(md, sig, &slen, in, n) == 1)
		tohex(out, sig, 64);
	EVP_MD_CTX_free(md);
	wfree(in);
}

static int verifyHex(const char *pkhex, const char *sighex, const char *mid, const char *ctx, const char *xk, const void *payload, size_t len)
{
	unsigned char pk[32], sig[64];
	size_t n;
	int ok = 0;
	if (!unhex(pk, 32, pkhex) || !unhex(sig, 64, sighex))
		return 0;
	EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk, 32);
	if (!key)
		return 0;
	unsigned char *in = sigInput(mid, ctx, xk, payload, len, &n);
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	if (EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) == 1)
		ok = EVP_DigestVerify(md, sig, 64, in, n) == 1;
	EVP_MD_CTX_free(md);
	EVP_PKEY_free(key);
	wfree(in);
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

/* key for a direct chat: X25519 between our private key and their public key */
static int dmKey(const char *peerXk, unsigned char key[32])
{
	unsigned char pub[32], secret[32 + 8];
	size_t slen = 32;
	int ok = 0;
	if (!unhex(pub, 32, peerXk))
		return 0;
	EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
	EVP_PKEY_CTX *ctx = peer ? EVP_PKEY_CTX_new(dhKey, NULL) : NULL;
	if (ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1
	    && EVP_PKEY_derive(ctx, secret, &slen) == 1 && slen == 32) {
		memcpy(secret + 32, "wmqtt-dm", 8);
		SHA256(secret, sizeof secret, key);
		ok = 1;
	}
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(peer);
	return ok;
}

/* AES-256-GCM.  Wire format: 12 byte nonce, ciphertext, 16 byte tag. */
static unsigned char *seal(const unsigned char key[32], const char *aad, const void *data, int n, int *outlen)
{
	int l = 0, l2 = 0;
	unsigned char *out = wmalloc((size_t)n + 28);
	RAND_bytes(out, 12);
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, out);
	EVP_EncryptUpdate(c, NULL, &l, (const unsigned char *)aad, (int)strlen(aad));
	EVP_EncryptUpdate(c, out + 12, &l, data, n);
	EVP_EncryptFinal_ex(c, out + 12 + l, &l2);
	EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + 12 + n);
	EVP_CIPHER_CTX_free(c);
	*outlen = n + 28;
	return out;
}

/* returns the plain bytes (with a 0 added after them) or NULL if the key is wrong */
static unsigned char *unseal(const unsigned char key[32], const char *aad, const unsigned char *data, int len, int *outlen)
{
	if (len < 28)
		return NULL;
	int n = len - 28, l = 0, l2 = 0;
	unsigned char *out = wmalloc((size_t)n + 1);
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, data);
	EVP_DecryptUpdate(c, NULL, &l, (const unsigned char *)aad, (int)strlen(aad));
	EVP_DecryptUpdate(c, out, &l, data + 12, n);
	EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(data + 12 + n));
	int ok = EVP_DecryptFinal_ex(c, out + l, &l2) == 1;
	EVP_CIPHER_CTX_free(c);
	if (!ok) {
		wfree(out);
		return NULL;
	}
	out[n] = 0;
	*outlen = n;
	return out;
}

/* nickname book: the first key seen with a name keeps it (trust on first use) */
static void knownPath(char *path, size_t n)
{
	appDir(path, n);
	strncat(path, "/", n - strlen(path) - 1);
	strncat(path, cfgSpace, n - strlen(path) - 1);
	mkdir(path, 0700);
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

/* returns 1 if the nickname already belongs to a different key */
static int knownCheck(const char *nick, const char *uid)
{
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick))
			return strcmp(known[i].uid, uid) != 0;
	if (nknown < 512 && *nick && !strchr(nick, '\t')) {
		scopy(known[nknown].nick, sizeof known[0].nick, nick);
		scopy(known[nknown++].uid, sizeof known[0].uid, uid);
		knownSave();
	}
	return 0;
}

static void knownSet(const char *nick, const char *uid)
{
	for (int i = 0; i < nknown; i++)
		if (!strcasecmp(known[i].nick, nick))
			scopy(known[i].uid, sizeof known[0].uid, uid);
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
	for (int i = 0; i < nknown; i++)	/* our own name is ours on this machine */
		if (!strcasecmp(known[i].nick, myNick)) {
			scopy(known[i].uid, sizeof known[0].uid, myUid);
			return;
		}
	knownCheck(myNick, myUid);
}

/* ------------------------------------------------------------------ history */

static void historyPath(Conv *c, char *out, size_t n)
{
	char dir[512];
	appDir(dir, sizeof dir);
	strncat(dir, "/", sizeof dir - strlen(dir) - 1);
	strncat(dir, cfgSpace, sizeof dir - strlen(dir) - 1);
	mkdir(dir, 0700);
	snprintf(out, n, "%s/%s%s.log", dir, c->isRoom ? "room-" : "dm-", c->key + 1);
}

static Msg *pushMsg(Conv *c)
{
	if (c->n == c->cap) {
		c->cap = c->cap ? c->cap * 2 : 64;
		c->m = wrealloc(c->m, sizeof(Msg) * (size_t)c->cap);
	}
	Msg *m = &c->m[c->n++];
	memset(m, 0, sizeof *m);
	return m;
}

static void historyAppend(Conv *c, Msg *m)
{
	char path[600];
	historyPath(c, path, sizeof path);
	FILE *f = fopen(path, "a");
	if (!f)
		return;
	fprintf(f, "%ld\t%s\t%s\t%d\t%s\t", (long)m->ts, m->uid, m->nick, m->mine | m->trust << 1,
		*m->mid ? m->mid : "-");	/* 4th field: bit 0 = mine, bits 1-2 = trust */
	for (const char *p = m->text; *p; p++)
		fputc(*p == '\n' || *p == '\t' ? ' ' : *p, f);
	fputc('\n', f);
	fclose(f);
}

static void historyLoad(Conv *c)
{
	char path[600], line[4096];
	historyPath(c, path, sizeof path);
	FILE *f = fopen(path, "r");
	if (!f)
		return;
	int total = 0;
	while (fgets(line, sizeof line, f))
		total++;
	rewind(f);
	for (int i = 0; fgets(line, sizeof line, f); i++) {
		if (i < total - HISTORY_LOAD)
			continue;
		char *save = NULL;
		char *ts = strtok_r(line, "\t", &save), *uid = strtok_r(NULL, "\t", &save);
		char *nick = strtok_r(NULL, "\t", &save), *mine = strtok_r(NULL, "\t", &save);
		char *text = strtok_r(NULL, "\n", &save), *mid = NULL;
		if (!ts || !uid || !nick || !mine || !text)
			continue;
		char *tab = strchr(text, '\t');	/* newer lines carry the message id before the text */
		if (tab) {
			*tab = 0;
			mid = text;
			text = tab + 1;
		}
		Msg *m = pushMsg(c);
		if (mid && strcmp(mid, "-"))
			scopy(m->mid, sizeof m->mid, mid);
		m->ts = (time_t)atol(ts);
		scopy(m->uid, sizeof m->uid, uid);
		scopy(m->nick, sizeof m->nick, nick);
		m->mine = atoi(mine) & 1;
		m->trust = atoi(mine) >> 1 & 3;
		m->acked = 1;
		m->text = wstrdup(text);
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

/* ------------------------------------------------------------ conversations */

static Conv *findConv(const char *key)
{
	for (int i = 0; i < nconvs; i++)
		if (!strcmp(convs[i]->key, key))
			return convs[i];
	return NULL;
}

static Conv *getConv(const char *key, const char *name)
{
	Conv *c = findConv(key);
	if (c || nconvs >= 128)
		return c;
	c = wmalloc(sizeof *c);
	memset(c, 0, sizeof *c);
	scopy(c->key, sizeof c->key, key);
	scopy(c->name, sizeof c->name, name);
	c->isRoom = key[0] == '#';
	convs[nconvs++] = c;
	historyLoad(c);
	return c;
}

static Conv *roomConv(const char *room)
{
	char key[80];
	snprintf(key, sizeof key, "#%s", room);
	return getConv(key, room);
}

static Conv *dmConv(const char *uid, const char *nick)
{
	char key[80];
	snprintf(key, sizeof key, "@%s", uid);
	Conv *c = getConv(key, nick && *nick ? nick : uid);
	if (c && nick && *nick)
		scopy(c->name, sizeof c->name, nick);
	return c;
}

static void setUrgent(int on)
{
	XWMHints *h = XGetWMHints(dpy, WMWidgetXID(win));
	if (!h)
		h = XAllocWMHints();
	if (on)
		h->flags |= XUrgencyHint;
	else
		h->flags &= ~XUrgencyHint;
	XSetWMHints(dpy, WMWidgetXID(win), h);
	XFree(h);
}

static int totalUnread(void)
{
	int n = 0;
	for (int i = 0; i < nconvs; i++)
		n += convs[i]->unread;
	return n;
}

static Msg *addMsg(Conv *c, const char *uid, const char *nick, const char *text, int mine, int sys, time_t burnAt,
		   const char *mid, int trust)
{
	Msg *m = pushMsg(c);
	scopy(m->mid, sizeof m->mid, mid);
	m->trust = trust;
	scopy(m->uid, sizeof m->uid, uid);
	scopy(m->nick, sizeof m->nick, nick);
	m->text = wstrdup(text);
	m->ts = time(NULL);
	m->mine = mine;
	m->sys = sys;
	m->burnAt = burnAt;
	if (!sys && !burnAt)
		historyAppend(c, m);
	if (!mine && !sys) {
		snprintf(lastLine, sizeof lastLine, "%s: %s", nick, text);
		tickOff = 0;
	}
	if (!mine && !sys && !seen(c)) {
		c->unread++;
		/* urgency hint: always, or only for direct messages and lines naming us */
		if (!prefQuiet || !c->isRoom || strcasestr(text, myNick))
			setUrgent(1);
		refreshLists();
		drawIcon();
	}
	redraw(c);
	return m;
}

static void sysLine(Conv *c, const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	if (!c)
		c = cur;
	if (c)
		addMsg(c, "", "", buf, 0, 1, 0, "", 0);
}

/* --------------------------------------------------------------------- MQTT */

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

/* sign and attach our keys: receivers can check the sender without any lookup */
static void signProps(mosquitto_property **p, const char *mid, const char *ctx, int withXk, const void *payload, int len)
{
	char sig[129];
	signHex(sig, mid, ctx, withXk ? myXk : "", payload, (size_t)len);
	mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "pk", myPk);
	if (withXk)
		mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "xk", myXk);
	mosquitto_property_add_string_pair(p, MQTT_PROP_USER_PROPERTY, "sig", sig);
}

/* publish a short piece of room state, sealed when the space has a passphrase */
static void pubState(const char *topic, const char *aad, const char *text)
{
	mosquitto_property *p = idProps(NULL);
	if (text && *text && haveSpaceKey) {
		int n;
		unsigned char *ct = seal(spaceKey, aad, text, (int)strlen(text), &n);
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, CT_SPACE);
		pubn(topic, ct, n, 1, 1, p, NULL, 0);
		wfree(ct);
	} else {
		textProps(&p);
		pub(topic, text && *text ? text : NULL, 1, 1, p, NULL, 0);
	}
}

static void sub(const char *filter, int qos, int opts, int id)
{
	mosquitto_property *p = NULL;
	if (subIdAvail)
		mosquitto_property_add_varint(&p, MQTT_PROP_SUBSCRIPTION_IDENTIFIER, (uint32_t)id);
	mosquitto_subscribe_v5(mosq, NULL, filter, qos, opts, p);
	mosquitto_property_free_all(&p);
}

static void subRoom(const char *room, int on)
{
	char t[200];
	snprintf(t, sizeof t, "%s/room/%s/msg", base, room);
	/* No Local: the broker does not echo our own lines back to us */
	if (on)
		sub(t, 1, MQTT_SUB_OPT_NO_LOCAL | MQTT_SUB_OPT_SEND_RETAIN_NEVER, SUB_ROOMMSG);
	else
		mosquitto_unsubscribe_v5(mosq, NULL, t, NULL);
	snprintf(t, sizeof t, "%s/room/%s/pin", base, room);
	if (on)
		sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_PIN);
	else
		mosquitto_unsubscribe_v5(mosq, NULL, t, NULL);
	snprintf(t, sizeof t, "%s/room/%s/typing/+", base, room);
	if (on)
		sub(t, 0, MQTT_SUB_OPT_NO_LOCAL | MQTT_SUB_OPT_SEND_RETAIN_NEVER, SUB_TYPING);
	else
		mosquitto_unsubscribe_v5(mosq, NULL, t, NULL);
}

static void subscribeAll(void)
{
	char t[200];
	snprintf(t, sizeof t, "%s/presence/+", base);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_PRESENCE);
	snprintf(t, sizeof t, "%s/room/+/meta", base);
	sub(t, 1, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, SUB_META);
	snprintf(t, sizeof t, "%s/user/%s/#", base, myUid);
	sub(t, 2, MQTT_SUB_OPT_SEND_RETAIN_NEVER, SUB_INBOX);
	for (int i = 0; i < nconvs; i++)
		if (convs[i]->isRoom && convs[i]->joined)
			subRoom(convs[i]->name, 1);
	subsDone = 1;
}

static int stopMid, stopAcked;

static void publishPresence(int status)
{
	char t[200];
	const char *word = status == ST_ON ? "online" : status == ST_AWAY ? "away" : "offline";
	mosquitto_property *p = idProps(NULL);
	textProps(&p);
	signProps(&p, "presence", myNick, 1, word, (int)strlen(word));
	if (status == ST_OFF)	/* stale "offline" records clean themselves up */
		mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, SESSION_EXPIRY);
	snprintf(t, sizeof t, "%s/presence/%s", base, myUid);
	pub(t, word, 1, 1, p, status == ST_OFF ? &stopMid : NULL, 0);
}

/* Scroll a WMText to its last line.  WMScrollText has no "go to end" and it
 * overshoots into blank space when asked for more than the document's
 * scrollable height, so find a step that is small enough, then walk down. */
static void toEnd(WMText *t)
{
	WMScrollText(t, -(1 << 30));
	for (int a = 1 << 15; a >= 1; a >>= 1) {
		if (!WMScrollText(t, a))
			return;		/* nothing to scroll */
		if (WMScrollText(t, 1)) {	/* still above the end: this step is safe */
			for (int i = 0; i < 6 && WMScrollText(t, a); i++) ;
			return;
		}
		WMScrollText(t, -(a + 1));	/* overshot: back to the top, try half */
	}
}

/* wire inspector: a ring of recent packet lines, redrawn a few times a second */
#define WIRE_LINES 300
static char *wireLine[WIRE_LINES];
static char wireDir[WIRE_LINES];
static int wireHead, wireCount, wireDirty;

static void on_log(struct mosquitto *m, void *o, int lvl, const char *str)
{
	(void)m; (void)o; (void)lvl;
	if (strstr(str, "PINGREQ") || strstr(str, "PINGRESP"))
		return;
	struct timeval tv;
	gettimeofday(&tv, NULL);
	struct tm *tm = localtime(&tv.tv_sec);
	char buf[700];
	const char *s = strstr(str, " sending ");
	const char *r = strstr(str, " received ");
	snprintf(buf, sizeof buf, "%02d:%02d:%02d.%03d %s %s", tm->tm_hour, tm->tm_min, tm->tm_sec,
		 (int)(tv.tv_usec / 1000), s ? "->" : r ? "<-" : "  ", s ? s + 9 : r ? r + 10 : str);
	int i = (wireHead + wireCount) % WIRE_LINES;
	if (wireCount == WIRE_LINES) {
		wfree(wireLine[wireHead]);
		wireHead = (wireHead + 1) % WIRE_LINES;
	} else
		wireCount++;
	wireLine[i] = wstrdup(buf);
	wireDir[i] = s ? 1 : r ? 2 : 0;
	wireDirty = 1;
}

static void renderWire(void)
{
	char buf[704];
	wireDirty = 0;
	WMFreezeText(wire);
	WMClearText(wire);
	WMSetTextDefaultFont(wire, fMono);
	for (int k = 0; k < wireCount; k++) {
		int i = (wireHead + k) % WIRE_LINES;
		snprintf(buf, sizeof buf, "%s%s", k ? "\n" : "", wireLine[i]);
		WMSetTextDefaultColor(wire, wireDir[i] == 1 ? cOut : wireDir[i] == 2 ? cIn : cGray);
		WMAppendTextStream(wire, buf);
	}
	WMThawText(wire);
	toEnd(wire);
}

static void on_connect(struct mosquitto *m, void *o, int rc, int flags, const mosquitto_property *props)
{
	(void)m; (void)o;
	if (rc) {
		snprintf(statusExtra, sizeof statusExtra, "refused: %s", mosquitto_reason_string(rc));
		connState = 0;
		updateStatus();
		return;
	}
	uint8_t maxQos = 2, retainAvail = 1, sidAvail = 1, shared = 1;
	uint16_t keep = 0, amax = 0, rmax = 65535;
	uint32_t sexp = SESSION_EXPIRY;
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
	WMSetLabelText(lblCaps, caps);
	snprintf(statusExtra, sizeof statusExtra, "%s", resumed ? "session resumed, queued messages delivered" : "new session");
	/* A resumed session still holds our subscriptions on the broker.  A fresh
	 * process subscribes anyway, to be sent the retained presence and room state. */
	if (!resumed || !subsDone)
		subscribeAll();
	publishPresence(myStatus);
	for (int i = 0; i < nconvs; i++)
		requestHistory(convs[i]);
	updateStatus();
	drawIcon();
}

static void on_disconnect(struct mosquitto *m, void *o, int rc, const mosquitto_property *props)
{
	(void)m; (void)o; (void)props;
	connState = 0;
	if (rc == MQTT_RC_SESSION_TAKEN_OVER) {
		wantConn = 0;
		snprintf(statusExtra, sizeof statusExtra, "this identity connected from somewhere else");
	} else if (rc) {
		snprintf(statusExtra, sizeof statusExtra, "connection lost, retrying");
	} else {
		statusExtra[0] = 0;
	}
	for (int i = 0; i < npeers; i++)
		peers[i].status = ST_OFF;
	nextRetry = time(NULL) + backoff;
	refreshLists();
	updateStatus();
	drawIcon();
}

static void on_publish(struct mosquitto *m, void *o, int mid, int reason, const mosquitto_property *props)
{
	(void)m; (void)o; (void)props;
	if (mid == stopMid)
		stopAcked = 1;
	for (int i = 0; i < nconvs; i++) {
		Conv *c = convs[i];
		for (int j = c->n - 1; j >= 0 && j > c->n - 80; j--) {
			if (c->m[j].pubmid == mid && c->m[j].acked == 0) {
				c->m[j].acked = reason < 128 ? 1 : -1;
				c->m[j].pubmid = 0;
				redraw(c);
				return;
			}
		}
	}
}

static int endsWith(const char *s, const char *suffix)
{
	size_t a = strlen(s), b = strlen(suffix);
	return a >= b && !strcmp(s + a - b, suffix);
}

/* answer only to response topics inside our own tree, so nobody can use
 * this client to publish somewhere else */
static int ownUserTopic(const char *t, const char *leaf)
{
	char pre[128];
	snprintf(pre, sizeof pre, "%s/user/", base);
	return t && !strncmp(t, pre, strlen(pre)) && endsWith(t, leaf);
}

/* 0 = signature checks out and the nickname belongs to this key */
static int checkSender(const Hdr *h, const char *ctx, const void *payload, int len)
{
	char u[20];
	uidOf(h->pk, u);
	if (!*h->sig || !*u || strcmp(u, h->uid) || !verifyHex(h->pk, h->sig, h->mid, ctx, h->xk, payload, (size_t)len))
		return 1;
	return knownCheck(h->nick, h->uid) ? 2 : 0;
}

/* payload as readable text, opening it with the right key when it is sealed */
/* payload as plain bytes, opened with the right key when it is sealed; NULL and a reason if it cannot be */
static unsigned char *openBytes(const struct mosquitto_message *msg, const mosquitto_property *props, const char *aad,
				const char *peerXk, int *len, const char **why)
{
	char *ct = NULL;
	unsigned char key[32], *out = NULL;
	mosquitto_property_read_string(props, MQTT_PROP_CONTENT_TYPE, &ct, false);
	*why = "";
	if (ct && !strcmp(ct, CT_SPACE)) {
		if (haveSpaceKey)
			out = unseal(spaceKey, aad, msg->payload, msg->payloadlen, len);
		if (!out)
			*why = haveSpaceKey ? "[encrypted with a different passphrase]" : "[encrypted: enter the space passphrase in Connect]";
	} else if (ct && !strcmp(ct, CT_DM)) {
		if (peerXk && dmKey(peerXk, key))
			out = unseal(key, aad, msg->payload, msg->payloadlen, len);
		if (!out)
			*why = "[could not decrypt this direct message]";
	} else {
		out = wmalloc((size_t)msg->payloadlen + 1);
		if (msg->payloadlen)
			memcpy(out, msg->payload, (size_t)msg->payloadlen);
		out[msg->payloadlen] = 0;
		*len = msg->payloadlen;
	}
	free(ct);
	return out;
}

static char *openBody(const struct mosquitto_message *msg, const mosquitto_property *props, const char *aad, const char *peerXk)
{
	int n;
	const char *why;
	unsigned char *b = openBytes(msg, props, aad, peerXk, &n, &why);
	return b ? (char *)b : wstrdup(why);
}

/* file names from the network: keep letters, digits, dot, dash, underscore; never a leading dot */
static void safeName(char *dst, size_t n, const char *src)
{
	const char *slash = strrchr(src, '/');
	size_t j = 0;
	for (src = slash ? slash + 1 : src; *src && j + 1 < n && j < 60; src++)
		dst[j++] = isalnum((unsigned char)*src) || *src == '.' || *src == '-' || *src == '_' ? *src : '_';
	dst[j] = 0;
	if (!j || dst[0] == '.')
		snprintf(dst, n, "file");
}

static void sizeText(char *dst, size_t n, int bytes)
{
	if (bytes < 1024)
		snprintf(dst, n, "%d bytes", bytes);
	else
		snprintf(dst, n, "%d KB", (bytes + 512) / 1024);
}

/* a file someone sent: save it under ~/GNUstep/Library/WMQtt/<space>/files and say where */
static char *receiveFile(const struct mosquitto_message *msg, const mosquitto_property *props, const Hdr *h, const char *ctx, int trust)
{
	char name[64], path[700], size[24], buf[1000];
	int n = 0;
	const char *why;
	safeName(name, sizeof name, h->file);
	if (trust == 1) {
		snprintf(buf, sizeof buf, "tried to send the file %s. Not saved, because the message is not signed.", name);
		return wstrdup(buf);
	}
	unsigned char *b = openBytes(msg, props, ctx, h->xk, &n, &why);
	if (!b) {
		snprintf(buf, sizeof buf, "sent the file %s %s", name, why);
		return wstrdup(buf);
	}
	appDir(path, sizeof path);
	strncat(path, "/", sizeof path - strlen(path) - 1);
	strncat(path, cfgSpace, sizeof path - strlen(path) - 1);
	mkdir(path, 0700);
	strncat(path, "/files", sizeof path - strlen(path) - 1);
	mkdir(path, 0700);
	snprintf(path + strlen(path), sizeof path - strlen(path), "/%s-%s", h->mid, name);
	FILE *f = fopen(path, "wb");
	sizeText(size, sizeof size, n);
	if (f && fwrite(b, 1, (size_t)n, f) == (size_t)n)
		snprintf(buf, sizeof buf, "sent the file %s (%s), saved as %s", name, size, path);
	else
		snprintf(buf, sizeof buf, "sent the file %s (%s), but it could not be saved", name, size);
	if (f)
		fclose(f);
	wfree(b);
	return wstrdup(buf);
}

/* live = 1 for a message just delivered, 0 for one replayed by an archive */
static void chatArrived(Conv *c, const struct mosquitto_message *msg, const mosquitto_property *props,
			const Hdr *h, const char *ctx, int live)
{
	for (int j = c->n - 1; j >= 0 && (!live || j > c->n - 60); j--)	/* QoS 1 may deliver twice */
		if (*h->mid && !strcmp(c->m[j].mid, h->mid))
			return;
	int trust = checkSender(h, ctx, msg->payload, msg->payloadlen);
	char *text = *h->file ? receiveFile(msg, props, h, ctx, trust) : openBody(msg, props, ctx, h->xk);
	if (!live) {	/* slot it in by time, quietly */
		Msg *m = pushMsg(c), t;
		scopy(m->mid, sizeof m->mid, h->mid);
		scopy(m->uid, sizeof m->uid, h->uid);
		scopy(m->nick, sizeof m->nick, h->nick);
		m->text = text;
		m->ts = (time_t)h->ts;
		m->mine = !strcmp(h->uid, myUid) && !trust;
		m->acked = 1;
		m->trust = trust;
		historyAppend(c, m);
		t = *m;
		int j = c->n - 1;
		for (; j > 0 && c->m[j - 1].ts > t.ts; j--)
			c->m[j] = c->m[j - 1];
		c->m[j] = t;
		redraw(c);
		return;
	}
	time_t burnAt = 0;
	if (h->burn) {		/* the broker forwards the lifetime that is left */
		uint32_t left = (uint32_t)h->burn;
		mosquitto_property_read_int32(props, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, &left, false);
		burnAt = time(NULL) + (time_t)left;
	}
	addMsg(c, h->uid, h->nick, text, 0, 0, burnAt, h->mid, trust);
	wfree(text);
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

static void on_message(struct mosquitto *mq, void *o, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	(void)mq; (void)o;
	size_t bl = strlen(base);
	if (strncmp(msg->topic, base, bl) || msg->topic[bl] != '/')
		return;
	char rest[256], *lv[5] = { 0 };
	scopy(rest, sizeof rest, msg->topic + bl + 1);
	int nl = 0;
	for (char *s = strtok(rest, "/"); s && nl < 5; s = strtok(NULL, "/"))
		lv[nl++] = s;
	if (nl < 2)
		return;

	Hdr h;
	memset(&h, 0, sizeof h);
	const char *uid = h.uid, *nick = h.nick;
	const mosquitto_property *it = props;
	char *k, *v;
	/* skip_first must be false exactly once, or a list that starts with a user property never advances */
	for (int first = 1; (it = mosquitto_property_read_string_pair(it, MQTT_PROP_USER_PROPERTY, &k, &v, !first)); first = 0) {
		if (!strcmp(k, "uid"))
			level(h.uid, sizeof h.uid, v, 0);
		else if (!strcmp(k, "nick"))
			scopy(h.nick, sizeof h.nick, v);
		else if (!strcmp(k, "mid"))
			scopy(h.mid, sizeof h.mid, v);
		else if (!strcmp(k, "pk"))
			scopy(h.pk, sizeof h.pk, v);
		else if (!strcmp(k, "xk"))
			scopy(h.xk, sizeof h.xk, v);
		else if (!strcmp(k, "sig"))
			scopy(h.sig, sizeof h.sig, v);
		else if (!strcmp(k, "room"))
			level(h.room, sizeof h.room, v, 1);
		else if (!strcmp(k, "file"))
			scopy(h.file, sizeof h.file, v);
		else if (!strcmp(k, "burn"))
			h.burn = atoi(v);
		else if (!strcmp(k, "ts"))
			h.ts = atol(v);
		free(k);
		free(v);
	}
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
		else
			sid = SUB_ROOMMSG;
	}
	char body[400];
	int blen = msg->payloadlen < (int)sizeof body - 1 ? msg->payloadlen : (int)sizeof body - 1;
	memcpy(body, msg->payload, (size_t)blen);
	body[blen] = 0;

	switch (sid) {
	case SUB_PRESENCE: {
		if (!strcmp(lv[1], myUid))
			return;
		/* presence must be signed by the key the uid is derived from; anything else is dropped */
		char u[20];
		uidOf(h.pk, u);
		if (!*u || strcmp(u, lv[1]) || !verifyHex(h.pk, h.sig, "presence", h.nick, h.xk, msg->payload, (size_t)msg->payloadlen))
			return;
		Peer *p = peerByUid(lv[1]);
		int st = !strcmp(body, "online") ? ST_ON : !strcmp(body, "away") ? ST_AWAY : ST_OFF;
		if (!p) {
			if (st == ST_OFF || npeers >= 256)
				return;
			p = &peers[npeers++];
			level(p->uid, sizeof p->uid, lv[1], 0);
			p->status = ST_OFF;
		}
		if (*nick)
			scopy(p->nick, sizeof p->nick, nick);
		scopy(p->pk, sizeof p->pk, h.pk);
		scopy(p->xk, sizeof p->xk, h.xk);
		int clash = knownCheck(p->nick, p->uid);
		if (clash && !p->clash)
			sysLine(cur, "Careful: someone new is using the name %s with a different key. /trust %s accepts the new key.", p->nick, p->nick);
		p->clash = clash;
		/* the retain flag is only set on stored state replayed at subscribe, not on live changes */
		if (!msg->retain && p->status != st && (st == ST_OFF || p->status == ST_OFF))
			sysLine(cur, "%s is %s", p->nick, st == ST_OFF ? "offline" : "online");
		p->status = st;
		char key[80];
		snprintf(key, sizeof key, "@%s", p->uid);
		Conv *c = findConv(key);
		if (c)
			scopy(c->name, sizeof c->name, p->nick);
		refreshLists();
		updateHeader();
		drawIcon();
		break;
	}
	case SUB_META: {
		if (nl < 3)
			return;
		Conv *c = roomConv(lv[1]);
		if (!c)
			return;
		char *text = openBody(msg, props, "meta", NULL);
		if (strcmp(c->topic, text)) {
			scopy(c->topic, sizeof c->topic, text);
			if (!msg->retain && c->joined && *text)
				sysLine(c, "%s set the topic: %s", *nick ? nick : "someone", text);
		}
		wfree(text);
		refreshLists();
		updateHeader();
		break;
	}
	case SUB_PIN: {
		Conv *c = roomConv(lv[1]);
		if (!c)
			return;
		char *text = openBody(msg, props, "pin", NULL);
		if (*text)
			snprintf(c->pin, sizeof c->pin, "%s: %s", *nick ? nick : "?", text);
		else
			c->pin[0] = 0;
		wfree(text);
		updateHeader();
		break;
	}
	case SUB_TYPING: {
		char key[80];
		snprintf(key, sizeof key, "#%s", lv[1]);
		Conv *c = findConv(key);
		if (c && *nick) {
			scopy(c->typing, sizeof c->typing, nick);
			c->typingUntil = time(NULL) + 4;
		}
		break;
	}
	case SUB_ROOMMSG: {
		char key[80];
		snprintf(key, sizeof key, "#%s", lv[1]);
		Conv *c = findConv(key);
		if (c && c->joined && *uid)
			chatArrived(c, msg, props, &h, key, 1);
		break;
	}
	case SUB_INBOX: {
		if (nl < 3)
			return;
		if (!strcmp(lv[2], "dm") && *uid) {
			char ctx[40];
			snprintf(ctx, sizeof ctx, "@%s", myUid);
			Conv *c = dmConv(uid, nick);
			if (c)
				chatArrived(c, msg, props, &h, ctx, 1);
			refreshLists();
		} else if (!strcmp(lv[2], "hist") && *h.room && *uid) {
			char key[80];	/* an archive replaying what a room said while we were gone */
			snprintf(key, sizeof key, "#%s", h.room);
			Conv *c = findConv(key);
			if (c && c->joined)
				chatArrived(c, msg, props, &h, key, 0);
		} else if (!strcmp(lv[2], "ack")) {
			void *corr = NULL;
			uint16_t clen = 0;
			mosquitto_property_read_binary(props, MQTT_PROP_CORRELATION_DATA, &corr, &clen, false);
			for (int i = 0; corr && i < nconvs; i++)
				for (int j = convs[i]->n - 1; j >= 0 && j > convs[i]->n - 80; j--) {
					Msg *m = &convs[i]->m[j];
					if (m->mine && strlen(m->mid) == clen && !memcmp(m->mid, corr, clen)) {
						m->nrecv++;
						redraw(convs[i]);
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
			} else if (!strcmp(lv[2], "reply") && corr && clen == strlen(pingCorr) && !memcmp(corr, pingCorr, clen)) {
				struct timeval now;
				gettimeofday(&now, NULL);
				long ms = (now.tv_sec - pingAt.tv_sec) * 1000 + (now.tv_usec - pingAt.tv_usec) / 1000;
				sysLine(cur, "pong from %s in %ld ms (two hops through the broker each way)", nick, ms);
				pingCorr[0] = 0;
			}
			free(rt);
			free(corr);
		} else if (!strcmp(lv[2], "typing") && nl >= 4) {
			char key[80];
			snprintf(key, sizeof key, "@%s", lv[3]);
			Conv *c = findConv(key);
			if (c && *nick) {
				scopy(c->typing, sizeof c->typing, nick);
				c->typingUntil = time(NULL) + 4;
			}
		}
		break;
	}
	}
}

/* Ask for what a room said since our last line.  Archive services listen on
 * a shared subscription, so exactly one of them answers each request. */
static void requestHistory(Conv *c)
{
	char t[200], rt[200], since[24];
	long last = 0;
	if (connState != 2 || !c->isRoom || !c->joined)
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

static void mqttStop(int endSession)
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
}

static void mqttStart(void)
{
	char cid[64], t[200];
	mqttStop(0);
	snprintf(base, sizeof base, "wmqtt/%s", cfgSpace);
	snprintf(cid, sizeof cid, "wmqtt-%s-%s", myUid, cfgSpace);
	subsDone = 0;
	npeers = 0;
	knownLoad();
	deriveSpaceKey();

	mosq = mosquitto_new(cid, false, NULL);	/* false = clean start off: resume our session */
	mosquitto_int_option(mosq, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (cfgTLS && *cfgCA)
		mosquitto_tls_set(mosq, cfgCA, NULL, NULL, NULL, NULL);
	else if (cfgTLS)
		mosquitto_int_option(mosq, MOSQ_OPT_TLS_USE_OS_CERTS, 1);
	if (*cfgUser)
		mosquitto_username_pw_set(mosq, cfgUser, *cfgPass ? cfgPass : NULL);
	mosquitto_log_callback_set(mosq, on_log);
	mosquitto_connect_v5_callback_set(mosq, on_connect);
	mosquitto_disconnect_v5_callback_set(mosq, on_disconnect);
	mosquitto_message_v5_callback_set(mosq, on_message);
	mosquitto_publish_v5_callback_set(mosq, on_publish);

	/* Last Will: if we vanish, the broker marks us offline after a short grace period */
	mosquitto_property *wp = idProps(NULL);
	textProps(&wp);
	signProps(&wp, "presence", myNick, 1, "offline", 7);
	mosquitto_property_add_int32(&wp, MQTT_PROP_WILL_DELAY_INTERVAL, WILL_DELAY);
	mosquitto_property_add_int32(&wp, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, SESSION_EXPIRY);
	snprintf(t, sizeof t, "%s/presence/%s", base, myUid);
	if (mosquitto_will_set_v5(mosq, t, 7, "offline", 1, true, wp))
		mosquitto_property_free_all(&wp);

	mosquitto_property *cp = NULL;
	mosquitto_property_add_int32(&cp, MQTT_PROP_SESSION_EXPIRY_INTERVAL, SESSION_EXPIRY);
	mosquitto_property_add_int16(&cp, MQTT_PROP_RECEIVE_MAXIMUM, 20);
	wantConn = 1;
	connState = 1;
	snprintf(statusExtra, sizeof statusExtra, "connecting");
	updateStatus();
	XFlush(dpy);
	int rc = mosquitto_connect_bind_v5(mosq, cfgHost, cfgPort, 30, NULL, cp);
	mosquitto_property_free_all(&cp);
	if (rc) {
		connState = 0;
		nextRetry = time(NULL) + backoff;
		snprintf(statusExtra, sizeof statusExtra, "%s, retrying", mosquitto_strerror(rc));
	}
	updateStatus();
	drawIcon();
}

/* ------------------------------------------------------------ chat actions */

static void joinRoom(const char *name)
{
	char room[40];
	level(room, sizeof room, name, 1);
	if (!*room)
		return;
	Conv *c = roomConv(room);
	if (!c)
		return;
	if (!c->joined) {
		c->joined = 1;
		if (connState == 2)
			subRoom(room, 1);
		requestHistory(c);
	}
	cur = c;
	c->unread = 0;
	refreshLists();
	updateHeader();
	renderChat();
}

static void leaveRoom(Conv *c)
{
	if (!c || !c->isRoom || !c->joined)
		return;
	c->joined = 0;
	if (connState == 2)
		subRoom(c->name, 0);
	refreshLists();
	updateHeader();
	renderChat();
}

static void setTopic(Conv *c, const char *text)
{
	char t[200];
	if (!c || !c->isRoom)
		return;
	snprintf(t, sizeof t, "%s/room/%s/meta", base, c->name);
	pubState(t, "meta", text);	/* retained: newcomers get it on subscribe */
}

static void setPin(Conv *c, const char *text)
{
	char t[200];
	if (!c || !c->isRoom)
		return;
	snprintf(t, sizeof t, "%s/room/%s/pin", base, c->name);
	pubState(t, "pin", text);	/* empty retained payload deletes it */
}

static const int keepSecs[] = { 0, 15, 60, 600 };

/* sign, seal and publish one chat item: a line of text, or a file when fileName is set */
static void sendPayload(Conv *c, const void *data, int dlen, const char *fileName, const char *shown)
{
	char t[200], rt[200], mid[24];
	if (!c || (c->isRoom && !c->joined)) {
		sysLine(c, "Join this room first (double-click it, or /join %s).", c ? c->name : "room");
		return;
	}
	if (!mosq) {
		sysLine(c, "Not connected. Use Connect to pick a broker.");
		return;
	}
	/* seal first: the signature covers the bytes that travel */
	unsigned char key[32], *ct = NULL;
	const char *ctype = NULL;
	char ctx[80];
	int len = dlen;
	scopy(ctx, sizeof ctx, c->key);
	if (c->isRoom) {
		if (haveSpaceKey) {
			ct = seal(spaceKey, ctx, data, dlen, &len);
			ctype = CT_SPACE;
		}
	} else {
		Peer *pp = peerByUid(c->key + 1);
		if (!pp || !dmKey(pp->xk, key)) {
			sysLine(c, "Cannot encrypt for %s yet: their key has not been seen since you connected.", c->name);
			return;
		}
		ct = seal(key, ctx, data, dlen, &len);
		ctype = CT_DM;
	}
	const void *wire = ct ? (const void *)ct : data;
	int burn = fileName ? 0 : keepSecs[WMGetPopUpButtonSelectedItem(keepPop)];
	randhex(mid, 6);
	mosquitto_property *p = idProps(mid);
	if (ctype)
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, ctype);
	else if (fileName)
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, "application/octet-stream");
	else
		textProps(&p);
	if (fileName)
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "file", fileName);
	signProps(&p, mid, ctx, !c->isRoom, wire, len);
	char now[24];
	snprintf(now, sizeof now, "%ld", (long)time(NULL));
	mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "ts", now);	/* for archives that catch up late */
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, burn ? (uint32_t)burn : MSG_EXPIRY);
	if (burn) {
		char b[12];
		snprintf(b, sizeof b, "%d", burn);
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "burn", b);
	}
	snprintf(rt, sizeof rt, "%s/user/%s/ack", base, myUid);
	mosquitto_property_add_string(&p, MQTT_PROP_RESPONSE_TOPIC, rt);
	mosquitto_property_add_binary(&p, MQTT_PROP_CORRELATION_DATA, mid, (uint16_t)strlen(mid));
	int pmid = 0, rc;
	if (c->isRoom) {
		snprintf(t, sizeof t, "%s/room/%s/msg", base, c->name);
		rc = pubn(t, wire, len, 1, 0, p, &pmid, 0);	/* QoS 1: at least once */
	} else {
		snprintf(t, sizeof t, "%s/user/%s/dm", base, c->key + 1);
		rc = pubn(t, wire, len, 2, 0, p, &pmid, 0);	/* QoS 2: exactly once */
	}
	if (ct)
		wfree(ct);
	Msg *m = addMsg(c, myUid, myNick, shown, 1, 0, burn ? time(NULL) + burn : 0, mid, 0);
	m->pubmid = pmid;
	typingLast = 0;
	if (rc && rc != MOSQ_ERR_NO_CONN)
		m->acked = -1;
	redraw(c);
}

static void sendChat(Conv *c, const char *text)
{
	sendPayload(c, text, (int)strlen(text), NULL, text);
}

#define FILE_MAX (2 * 1024 * 1024)

/* a file travels as one signed (and sealed) message with a "file" property */
static void sendFile(Conv *c, const char *path)
{
	char full[600], name[64], size[24], shown[200];
	if (path[0] == '~' && path[1] == '/')
		snprintf(full, sizeof full, "%s%s", getenv("HOME") ? getenv("HOME") : "", path + 1);
	else
		scopy(full, sizeof full, path);
	FILE *f = fopen(full, "rb");
	if (!f) {
		sysLine(c, "Cannot open %s.", full);
		return;
	}
	unsigned char *buf = wmalloc(FILE_MAX + 1);
	size_t n = fread(buf, 1, FILE_MAX + 1, f);
	fclose(f);
	if (n > FILE_MAX)
		sysLine(c, "%s is larger than 2 MB, which is the limit for one message.", full);
	else {
		safeName(name, sizeof name, full);
		sizeText(size, sizeof size, (int)n);
		snprintf(shown, sizeof shown, "sent the file %s (%s)", name, size);
		sendPayload(c, buf, (int)n, name, shown);
	}
	wfree(buf);
}

static void sendTyping(void)
{
	char t[200];
	if (!cur || connState != 2 || time(NULL) - typingLast < 2 || (cur->isRoom && !cur->joined))
		return;
	typingLast = time(NULL);
	mosquitto_property *p = idProps(NULL);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 5);
	if (cur->isRoom)
		snprintf(t, sizeof t, "%s/room/%s/typing/%s", base, cur->name, myUid);
	else
		snprintf(t, sizeof t, "%s/user/%s/typing/%s", base, cur->key + 1, myUid);
	pub(t, NULL, 0, 0, p, NULL, 1);	/* QoS 0, topic alias after first use */
}

static void setStatus(int st)
{
	myStatus = st;
	if (connState == 2)
		publishPresence(st);
	updateStatus();
}

static void openDM(const char *nick)
{
	Peer *p = peerByNick(nick);
	if (!p) {
		sysLine(cur, "Nobody called %s has been seen in this space.", nick);
		return;
	}
	cur = dmConv(p->uid, p->nick);
	if (cur)
		cur->unread = 0;
	refreshLists();
	updateHeader();
	renderChat();
}

static void command(char *line)
{
	char *arg = strchr(line, ' ');
	if (arg)
		*arg++ = 0;
	else
		arg = "";
	while (*arg == ' ')
		arg++;
	if (!strcmp(line, "/join") && *arg)
		joinRoom(arg);
	else if (!strcmp(line, "/leave"))
		leaveRoom(cur);
	else if (!strcmp(line, "/topic"))
		setTopic(cur, arg);
	else if (!strcmp(line, "/pin"))
		setPin(cur, arg);
	else if (!strcmp(line, "/unpin"))
		setPin(cur, NULL);
	else if (!strcmp(line, "/send") && *arg)
		sendFile(cur, arg);
	else if (!strcmp(line, "/away"))
		setStatus(ST_AWAY);
	else if (!strcmp(line, "/back"))
		setStatus(ST_ON);
	else if (!strcmp(line, "/trust") && *arg) {
		Peer *p = NULL;
		for (int i = 0; i < npeers; i++)
			if (!strcasecmp(peers[i].nick, arg) && peers[i].clash)
				p = &peers[i];
		if (!p) {
			sysLine(cur, "Nobody is using the name %s with an unexpected key.", arg);
			return;
		}
		knownSet(p->nick, p->uid);
		for (int i = 0; i < npeers; i++)
			if (!strcasecmp(peers[i].nick, arg))
				peers[i].clash = &peers[i] != p;
		sysLine(cur, "The name %s now belongs to key %s.", p->nick, p->uid);
		refreshLists();
	}
	else if (!strcmp(line, "/msg") && *arg) {
		char *text = strchr(arg, ' ');
		if (text)
			*text++ = 0;
		openDM(arg);
		if (text && *text && cur && !cur->isRoom)
			sendChat(cur, text);
	} else if (!strcmp(line, "/ping") && *arg) {
		Peer *p = peerByNick(arg);
		char t[200], rt[200];
		if (!p || connState != 2) {
			sysLine(cur, "Cannot ping %s.", arg);
			return;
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
		sysLine(cur, "Commands: /join room  /leave  /topic text  /pin text  /unpin  /msg nick text  /ping nick  /away  /back  /trust nick  /send path");
}

/* ----------------------------------------------------------------------- UI */

static WMText *putTarget;

static void put(WMFont *f, WMColor *c, const char *s)
{
	WMSetTextDefaultFont(putTarget, f);
	WMSetTextDefaultColor(putTarget, c);
	WMAppendTextStream(putTarget, s);
}

/* draw one conversation into a text view: the main one or a room's own window */
static void renderConv(Conv *cv, WMText *t)
{
	putTarget = t;
	char buf[160];
	WMFreezeText(t);
	WMClearText(t);
	if (cv && cv->isRoom && !cv->joined)
		put(fNorm, cGray, "You have not joined this room. Double-click it in the list to join.");
	time_t now = time(NULL);
	int lines = cv && cv->isRoom && !cv->joined;
	for (int i = cv ? (cv->n > 400 ? cv->n - 400 : 0) : 0; cv && i < cv->n; i++) {
		Msg *m = &cv->m[i];
		if (m->burnAt && m->burnAt <= now)
			continue;
		struct tm *tm = localtime(&m->ts);
		/* WMText breaks a line only when text follows the newline in the same stream */
		snprintf(buf, sizeof buf, "%s%02d:%02d  ", lines++ ? "\n" : "", tm->tm_hour, tm->tm_min);
		put(fSmall, cGray, buf);
		if (m->sys) {
			put(fNorm, cSys, m->text);
		} else {
			unsigned h = 0;
			for (const char *p = m->uid; *p; p++)
				h = h * 31 + (unsigned char)*p;
			snprintf(buf, sizeof buf, "%s  ", m->nick);
			put(fBold, m->mine ? cMine : cNickCol[h % 6], buf);
			if (m->trust)
				put(fSmall, cBurn, m->trust == 1 ? "[not signed]  " : "[name belongs to another key]  ");
			put(fNorm, cBlack, m->text);
			if (m->burnAt) {
				snprintf(buf, sizeof buf, "   burns in %lds", (long)(m->burnAt - now));
				put(fSmall, cBurn, buf);
			}
			if (m->mine) {
				if (m->acked < 0)
					snprintf(buf, sizeof buf, "   refused by broker");
				else if (!m->acked)
					snprintf(buf, sizeof buf, "   sending");
				else if (m->nrecv)
					snprintf(buf, sizeof buf, "   delivered to %d", m->nrecv);
				else
					snprintf(buf, sizeof buf, "   sent");
				put(fSmall, m->acked < 0 ? cBurn : cGray, buf);
			}
		}
	}
	WMThawText(t);
	toEnd(t);
}

static void renderChat(void)
{
	renderConv(cur, chat);
	refocus = 1;	/* keep the keyboard in the input line */
}

static void detHeader(Det *d)
{
	char a[400];
	Conv *c = d->c;
	if (c->isRoom)
		snprintf(a, sizeof a, "#%s%s%s", c->name, *c->topic ? "  -  " : "", c->topic);
	else
		snprintf(a, sizeof a, "%s  (direct, end-to-end encrypted)", c->name);
	WMSetLabelText(d->head, a);
}

/* has the person this conversation in front of them right now? */
static int seen(Conv *c)
{
	return (c == cur && winFocused) || (c->det && c->det->shown && c->det->focused);
}

static void redraw(Conv *c)
{
	if (c == cur)
		renderChat();
	if (c->det && c->det->shown) {
		detHeader(c->det);
		renderConv(c, c->det->text);
		if (c->det->focused)
			refocusDet = c->det;
	}
}


static void updateHeader(void)
{
	char a[400], b[300];
	for (int i = 0; i < nconvs; i++)
		if (convs[i]->det && convs[i]->det->shown)
			detHeader(convs[i]->det);
	if (!cur) {
		WMSetLabelText(lblHead, "No conversation");
		WMSetLabelText(lblPath, "");
		WMSetLabelText(lblPin, "");
		return;
	}
	if (cur->isRoom) {
		snprintf(a, sizeof a, "#%s%s%s", cur->name, *cur->topic ? "  -  " : "", cur->topic);
		snprintf(b, sizeof b, "%s/room/%s/msg   QoS 1, at least once, %s", base, cur->name,
			 haveSpaceKey ? "encrypted with the space passphrase" : "signed, not encrypted");
	} else {
		Peer *p = peerByUid(cur->key + 1);
		snprintf(a, sizeof a, "%s  (%s)", cur->name,
			 !p || p->status == ST_OFF ? "offline, messages wait at the broker" : p->status == ST_AWAY ? "away" : "online");
		snprintf(b, sizeof b, "%s/user/%s/dm   QoS 2, exactly once, end-to-end encrypted", base, cur->key + 1);
	}
	WMSetLabelText(lblHead, a);
	WMSetLabelText(lblPath, b);
	if (*cur->pin) {
		snprintf(a, sizeof a, "Pinned  %s", cur->pin);
		WMSetLabelText(lblPin, a);
	} else
		WMSetLabelText(lblPin, "");
}

static void updateStatus(void)
{
	char s[400];
	const char *st = connState == 2 ? "Connected" : connState == 1 ? "Connecting" : wantConn ? "Offline" : "Not connected";
	if (mosq || wantConn)
		snprintf(s, sizeof s, " %s  %s:%d%s  space %s  as %s%s%s%s", st, cfgHost, cfgPort, cfgTLS ? " (TLS)" : "",
			 cfgSpace, myNick, myStatus == ST_AWAY ? " (away)" : "", *statusExtra ? "  -  " : "", statusExtra);
	else
		snprintf(s, sizeof s, " Not connected%s%s", *statusExtra ? "  -  " : "", statusExtra);
	WMSetLabelText(lblStatus, s);
	WMSetButtonText(connBtn, mosq ? "Disconnect" : "Connect...");
}

static void refreshLists(void)
{
	char buf[160];
	int row = 0, sel = -1;
	WMClearList(convList);
	for (int pass = 0; pass < 3; pass++)
		for (int i = 0; i < nconvs; i++) {
			Conv *c = convs[i];
			int kind = !c->isRoom ? 2 : c->joined ? 0 : 1;
			if (kind != pass || row >= 160)
				continue;
			if (kind == 1)
				snprintf(buf, sizeof buf, "#%s  (not joined)", c->name);
			else if (c->unread)
				snprintf(buf, sizeof buf, "%s%s  (%d)", c->isRoom ? "#" : "@", c->name, c->unread);
			else
				snprintf(buf, sizeof buf, "%s%s", c->isRoom ? "#" : "@", c->name);
			WMAddListItem(convList, buf);
			if (c == cur)
				sel = row;
			convRows[row++] = c;
		}
	if (sel >= 0)
		WMSelectListItem(convList, sel);
	row = 0;
	WMClearList(peopleList);
	for (int st = ST_ON; st != -1; st = st == ST_ON ? ST_AWAY : st == ST_AWAY ? ST_OFF : -1)
		for (int i = 0; i < npeers; i++) {
			if (peers[i].status != st)
				continue;
			snprintf(buf, sizeof buf, "%s %s%s", st == ST_ON ? "\xe2\x97\x8f" : st == ST_AWAY ? "\xe2\x97\x90" : "\xe2\x97\x8b", peers[i].nick,
				 peers[i].clash ? "  [other key]" : "");
			WMAddListItem(peopleList, buf);
			peerRows[row++] = i;
		}
}

static void selectConv(WMWidget *w, void *d)
{
	(void)w; (void)d;
	int row = WMGetListSelectedItemRow(convList);
	if (row < 0)
		return;
	cur = convRows[row];
	if (cur->unread) {
		cur->unread = 0;
		refreshLists();
		drawIcon();
	}
	updateHeader();
	renderChat();
	WMSetFocusToWidget(input);
}

static void joinFromList(WMWidget *w, void *d)
{
	(void)w; (void)d;
	int row = WMGetListSelectedItemRow(convList);
	if (row >= 0 && convRows[row]->isRoom && !convRows[row]->joined)
		joinRoom(convRows[row]->name);
}

static void dmFromList(WMWidget *w, void *d)
{
	(void)w; (void)d;
	int row = WMGetListSelectedItemRow(peopleList);
	if (row >= 0)
		openDM(peers[peerRows[row]].nick);
}

static void sendInput(WMWidget *w, void *d)
{
	(void)w; (void)d;
	char *s = WMGetTextFieldText(input);
	if (s && *s) {
		if (*s == '/')
			command(s);
		else
			sendChat(cur, s);
	}
	if (s)
		wfree(s);
	WMSetTextFieldText(input, "");
	refocus = 1;	/* Return ends editing; take the focus back on the next tick */
}

static void keepPicked(WMWidget *w, void *d)
{
	(void)w; (void)d;
	refocus = 1;	/* back to the input line after choosing */
}

static void inputEnded(WMTextFieldDelegate *self, WMNotification *n)
{
	(void)self;
	if ((long)WMGetNotificationClientData(n) == WMReturnTextMovement)
		sendInput(NULL, NULL);
}

static void inputChanged(WMTextFieldDelegate *self, WMNotification *n)
{
	(void)self; (void)n;
	sendTyping();
}

static WMTextFieldDelegate inputDelegate = { NULL, NULL, inputChanged, inputEnded, NULL, NULL };

static void layout(void *self, WMNotification *n)
{
	(void)self; (void)n;
	int W = (int)WMWidgetWidth(win), H = (int)WMWidgetHeight(win);
	int pad = 6, L = 176, sb = 20, x = L + pad * 2, rw = W - x - pad;
	int lh = H - sb - pad * 3 - 18 * 2 - 26, h1 = lh * 55 / 100;
	WMMoveWidget(lblRooms, pad, pad);
	WMResizeWidget(lblRooms, L, 16);
	WMMoveWidget(convList, pad, pad + 18);
	WMResizeWidget(convList, L, h1);
	WMMoveWidget(lblPeople, pad, pad + 18 + h1 + 2);
	WMResizeWidget(lblPeople, L, 16);
	WMMoveWidget(peopleList, pad, pad + 36 + h1);
	WMResizeWidget(peopleList, L, lh - h1);
	WMMoveWidget(connBtn, pad, H - sb - pad - 22);
	WMResizeWidget(connBtn, L / 2 + 10, 22);
	WMMoveWidget(wireBtn, pad + L / 2 + 14, H - sb - pad - 22);
	WMResizeWidget(wireBtn, L - L / 2 - 14, 22);

	WMMoveWidget(lblHead, x, pad);
	WMResizeWidget(lblHead, rw, 18);
	WMMoveWidget(lblPath, x, pad + 18);
	WMResizeWidget(lblPath, rw, 14);
	WMMoveWidget(lblPin, x, pad + 33);
	WMResizeWidget(lblPin, rw, 14);
	int top = pad + 50, bottom = H - sb - pad - 24 - 16;
	WMMoveWidget(chat, x, top);
	WMResizeWidget(chat, rw, bottom - top);
	WMMoveWidget(lblTyping, x, bottom);
	WMResizeWidget(lblTyping, rw, 16);
	int y = H - sb - pad - 24;
	WMMoveWidget(input, x, y);
	WMResizeWidget(input, rw - 110 - 64 - pad * 2, 24);
	WMMoveWidget(keepPop, x + rw - 110 - 64 - pad, y + 2);
	WMResizeWidget(keepPop, 110, 20);
	WMMoveWidget(sendBtn, x + rw - 64, y);
	WMResizeWidget(sendBtn, 64, 24);
	WMMoveWidget(lblStatus, 0, H - sb);
	WMResizeWidget(lblStatus, W, sb);
}

/* ------------------------------------------------- settings (GNUstep defaults) */

static void loadDefaults(void)
{
	WMUserDefaults *ud = WMGetStandardUserDefaults();
	char *s;
	if ((s = WMGetUDStringForKey(ud, "Host")))
		scopy(cfgHost, sizeof cfgHost, s);
	if (WMGetUDIntegerForKey(ud, "Port"))
		cfgPort = WMGetUDIntegerForKey(ud, "Port");
	cfgTLS = WMGetUDBoolForKey(ud, "TLS");
	if ((s = WMGetUDStringForKey(ud, "Username")))
		scopy(cfgUser, sizeof cfgUser, s);
	if ((s = WMGetUDStringForKey(ud, "Space")))
		level(cfgSpace, sizeof cfgSpace, s, 1);
	if ((s = WMGetUDStringForKey(ud, "Nick")))
		scopy(myNick, sizeof myNick, s);
	if ((s = WMGetUDStringForKey(ud, "CAFile")))
		scopy(cfgCA, sizeof cfgCA, s);
	prefStartHidden = WMGetUDBoolForKey(ud, "StartHidden");
	prefQuiet = WMGetUDBoolForKey(ud, "UrgentOnlyWhenNamed");
	if (WMGetUDObjectForKey(ud, "LiveIcon"))
		prefLiveIcon = WMGetUDBoolForKey(ud, "LiveIcon");
	if (WMGetUDObjectForKey(ud, "IconTicker"))
		prefTicker = WMGetUDBoolForKey(ud, "IconTicker");
	if (!*myNick)
		level(myNick, sizeof myNick, getenv("USER") ? getenv("USER") : "guest", 0);
	WMPropList *rooms = WMGetUDObjectForKey(ud, "Rooms");
	if (rooms && WMIsPLArray(rooms))
		for (int i = 0; i < WMGetPropListItemCount(rooms); i++) {
			WMPropList *it = WMGetFromPLArray(rooms, i);
			if (WMIsPLString(it)) {
				Conv *c = roomConv(WMGetFromPLString(it));
				if (c)
					c->joined = 1;
			}
		}
}

static void saveDefaults(void)
{
	WMUserDefaults *ud = WMGetStandardUserDefaults();
	WMSetUDStringForKey(ud, cfgHost, "Host");
	WMSetUDIntegerForKey(ud, cfgPort, "Port");
	WMSetUDBoolForKey(ud, cfgTLS, "TLS");
	WMSetUDStringForKey(ud, cfgUser, "Username");
	WMSetUDStringForKey(ud, cfgSpace, "Space");
	WMSetUDStringForKey(ud, myNick, "Nick");
	WMSetUDStringForKey(ud, myUid, "UID");	/* informational: derived from identity.key */
	WMSetUDBoolForKey(ud, *cfgPhrase != 0, "Encrypted");
	WMSetUDBoolForKey(ud, prefStartHidden, "StartHidden");
	WMSetUDBoolForKey(ud, prefQuiet, "UrgentOnlyWhenNamed");
	WMSetUDBoolForKey(ud, prefLiveIcon, "LiveIcon");
	WMSetUDBoolForKey(ud, prefTicker, "IconTicker");
	if (*cfgCA)
		WMSetUDStringForKey(ud, cfgCA, "CAFile");
	else
		WMRemoveUDObjectForKey(ud, "CAFile");
	WMPropList *rooms = WMCreatePLArray(NULL);
	for (int i = 0; i < nconvs; i++)
		if (convs[i]->isRoom && convs[i]->joined)
			WMAddToPLArray(rooms, WMCreatePLString(convs[i]->name));
	WMSetUDObjectForKey(ud, rooms, "Rooms");
	WMSynchronizeUserDefaults(ud);
}

/* ------------------------------------------------------------ connect panel */

static void connCancel(WMWidget *w, void *d)
{
	(void)w; (void)d;
	WMUnmapWidget(connWin);
}

static void connGo(WMWidget *w, void *d)
{
	(void)w; (void)d;
	char *s, space[40];
	s = WMGetTextFieldText(cHost);
	scopy(cfgHost, sizeof cfgHost, s && *s ? s : "localhost");
	s = WMGetTextFieldText(cPort);
	cfgPort = s && atoi(s) > 0 ? atoi(s) : 1883;
	cfgTLS = WMGetButtonSelected(cTLS);
	scopy(cfgUser, sizeof cfgUser, WMGetTextFieldText(cUser));
	scopy(cfgPass, sizeof cfgPass, WMGetTextFieldText(cPass));
	scopy(cfgPhrase, sizeof cfgPhrase, WMGetTextFieldText(cPhrase));
	level(space, sizeof space, WMGetTextFieldText(cSpace), 1);
	if (*space && strcmp(space, cfgSpace)) {	/* another space is another set of rooms */
		scopy(cfgSpace, sizeof cfgSpace, space);
		nconvs = 0;
		cur = NULL;
	}
	s = WMGetTextFieldText(cNick);
	if (s && *s)
		scopy(myNick, sizeof myNick, s);
	WMUnmapWidget(connWin);
	if (!findConv("#general"))
		roomConv("general")->joined = 1;
	if (!cur)
		cur = findConv("#general");
	saveDefaults();
	refreshLists();
	updateHeader();
	renderChat();
	mqttStart();
}

/* ---- account sign-up: ask the broker's wmqtt-signup service for an account ---- */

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

static void createAccount(WMWidget *w, void *d)
{
	(void)w; (void)d;
	char host[128], user[64], pass[128], rnd[20], *s;
	Signup su;
	memset(&su, 0, sizeof su);
	s = WMGetTextFieldText(cHost);
	scopy(host, sizeof host, s && *s ? s : "localhost");
	s = WMGetTextFieldText(cPort);
	int port = s && atoi(s) > 0 ? atoi(s) : 1883;
	scopy(user, sizeof user, WMGetTextFieldText(cUser));
	scopy(pass, sizeof pass, WMGetTextFieldText(cPass));
	if (!*user || strlen(pass) < 8) {
		WMRunAlertPanel(scr, connWin, "Create account", "Choose a user name and a password of at least 8 characters\nin the fields above, then press Create account again.", "OK", NULL, NULL);
		return;
	}
	char *invite = WMRunInputPanel(scr, connWin, "Create account", "Invite code, if this broker needs one:", "", "Create", "Cancel");
	if (!invite)
		return;
	randhex(rnd, 8);
	snprintf(su.topic, sizeof su.topic, "wmqtt-signup/reply/%s", rnd);
	su.user = user;
	su.pass = pass;
	su.invite = invite;
	struct mosquitto *m = mosquitto_new(NULL, true, &su);	/* anonymous, throwaway session */
	mosquitto_int_option(m, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (WMGetButtonSelected(cTLS) && *cfgCA)
		mosquitto_tls_set(m, cfgCA, NULL, NULL, NULL, NULL);
	else if (WMGetButtonSelected(cTLS))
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
	wfree(invite);
	if (!strcmp(su.text, "ok"))
		WMRunAlertPanel(scr, connWin, "Account created", "Your account exists now. Press Connect to sign in.", "OK", NULL, NULL);
	else if (!strncmp(su.text, "error: ", 7))
		WMRunAlertPanel(scr, connWin, "Create account", su.text + 7, "OK", NULL, NULL);
	else
		WMRunAlertPanel(scr, connWin, "Create account", *su.text ? su.text : su.stage == 2 ?
				"No answer. The sign-up service may not be running on this broker." :
				"Sign-up is not available on this broker.", "OK", NULL, NULL);
}

static WMTextField *field(WMWindow *p, const char *label, int y, const char *val, int w)
{
	WMLabel *l = WMCreateLabel(p);
	WMSetLabelText(l, label);
	WMSetLabelTextAlignment(l, WARight);
	WMMoveWidget(l, 8, y + 2);
	WMResizeWidget(l, 92, 18);
	WMTextField *t = WMCreateTextField(p);
	WMMoveWidget(t, 106, y);
	WMResizeWidget(t, w, 22);
	WMSetTextFieldText(t, val);
	return t;
}

static void showConnect(void)
{
	char port[12];
	if (!connWin) {
		connWin = WMCreatePanelWithStyleForWindow(win, "connect", WMTitledWindowMask | WMClosableWindowMask);
		WMSetWindowTitle(connWin, "Connect to an MQTT broker");
		WMResizeWidget(connWin, 340, 310);
		WMSetWindowCloseAction(connWin, connCancel, NULL);
		snprintf(port, sizeof port, "%d", cfgPort);
		cHost = field(connWin, "Broker host", 12, cfgHost, 220);
		cPort = field(connWin, "Port", 40, port, 70);
		cTLS = WMCreateSwitchButton(connWin);
		WMSetButtonText(cTLS, "TLS (port 8883)");
		WMMoveWidget(cTLS, 186, 41);
		WMResizeWidget(cTLS, 140, 20);
		WMSetButtonSelected(cTLS, cfgTLS);
		cUser = field(connWin, "Username", 68, cfgUser, 220);
		cPass = field(connWin, "Password", 96, cfgPass, 220);
		WMSetTextFieldSecure(cPass, True);
		cSpace = field(connWin, "Space", 132, cfgSpace, 220);
		cNick = field(connWin, "Nickname", 160, myNick, 220);
		WMLabel *note = WMCreateLabel(connWin);
		WMSetLabelFont(note, fSmall);
		WMSetLabelTextColor(note, cGray);
		cPhrase = field(connWin, "Passphrase", 188, cfgPhrase, 220);
		WMSetTextFieldSecure(cPhrase, True);
		WMSetLabelText(note, "A space is a topic prefix: wmqtt/<space>/...\nThe passphrase encrypts its rooms; everyone in the space\nneeds the same one. Leave it empty for no room encryption.\nPassword and passphrase are kept in memory only.");
		WMMoveWidget(note, 16, 214);
		WMResizeWidget(note, 314, 54);
		WMButton *create = WMCreateCommandButton(connWin);
		WMSetButtonText(create, "Create account...");
		WMMoveWidget(create, 14, 274);
		WMResizeWidget(create, 126, 26);
		WMSetButtonAction(create, createAccount, NULL);
		WMButton *cancel = WMCreateCommandButton(connWin);
		WMSetButtonText(cancel, "Cancel");
		WMMoveWidget(cancel, 150, 274);
		WMResizeWidget(cancel, 84, 26);
		WMSetButtonAction(cancel, connCancel, NULL);
		WMButton *go = WMCreateCommandButton(connWin);
		WMSetButtonText(go, "Connect");
		WMMoveWidget(go, 242, 274);
		WMResizeWidget(go, 84, 26);
		WMSetButtonAction(go, connGo, NULL);
		WMRealizeWidget(connWin);
		WMMapSubwidgets(connWin);
	}
	WMMapWidget(connWin);
}

static void connButton(WMWidget *w, void *d)
{
	(void)w; (void)d;
	if (mosq) {
		mqttStop(0);
		statusExtra[0] = 0;
		updateStatus();
		drawIcon();
	} else
		showConnect();
}

static void showWire(WMWidget *w, void *d)
{
	(void)w; (void)d;
	WMMapWidget(wireWin);
	XRaiseWindow(dpy, WMWidgetXID(wireWin));
	wireShown = 1;
	wireLayout(NULL, NULL);
}

static void hideWire(WMWidget *w, void *d)
{
	(void)w; (void)d;
	WMUnmapWidget(wireWin);
	wireShown = 0;
}

static void wireLayout(void *self, WMNotification *n)
{
	(void)self; (void)n;
	int W = (int)WMWidgetWidth(wireWin), H = (int)WMWidgetHeight(wireWin);
	WMResizeWidget(lblCaps, W - 12, 34);
	WMResizeWidget(wire, W - 12, H - 52);
	wireDirty = 1;
}

/* --------------------------------------------- Window Maker: app icon window */

/* The app icon is a live 64x64 window (dockapp style).  It only listens for
 * Expose, so clicks fall through to Window Maker: double-click unhides,
 * dragging docks it, the right button opens the icon menu. */
static void drawIcon(void)
{
	char buf[32];
	if (!iconWin)
		return;
	int unread = totalUnread(), on = 0;
	int ticker = unread && prefTicker && *lastLine;
	XFillRectangle(dpy, iconWin, WMColorGC(icBg), 0, 0, 64, 64);
	if (ticker) {	/* newest line crawls along the bottom; the side strips clip it */
		int w = WMWidthOfString(fSmall, lastLine, (int)strlen(lastLine));
		WMDrawString(scr, iconWin, icText, fSmall, 58 - tickOff % (w + 56), 44, lastLine, (int)strlen(lastLine));
		XFillRectangle(dpy, iconWin, WMColorGC(icBg), 0, 40, 6, 20);
		XFillRectangle(dpy, iconWin, WMColorGC(icBg), 58, 40, 6, 20);
	}
	XFillRectangle(dpy, iconWin, WMColorGC(icLo), 3, 3, 58, 1);
	XFillRectangle(dpy, iconWin, WMColorGC(icLo), 3, 3, 1, 58);
	XFillRectangle(dpy, iconWin, WMColorGC(icHi), 3, 60, 58, 1);
	XFillRectangle(dpy, iconWin, WMColorGC(icHi), 60, 3, 1, 58);
	WMColor *led = connState == 2 ? (myStatus == ST_AWAY ? icAmber : icGreen) : wantConn ? icAmber : icRed;
	XFillArc(dpy, iconWin, WMColorGC(led), 8, 9, 8, 8, 0, 360 * 64);
	WMDrawString(scr, iconWin, icDim, fSmall, 21, 6, "MQTT", 4);
	for (int i = 0; i < npeers; i++)
		on += peers[i].status != ST_OFF;
	if (unread) {
		snprintf(buf, sizeof buf, "%d", unread > 999 ? 999 : unread);
		WMDrawString(scr, iconWin, icAmber, fBig, (64 - WMWidthOfString(fBig, buf, (int)strlen(buf))) / 2, 19, buf, (int)strlen(buf));
		if (!ticker)
			WMDrawString(scr, iconWin, icText, fSmall, (64 - WMWidthOfString(fSmall, "unread", 6)) / 2, 44, "unread", 6);
	} else {
		snprintf(buf, sizeof buf, "%d", on);
		WMDrawString(scr, iconWin, icText, fBig, (64 - WMWidthOfString(fBig, buf, (int)strlen(buf))) / 2, 19, buf, (int)strlen(buf));
		WMDrawString(scr, iconWin, icDim, fSmall, (64 - WMWidthOfString(fSmall, "online", 6)) / 2, 44, "online", 6);
	}
}

/* a small speech bubble for miniwindows and the window list */
static RImage *makeIcon(void)
{
	RImage *im = RCreateImage(48, 48, True);
	RColor clear = { 0, 0, 0, 0 }, body = { 58, 96, 150, 255 }, dot = { 240, 240, 240, 255 };
	RClearImage(im, &clear);
	for (int y = 8; y < 34; y++)
		for (int x = 5; x < 43; x++) {
			int dx = x < 11 ? 11 - x : x > 36 ? x - 36 : 0, dy = y < 14 ? 14 - y : y > 27 ? y - 27 : 0;
			if (dx * dx + dy * dy <= 36)
				RPutPixel(im, x, y, &body);
		}
	for (int y = 34; y < 42; y++)
		for (int x = 12; x < 12 + (42 - y); x++)
			RPutPixel(im, x, y, &body);
	for (int k = 0; k < 3; k++)
		for (int y = -2; y <= 2; y++)
			for (int x = -2; x <= 2; x++)
				if (x * x + y * y <= 5)
					RPutPixel(im, 15 + k * 9 + x, 21 + y, &dot);
	return im;
}

/* ------------------------------------------ Window Maker: application menu */

/* ------------------------------------------ rooms and chats in their own window */

static void detLayout(void *self, WMNotification *n)
{
	(void)n;
	Det *d = self;
	int W = (int)WMWidgetWidth(d->w), H = (int)WMWidgetHeight(d->w);
	WMMoveWidget(d->head, 6, 4);
	WMResizeWidget(d->head, W - 12, 18);
	WMMoveWidget(d->text, 6, 26);
	WMResizeWidget(d->text, W - 12, H - 26 - 36);
	WMMoveWidget(d->in, 6, H - 30);
	WMResizeWidget(d->in, W - 12, 24);
}

static void detClose(WMWidget *w, void *data)
{
	(void)w;
	Det *d = data;
	d->shown = d->focused = 0;
	WMUnmapWidget(d->w);
}

static void detFocus(XEvent *ev, void *data)
{
	Det *d = data;
	if ((ev->type != FocusIn && ev->type != FocusOut) || ev->xfocus.detail == NotifyInferior || ev->xfocus.mode != NotifyNormal)
		return;
	d->focused = ev->type == FocusIn;
	if (d->focused) {
		refocusDet = d;
		if (d->c->unread) {
			d->c->unread = 0;
			refreshLists();
			drawIcon();
		}
		if (!totalUnread())
			setUrgent(0);
	}
}

static void detEnded(WMTextFieldDelegate *self, WMNotification *n)
{
	Det *d = self->data;
	if ((long)WMGetNotificationClientData(n) != WMReturnTextMovement)
		return;
	char *s = WMGetTextFieldText(d->in);
	if (s && *s == '/') {	/* commands act on this window's conversation */
		Conv *save = cur;
		cur = d->c;
		command(s);
		if (cur == d->c)
			cur = save;
		refreshLists();
		updateHeader();
		renderChat();
	} else if (s && *s)
		sendChat(d->c, s);
	if (s)
		wfree(s);
	WMSetTextFieldText(d->in, "");
	refocusDet = d;
}

static void acceptDrops(WMView *v);

static void openDetached(Conv *c)
{
	char title[100];
	if (!c)
		return;
	Det *d = c->det;
	if (!d) {
		d = wmalloc(sizeof *d);
		memset(d, 0, sizeof *d);
		d->c = c;
		d->w = WMCreateWindow(scr, "room");
		snprintf(title, sizeof title, "%s%s - WMQtt", c->isRoom ? "#" : "", c->name);
		WMSetWindowTitle(d->w, title);
		WMSetWindowMiniwindowTitle(d->w, title);
		WMResizeWidget(d->w, 520, 360);
		WMSetWindowMinSize(d->w, 300, 180);
		WMSetWindowCloseAction(d->w, detClose, d);
		d->head = label(d->w, fBold, cBlack);
		d->text = WMCreateText(d->w);
		WMSetTextHasVerticalScroller(d->text, True);
		WMSetTextEditable(d->text, False);
		WMSetTextRelief(d->text, WRSunken);
		d->in = WMCreateTextField(d->w);
		d->del.data = d;
		d->del.didEndEditing = detEnded;
		WMSetTextFieldDelegate(d->in, &d->del);
		WMSetViewNotifySizeChanges(WMWidgetView(d->w), True);
		WMAddNotificationObserver(detLayout, d, WMViewSizeDidChangeNotification, WMWidgetView(d->w));
		detLayout(d, NULL);
		WMRealizeWidget(d->w);
		WMMapSubwidgets(d->w);
		WMCreateEventHandler(WMWidgetView(d->w), FocusChangeMask, detFocus, d);
		if (appctx)
			WMAppAddWindow(appctx, WMWidgetXID(d->w));	/* same application menu */
		acceptDrops(WMWidgetView(d->text));
		acceptDrops(WMWidgetView(d->in));
		c->det = d;
	}
	d->shown = 1;
	WMMapWidget(d->w);
	XRaiseWindow(dpy, WMWidgetXID(d->w));
	redraw(c);
	refocusDet = d;
}

/* ------------------------------------------------- files dropped on a chat (XDND) */

static WMArray *dropTypes;

static WMArray *dropRequired(WMView *v, WMDragOperationType request, WMArray *sourceTypes)
{
	(void)v; (void)request; (void)sourceTypes;
	return dropTypes;
}

static WMDragOperationType dropAllowed(WMView *v, WMDragOperationType request, WMArray *sourceTypes)
{
	(void)v; (void)request; (void)sourceTypes;
	return WDOperationCopy;
}

static void dropPerform(WMView *v, WMArray *datas, WMArray *operations, WMPoint *where)
{
	(void)operations; (void)where;
	Conv *c = cur;
	for (int i = 0; i < nconvs; i++) {
		Det *d = convs[i]->det;
		if (d && (v == WMWidgetView(d->text) || v == WMWidgetView(d->in)))
			c = convs[i];
	}
	WMData *data = datas && WMGetArrayItemCount(datas) ? WMGetFromArray(datas, 0) : NULL;
	if (!data || !c)
		return;
	unsigned n = WMGetDataLength(data);
	char *list = wmalloc(n + 1), *save = NULL;
	memcpy(list, WMDataBytes(data), n);
	list[n] = 0;
	/* text/uri-list: one file:// URI per line, percent-encoded */
	for (char *uri = strtok_r(list, "\r\n", &save); uri; uri = strtok_r(NULL, "\r\n", &save)) {
		char path[600];
		size_t j = 0;
		if (strncmp(uri, "file://", 7))
			continue;
		const char *p = strchr(uri + 7, '/');	/* skip an optional host name */
		for (; p && *p && j + 1 < sizeof path; p++) {
			unsigned hex;
			if (*p == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2]) && sscanf(p + 1, "%2x", &hex) == 1) {
				path[j++] = (char)hex;
				p += 2;
			} else
				path[j++] = *p;
		}
		path[j] = 0;
		if (j)
			sendFile(c, path);
	}
	wfree(list);
}

static WMDragDestinationProcs dropProcs = { NULL, dropRequired, dropAllowed, NULL, dropPerform, NULL };

static void acceptDrops(WMView *v)
{
	if (!dropTypes) {
		dropTypes = WMCreateArray(1);
		WMAddToArray(dropTypes, "text/uri-list");
	}
	WMSetViewDragDestinationProcs(v, &dropProcs);
	WMRegisterViewForDraggedTypes(v, dropTypes);
}

/* -------------------------------------------------------------- preferences */

static WMWindow *prefWin;
static WMButton *pHidden, *pLive, *pTicker, *pQuiet;
static WMTextField *pCA;

static void prefCancel(WMWidget *w, void *d)
{
	(void)w; (void)d;
	WMUnmapWidget(prefWin);
}

static void prefSave(WMWidget *w, void *d)
{
	(void)w; (void)d;
	prefStartHidden = WMGetButtonSelected(pHidden);
	prefLiveIcon = WMGetButtonSelected(pLive);
	prefTicker = WMGetButtonSelected(pTicker);
	prefQuiet = WMGetButtonSelected(pQuiet);
	scopy(cfgCA, sizeof cfgCA, WMGetTextFieldText(pCA));
	saveDefaults();
	WMUnmapWidget(prefWin);
	drawIcon();
}

static WMButton *prefSwitch(const char *text, int y, int on)
{
	WMButton *b = WMCreateSwitchButton(prefWin);
	WMSetButtonText(b, text);
	WMMoveWidget(b, 16, y);
	WMResizeWidget(b, 388, 20);
	WMSetButtonSelected(b, on);
	return b;
}

static void showPrefs(void)
{
	if (!prefWin) {
		prefWin = WMCreatePanelWithStyleForWindow(win, "preferences", WMTitledWindowMask | WMClosableWindowMask);
		WMSetWindowTitle(prefWin, "WMQtt preferences");
		WMResizeWidget(prefWin, 420, 252);
		WMSetWindowCloseAction(prefWin, prefCancel, NULL);
		pHidden = prefSwitch("Start hidden: only the app icon, until you double-click it", 14, prefStartHidden);
		pLive = prefSwitch("Live app icon with status and counts (from the next start)", 40, prefLiveIcon);
		pTicker = prefSwitch("Scroll the newest unread line through the app icon", 66, prefTicker);
		pQuiet = prefSwitch("Ask for attention only for direct messages and my name", 92, prefQuiet);
		WMLabel *l = WMCreateLabel(prefWin);
		WMSetLabelText(l, "CA file for a broker with a private TLS certificate:");
		WMMoveWidget(l, 16, 124);
		WMResizeWidget(l, 388, 18);
		pCA = WMCreateTextField(prefWin);
		WMMoveWidget(pCA, 16, 146);
		WMResizeWidget(pCA, 388, 22);
		WMLabel *note = WMCreateLabel(prefWin);
		WMSetLabelFont(note, fSmall);
		WMSetLabelTextColor(note, cGray);
		WMSetLabelText(note, "Stored in ~/GNUstep/Defaults/WMQtt");
		WMMoveWidget(note, 16, 176);
		WMResizeWidget(note, 388, 16);
		WMButton *cancel = WMCreateCommandButton(prefWin);
		WMSetButtonText(cancel, "Cancel");
		WMMoveWidget(cancel, 228, 212);
		WMResizeWidget(cancel, 84, 26);
		WMSetButtonAction(cancel, prefCancel, NULL);
		WMButton *save = WMCreateCommandButton(prefWin);
		WMSetButtonText(save, "Save");
		WMMoveWidget(save, 320, 212);
		WMResizeWidget(save, 84, 26);
		WMSetButtonAction(save, prefSave, NULL);
		WMRealizeWidget(prefWin);
		WMMapSubwidgets(prefWin);
	}
	WMSetButtonSelected(pHidden, prefStartHidden);
	WMSetButtonSelected(pLive, prefLiveIcon);
	WMSetButtonSelected(pTicker, prefTicker);
	WMSetButtonSelected(pQuiet, prefQuiet);
	WMSetTextFieldText(pCA, cfgCA);
	WMMapWidget(prefWin);
}

enum { M_INFO, M_CONNECT, M_DISC, M_SIGNOUT, M_JOIN, M_LEAVE, M_TOPIC, M_PIN, M_UNPIN, M_ONLINE, M_AWAY, M_WIRE, M_HIDE, M_QUIT,
       M_PREFS, M_DETACH, M_SENDFILE };

static void menuCb(void *data, int code, Time t)
{
	(void)code; (void)t;
	pendingCmd = (int)(long)data;	/* run from the timer, outside the menu event */
}

static void quit(void)
{
	saveDefaults();
	mqttStop(0);	/* the session stays on the broker: messages queue while we are away */
	mosquitto_lib_cleanup();
	exit(0);
}

static void runMenu(int cmd)
{
	char *s;
	switch (cmd) {
	case M_INFO:
		WMRunAlertPanel(scr, win, "WMQtt " VERSION,
				"MQTT 5 chat for Window Maker.\n\nRetained presence with Last Will, persistent sessions,\n"
				"QoS 1 rooms, QoS 2 direct messages, receipts over\nresponse topics, expiring messages, topic aliases.\n\n"
				"Signed messages, verified nicknames, end-to-end\nencrypted direct messages and passphrase rooms.",
				"OK", NULL, NULL);
		break;
	case M_CONNECT:
		showConnect();
		break;
	case M_PREFS:
		showPrefs();
		break;
	case M_DETACH:
		openDetached(cur);
		break;
	case M_SENDFILE: {	/* the WINGs file browser */
		WMOpenPanel *op = WMGetOpenPanel(scr);
		if (cur && WMRunModalFilePanelForDirectory(op, win, getenv("HOME") ? getenv("HOME") : "/", "Send a file", NULL)) {
			char *f = WMGetFilePanelFileName(op);
			if (f) {
				sendFile(cur, f);
				wfree(f);
			}
		}
		break;
	}
	case M_DISC:
	case M_SIGNOUT:
		mqttStop(cmd == M_SIGNOUT);
		scopy(statusExtra, sizeof statusExtra, cmd == M_SIGNOUT ? "signed out, session ended on the broker" : "session kept on the broker");
		updateStatus();
		drawIcon();
		break;
	case M_JOIN:
		if ((s = WMRunInputPanel(scr, win, "Join or create a room", "Room name (letters, digits, - and _):", "", "Join", "Cancel"))) {
			joinRoom(s);
			saveDefaults();
			wfree(s);
		}
		break;
	case M_LEAVE:
		leaveRoom(cur);
		saveDefaults();
		break;
	case M_TOPIC:
		if (cur && cur->isRoom && (s = WMRunInputPanel(scr, win, "Room topic", "Topic line for this room:", cur->topic, "Set", "Cancel"))) {
			setTopic(cur, s);
			wfree(s);
		}
		break;
	case M_PIN:
		for (int i = cur ? cur->n - 1 : -1; i >= 0; i--)
			if (!cur->m[i].sys) {
				setPin(cur, cur->m[i].text);
				break;
			}
		break;
	case M_UNPIN:
		setPin(cur, NULL);
		break;
	case M_ONLINE:
		setStatus(ST_ON);
		break;
	case M_AWAY:
		setStatus(ST_AWAY);
		break;
	case M_WIRE:
		showWire(NULL, NULL);
		break;
	case M_HIDE:
		WMHideApplication(appctx);
		break;
	case M_QUIT:
		quit();
	}
}

static void item(WMMenu *m, char *text, int cmd, char *key)
{
	WMMenuAddItem(m, text, menuCb, (void *)(long)cmd, NULL, key);
}

static void buildMenu(void)
{
	/* WINGs keeps a hidden group leader window; Window Maker reads the menu from it */
	XWMHints *h = XGetWMHints(dpy, WMWidgetXID(win));
	Window leader = h && (h->flags & WindowGroupHint) ? h->window_group : WMWidgetXID(win);
	if (h)
		XFree(h);
	/* the Dock stores WM_COMMAND to relaunch a docked icon: give it the full path */
	char exe[512];
	ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (n > 0) {
		char *cmd[1] = { exe };
		exe[n] = 0;
		XSetCommand(dpy, leader, cmd, 1);
	}
	appctx = WMAppCreateWithMain(dpy, DefaultScreen(dpy), leader);
	WMMenu *menu = WMMenuCreate(appctx, APPNAME);
	WMMenu *conn = WMMenuCreate(appctx, "Connection");
	WMMenu *room = WMMenuCreate(appctx, "Room");
	WMMenu *stat = WMMenuCreate(appctx, "Status");
	item(menu, "Info...", M_INFO, NULL);
	item(menu, "Preferences...", M_PREFS, NULL);
	item(conn, "Connect...", M_CONNECT, NULL);
	item(conn, "Disconnect, keep session", M_DISC, NULL);
	item(conn, "Sign out, end session", M_SIGNOUT, NULL);
	WMMenuAddSubmenu(menu, "Connection", conn);
	item(room, "Join or create...", M_JOIN, NULL);
	item(room, "Leave", M_LEAVE, NULL);
	item(room, "Set topic...", M_TOPIC, NULL);
	item(room, "Pin last message", M_PIN, NULL);
	item(room, "Unpin", M_UNPIN, NULL);
	item(room, "Send file...", M_SENDFILE, NULL);
	item(room, "Open in own window", M_DETACH, "o");
	WMMenuAddSubmenu(menu, "Room", room);
	item(stat, "Online", M_ONLINE, NULL);
	item(stat, "Away", M_AWAY, NULL);
	WMMenuAddSubmenu(menu, "Status", stat);
	item(menu, "Wire inspector", M_WIRE, NULL);
	item(menu, "Hide", M_HIDE, "h");
	item(menu, "Quit", M_QUIT, "q");
	WMAppSetMainMenu(appctx, menu);
	WMRealizeMenus(appctx);
}

/* ------------------------------------------------------------ event plumbing */

static void eventHook(XEvent *ev)
{
	if (appctx)
		WMProcessEvent(appctx, ev);
	if (ev->type == Expose && ev->xexpose.window == iconWin && ev->xexpose.count == 0)
		drawIcon();
}

/* focus tracking for unread counts; WINGs delivers the main window's own events here */
static void focusHandler(XEvent *ev, void *d)
{
	(void)d;
	if ((ev->type != FocusIn && ev->type != FocusOut) || ev->xfocus.detail == NotifyInferior
	    || ev->xfocus.mode != NotifyNormal)
		return;
	winFocused = ev->type == FocusIn;
	if (winFocused) {
		refocus = 1;
		setUrgent(0);
		if (cur && cur->unread) {
			cur->unread = 0;
			refreshLists();
			drawIcon();
		}
	}
}

static void closeMain(WMWidget *w, void *d)
{
	(void)w; (void)d;
	if (appctx)
		WMHideApplication(appctx);	/* closing hides; the app icon keeps counting */
	else
		quit();
}

/* network pump: libmosquitto runs inside the WINGs event loop, no threads */
static void tick(void *d)
{
	(void)d;
	static time_t lastSec;
	if (gotSignal)
		quit();
	if (refocus) {
		refocus = 0;
		WMSetFocusToWidget(input);
	}
	if (refocusDet) {
		WMSetFocusToWidget(refocusDet->in);
		refocusDet = NULL;
	}
	if (hideSoon && !--hideSoon && appctx)
		WMHideApplication(appctx);	/* "start hidden": the window was mapped once so the app icon exists */
	static int crawl;
	if (++crawl % 3 == 0 && prefTicker && *lastLine && totalUnread()) {
		tickOff += 2;
		drawIcon();
	}
	if (pendingCmd >= 0) {
		int c = pendingCmd;
		pendingCmd = -1;
		runMenu(c);
	}
	if (mosq) {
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
			if (mosquitto_reconnect(mosq)) {
				connState = 0;
				if (backoff < 30)
					backoff *= 2;
			}
			nextRetry = time(NULL) + backoff;
			updateStatus();
			drawIcon();
		}
	}
	static int beat;
	if (wireShown && wireDirty && ++beat % 5 == 0)
		renderWire();
	time_t now = time(NULL);
	if (now != lastSec) {
		lastSec = now;
		for (int k = 0; k < nconvs; k++) {	/* count burning messages down wherever they show */
			Conv *c = convs[k];
			int burning = 0;
			if (c != cur && !(c->det && c->det->shown))
				continue;
			for (int i = 0; i < c->n; i++)
				burning |= c->m[i].burnAt != 0 && c->m[i].burnAt >= now - 1;
			if (burning)
				redraw(c);
		}
		if (cur && cur->typingUntil > now) {
			char b[80];
			snprintf(b, sizeof b, "%s is typing...", cur->typing);
			WMSetLabelText(lblTyping, b);
		} else
			WMSetLabelText(lblTyping, "");
	}
}

static void onSignal(int sig)
{
	(void)sig;
	gotSignal = 1;
}

static WMColor *rgb(int r, int g, int b)
{
	return WMCreateRGBColor(scr, (unsigned short)(r * 257), (unsigned short)(g * 257), (unsigned short)(b * 257), True);
}

static WMLabel *label(WMWidget *p, WMFont *f, WMColor *c)
{
	WMLabel *l = WMCreateLabel(p);
	WMSetLabelFont(l, f);
	WMSetLabelTextColor(l, c);
	return l;
}

int main(int argc, char **argv)
{
	WMInitializeApplication(APPNAME, &argc, argv);
	dpy = XOpenDisplay(NULL);
	if (!dpy) {
		fprintf(stderr, "wmqtt: cannot open display\n");
		return 1;
	}
	scr = WMCreateScreen(dpy, DefaultScreen(dpy));
	mosquitto_lib_init();

	fNorm = WMSystemFontOfSize(scr, 12);
	fBold = WMBoldSystemFontOfSize(scr, 12);
	fSmall = WMSystemFontOfSize(scr, 10);
	fBig = WMBoldSystemFontOfSize(scr, 22);
	fMono = WMCreateFont(scr, "monospace:pixelsize=11");
	if (!fMono)
		fMono = fSmall;
	cBlack = rgb(0, 0, 0);
	cGray = rgb(105, 105, 110);
	cMine = rgb(30, 70, 150);
	cSys = rgb(90, 90, 120);
	cBurn = rgb(170, 60, 20);
	cIn = rgb(20, 105, 60);
	cOut = rgb(30, 70, 150);
	int nc[6][3] = { {150, 40, 60}, {20, 110, 100}, {120, 80, 10}, {100, 50, 140}, {40, 110, 40}, {160, 70, 20} };
	for (int i = 0; i < 6; i++)
		cNickCol[i] = rgb(nc[i][0], nc[i][1], nc[i][2]);
	icBg = rgb(32, 36, 48);
	icHi = rgb(120, 126, 140);
	icLo = rgb(8, 10, 16);
	icText = rgb(230, 232, 238);
	icDim = rgb(150, 156, 172);
	icGreen = rgb(70, 210, 110);
	icAmber = rgb(250, 180, 50);
	icRed = rgb(220, 70, 60);

	identityLoad();
	loadDefaults();
	snprintf(base, sizeof base, "wmqtt/%s", cfgSpace);
	if (!nconvs)
		roomConv("general")->joined = 1;
	cur = convs[0];

	/* main window */
	win = WMCreateWindow(scr, "wmqtt");
	WMSetWindowTitle(win, "WMQtt");
	WMSetWindowMiniwindowTitle(win, "WMQtt");
	WMResizeWidget(win, 760, 480);
	WMSetWindowMinSize(win, 560, 320);
	WMSetWindowCloseAction(win, closeMain, NULL);
	lblRooms = label(win, fBold, cBlack);
	WMSetLabelText(lblRooms, "Rooms and chats");
	lblPeople = label(win, fBold, cBlack);
	WMSetLabelText(lblPeople, "People");
	convList = WMCreateList(win);
	WMSetListAction(convList, selectConv, NULL);
	WMSetListDoubleAction(convList, joinFromList, NULL);
	peopleList = WMCreateList(win);
	WMSetListDoubleAction(peopleList, dmFromList, NULL);
	connBtn = WMCreateCommandButton(win);
	WMSetButtonAction(connBtn, connButton, NULL);
	wireBtn = WMCreateCommandButton(win);
	WMSetButtonText(wireBtn, "Wire");
	WMSetButtonAction(wireBtn, showWire, NULL);
	lblHead = label(win, fBold, cBlack);
	lblPath = label(win, fSmall, cGray);
	lblPin = label(win, fSmall, cBurn);
	lblTyping = label(win, fSmall, cGray);
	lblStatus = label(win, fSmall, cBlack);
	WMSetLabelRelief(lblStatus, WRSunken);
	chat = WMCreateText(win);
	WMSetTextHasVerticalScroller(chat, True);
	WMSetTextEditable(chat, False);
	WMSetTextRelief(chat, WRSunken);
	input = WMCreateTextField(win);
	WMSetTextFieldDelegate(input, &inputDelegate);
	keepPop = WMCreatePopUpButton(win);
	WMAddPopUpButtonItem(keepPop, "Keep");
	WMAddPopUpButtonItem(keepPop, "Burn in 15 s");
	WMAddPopUpButtonItem(keepPop, "Burn in 1 min");
	WMAddPopUpButtonItem(keepPop, "Burn in 10 min");
	WMSetPopUpButtonSelectedItem(keepPop, 0);
	WMSetPopUpButtonAction(keepPop, keepPicked, NULL);
	sendBtn = WMCreateCommandButton(win);
	WMSetButtonText(sendBtn, "Send");
	WMSetButtonAction(sendBtn, sendInput, NULL);
	WMSetViewNotifySizeChanges(WMWidgetView(win), True);
	WMAddNotificationObserver(layout, NULL, WMViewSizeDidChangeNotification, WMWidgetView(win));

	/* wire inspector */
	wireWin = WMCreateWindow(scr, "wire");
	WMSetWindowTitle(wireWin, "WMQtt wire inspector");
	WMResizeWidget(wireWin, 620, 340);
	WMSetWindowCloseAction(wireWin, hideWire, NULL);
	lblCaps = label(wireWin, fSmall, cBlack);
	WMSetLabelText(lblCaps, "Broker capabilities appear here after CONNACK.");
	WMMoveWidget(lblCaps, 6, 4);
	wire = WMCreateText(wireWin);
	WMSetTextHasVerticalScroller(wire, True);
	WMSetTextEditable(wire, False);
	WMSetTextRelief(wire, WRSunken);
	WMMoveWidget(wire, 6, 44);
	wireLayout(NULL, NULL);
	WMSetViewNotifySizeChanges(WMWidgetView(wireWin), True);
	WMAddNotificationObserver(wireLayout, NULL, WMViewSizeDidChangeNotification, WMWidgetView(wireWin));

	/* Window Maker integration */
	RImage *icon = makeIcon();
	WMSetApplicationIconImage(scr, icon);
	iconWin = XCreateSimpleWindow(dpy, DefaultRootWindow(dpy), 0, 0, 64, 64, 0, 0, WMColorPixel(icBg));
	XSelectInput(dpy, iconWin, ExposureMask);
	if (prefLiveIcon)	/* otherwise a plain picture icon */
		WMSetApplicationIconWindow(scr, iconWin);
	WMHookEventHandler(eventHook);

	layout(NULL, NULL);
	WMRealizeWidget(win);
	WMRealizeWidget(wireWin);
	buildMenu();
	WMMapSubwidgets(win);
	WMMapSubwidgets(wireWin);
	WMCreateEventHandler(WMWidgetView(win), FocusChangeMask, focusHandler, NULL);
	WMAppAddWindow(appctx, WMWidgetXID(win));
	WMAppAddWindow(appctx, WMWidgetXID(wireWin));
	acceptDrops(WMWidgetView(chat));	/* drop a file on the chat to send it */
	acceptDrops(WMWidgetView(input));
	WMMapWidget(win);

	refreshLists();
	updateHeader();
	updateStatus();
	renderChat();
	WMSetFocusToWidget(input);
	WMAddPersistentTimerHandler(40, tick, NULL);
	signal(SIGTERM, onSignal);
	signal(SIGINT, onSignal);

	WMUserDefaults *ud = WMGetStandardUserDefaults();
	if (WMGetUDStringForKey(ud, "Host") && !WMGetUDBoolForKey(ud, "Encrypted")) {
		mqttStart();	/* known broker: reconnect and collect what was queued */
		if (prefStartHidden)
			hideSoon = 15;
	} else
		showConnect();	/* first run, or the space passphrase is needed again */
	WMScreenMainLoop(scr);
	return 0;
}
