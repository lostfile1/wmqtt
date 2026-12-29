/*
 * Unit tests for the WMQtt core: fast, no broker, no network.
 *
 * The core is compiled into this program so its internal helpers can be tested
 * directly.  Run with `make check`.  Each check prints only when it fails.
 */
#define main wmqtt_core_has_no_main
#include "../wmqtt-core.c"
#undef main

#include <stdarg.h>

static int passed, failed;

static void check(int ok, const char *what, ...)
{
	if (ok) {
		passed++;
		return;
	}
	va_list ap;
	va_start(ap, what);
	printf("  failed: ");
	vprintf(what, ap);
	printf("\n");
	va_end(ap);
	failed++;
}

static char *readAll(const char *path)
{
	FILE *f = fopen(path, "r");
	if (!f)
		return NULL;
	static char buf[65536];
	size_t n = fread(buf, 1, sizeof buf - 1, f);
	buf[n] = 0;
	fclose(f);
	return buf;
}

static void testStrings(void)
{
	char b[8];
	scopy(b, sizeof b, "abcdefghij");
	check(!strcmp(b, "abcdefg"), "scopy truncates and terminates (got \"%s\")", b);
	char lv[40];
	level(lv, sizeof lv, "Room/With+Wild#Cards", 1);
	check(!strchr(lv, '/') && !strchr(lv, '+') && !strchr(lv, '#'), "level removes topic wildcards and separators (got \"%s\")", lv);
	check(!strcmp(lv, "roomwithwildcards") || islower((unsigned char)lv[0]), "level lowercases when asked (got \"%s\")", lv);

	char n[40];
	scopy(n, sizeof n, "  ev\033[31mil\t ");
	cleanNick(n);
	check(!strchr(n, '\033') && !strchr(n, '\t') && n[0] == 'e' && n[strlen(n) - 1] == 'l', "cleanNick drops control characters and trims (got \"%s\")", n);
	scopy(n, sizeof n, "\xff\xfe" "bad");
	cleanNick(n);
	check(!strcmp(n, "??bad"), "cleanNick replaces invalid UTF-8 (got \"%s\")", n);
	scopy(n, sizeof n, "Zo\xc3\xab");
	cleanNick(n);
	check(!strcmp(n, "Zo\xc3\xab"), "cleanNick keeps valid UTF-8 (got \"%s\")", n);
	scopy(n, sizeof n, " \x01 ");
	cleanNick(n);
	check(!strcmp(n, "guest"), "cleanNick turns an empty name into guest (got \"%s\")", n);
	scopy(n, sizeof n, "x\xc0\xaf");
	cleanNick(n);
	check(!strcmp(n, "x??"), "cleanNick rejects overlong UTF-8 (got \"%s\")", n);

	unsigned char raw[4] = { 0x00, 0x7f, 0x80, 0xff }, back[4];
	char hx[9];
	tohex(hx, raw, 4);
	check(!strcmp(hx, "007f80ff"), "tohex (got %s)", hx);
	check(unhex(back, 4, hx) && !memcmp(back, raw, 4), "unhex reverses tohex");
	check(!unhex(back, 4, "007f80"), "unhex rejects a short string");
	check(!unhex(back, 4, "007f80zz"), "unhex rejects non-hex");
}

static void testCrypto(void)
{
	unsigned char key[32];
	RAND_bytes(key, sizeof key);
	int sl = 0, ol = 0;
	unsigned char *s = seal(key, "aad", "hello world", 11, &sl);
	unsigned char *o = s ? unseal(key, "aad", s, sl, &ol) : NULL;
	check(o && ol == 11 && !memcmp(o, "hello world", 11), "seal then unseal gives the text back");
	free(o);
	check(!unseal(key, "other", s, sl, &ol), "unseal refuses the wrong associated data");
	s[sl - 1] ^= 1;
	check(!unseal(key, "aad", s, sl, &ol), "unseal refuses a changed message");
	free(s);

	check(wq_init(NULL), "wq_init makes an identity");
	char u[20];
	uidOf(myPk, u);
	check(!strcmp(u, myUid), "uidOf(our public key) is our uid");
	const char *f[] = { "wmqtt1", "mid1", "#room", "", "1700000000", "", "", "" };
	char sig[129];
	signHex(sig, f, 8, "payload", 7);
	check(verifyHex(myPk, sig, f, 8, "payload", 7), "a signature verifies");
	check(!verifyHex(myPk, sig, f, 8, "payloaD", 7), "a signature fails for another payload");
	const char *g[] = { "wmqtt1", "mid1", "#other", "", "1700000000", "", "", "" };
	check(!verifyHex(myPk, sig, g, 8, "payload", 7), "a signature fails for another room");
	const char *h[] = { "wmqtt1", "mid1", "#room", "", "1700000001", "", "", "" };
	check(!verifyHex(myPk, sig, h, 8, "payload", 7), "a signature fails for another time");

	RoomKey k;
	memset(&k, 0, sizeof k);
	k.day = 20000;
	RAND_bytes(k.key, 32);
	unsigned char d0[32], d1[32], d1b[32], c1[32], manual[32], in[13 + 32];
	check(dayKey(&k, 20000, d0) && dayKey(&k, 20001, d1), "day keys for today and tomorrow");
	check(memcmp(d0, d1, 32) != 0, "each day has its own key");
	check(dayKey(&k, 20001, d1b) && !memcmp(d1, d1b, 32), "day keys are the same every time");
	check(!dayKey(&k, 19999, d0), "no key for a day before the one we hold (forward secrecy)");
	memcpy(in, "wmqtt-ratchet", 13);
	memcpy(in + 13, k.key, 32);
	SHA256(in, sizeof in, manual);
	check(chainAt(&k, 20001, c1) && !memcmp(c1, manual, 32), "the chain moves forward by one hash a day");
}

static void testHistory(void)
{
	char out[200];
	char *e = histEncode("plain\tline");
	check(!strcmp(e, "plain\tline"), "without a local passphrase history lines stay plain");
	check(histDecode(e, out, sizeof out) && !strcmp(out, "plain\tline"), "plain lines decode as they are");
	free(e);
	storeOn = 1;
	RAND_bytes(storeKey, 32);
	e = histEncode("secret\tline");
	check(e[0] == '~' && !strstr(e, "secret"), "with a local passphrase history lines are sealed");
	check(histDecode(e, out, sizeof out) && !strcmp(out, "secret\tline"), "sealed lines decode with the key");
	e[5] = e[5] == 'a' ? 'b' : 'a';
	check(!histDecode(e, out, sizeof out), "a changed sealed line does not decode");
	free(e);
	storeOn = 0;
}

static void testText(void)
{
	char out[200];
	wq_emojify("hi :smile: there", out, sizeof out);
	check(!strstr(out, ":smile:") && strstr(out, "hi ") && strstr(out, " there"), "a shortcode becomes an emoji (got \"%s\")", out);
	wq_emojify("keep :nosuchcode: as is", out, sizeof out);
	check(!strcmp(out, "keep :nosuchcode: as is"), "an unknown shortcode stays");
	wq_emojify("at 10:30:00 sharp", out, sizeof out);
	check(!strcmp(out, "at 10:30:00 sharp"), "a time is not taken for a shortcode (got \"%s\")", out);
	static const unsigned char png[] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0 };
	check(pictureOk(png, sizeof png), "a PNG passes the picture check");
	check(!pictureOk((const unsigned char *)"not a picture at all", 20), "text fails the picture check");
}

static void testConversations(const char *tmp)
{
	wq_keep_history = 0;
	wq_set_space("unit", NULL);
	Conv *c = wq_room("unittest");
	c->joined = 1;
	Msg *a = addMsg(c, "aaaa", "alice", "say \"hi\"\nand <b>bye</b>", 0, 0, 0, "mid1", 0, "", 1700000000, 0);
	addMsg(c, myUid, myNick, "mine", 1, 0, 0, "mid2", 0, "mid1", 1700000060, 0);
	char path[600];
	snprintf(path, sizeof path, "%s/out.json", tmp);
	check(wq_export(c, path, "json"), "export to JSON");
	char *j = readAll(path);
	check(j && strstr(j, "\"text\":\"say \\\"hi\\\"\\nand <b>bye</b>\""), "JSON export escapes quotes and new lines");
	check(j && strstr(j, "\"reply_to\":\"mid1\""), "JSON export keeps replies");
	snprintf(path, sizeof path, "%s/out.html", tmp);
	check(wq_export(c, path, "html"), "export to HTML");
	j = readAll(path);
	check(j && strstr(j, "&lt;b&gt;bye&lt;/b&gt;") && !strstr(j, "<b>bye"), "HTML export escapes markup");
	snprintf(path, sizeof path, "%s/out.txt", tmp);
	check(wq_export(c, path, "txt"), "export to text");
	j = readAll(path);
	check(j && strstr(j, "alice: say"), "text export has who said what");

	/* seen marks: who has read up to a line */
	memset(&peers[0], 0, sizeof peers[0]);
	scopy(peers[0].uid, sizeof peers[0].uid, "bbbb");
	scopy(peers[0].nick, sizeof peers[0].nick, "bob");
	memset(&peers[1], 0, sizeof peers[1]);
	scopy(peers[1].uid, sizeof peers[1].uid, "cccc");
	scopy(peers[1].nick, sizeof peers[1].nick, "carol");
	npeers = 2;
	c->nseenBy = 0;
	scopy(c->seenBy[c->nseenBy].uid, 20, "bbbb");
	c->seenBy[c->nseenBy++].ts = 1700000100;
	scopy(c->seenBy[c->nseenBy].uid, 20, "cccc");
	c->seenBy[c->nseenBy++].ts = 1699999999;
	scopy(c->seenBy[c->nseenBy].uid, 20, "aaaa");
	c->seenBy[c->nseenBy++].ts = 1700000100;
	char who[200];
	int n = wq_seen_by(c, a, who, sizeof who);
	check(n == 1 && !strcmp(who, "bob"), "seen by: only those who read that far, not the author (got %d \"%s\")", n, who);

	/* the outbox: a line typed while the connection is down waits */
	mosq = mosquitto_new(NULL, true, NULL);
	connState = 1;
	Msg *w = wq_say(c, "typed offline", 0);
	check(w && w->waiting == 1, "a line typed while disconnected is shown as waiting");
	check(wq_waiting() == 1, "and it is in the outbox");
	check(w && *w->mid && !strcmp(outbox[0].mid, w->mid), "with the id it will be sent with");
	for (int i = 0; i < 99; i++)
		wq_say(c, "more", 0), rateTokens = 8;
	check(wq_waiting() == 100, "the outbox holds 100 lines");
	check(wq_say(c, "one too many", 0) == NULL, "and refuses the 101st");
	mosquitto_destroy(mosq);
	mosq = NULL;

	/* key history */
	keyHistAdd("dave", "1111222233334444", "5555666677778888", "seen");
	keyHistAdd("erin", "", "9999000011112222", "verified");
	char hist[2000];
	check(wq_key_history(NULL, hist, sizeof hist) == 2, "key history keeps every change");
	check(wq_key_history("dave", hist, sizeof hist) == 1 && strstr(hist, "11112222 -> 55556666") && strstr(hist, "noticed"),
	      "key history for one name (got \"%s\")", hist);
}

int main(void)
{
	char tmp[] = "/tmp/wmqtt-unit.XXXXXX";
	if (!mkdtemp(tmp))
		return 1;
	setenv("HOME", tmp, 1);
	setenv("WMQTT_TEST_FAST_KDF", "1", 1);
	mosquitto_lib_init();
	testStrings();
	testCrypto();
	testHistory();
	testText();
	testConversations(tmp);
	printf("unit tests: %d passed, %d failed\n", passed, failed);
	char cmd[100];
	snprintf(cmd, sizeof cmd, "rm -rf '%s'", tmp);
	if (system(cmd)) {
	}
	return failed != 0;
}
