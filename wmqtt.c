/*
 * WMQtt - an MQTT 5 chat client for the Window Maker desktop.
 *
 * Toolkit: WINGs (Window Maker's own widget set).  Protocol, crypto and the
 * message model live in wmqtt-core.c, shared with wmqtt-term and wmqtt-say.
 * This file is the user interface and the Window Maker integration: app icon
 * window, application menu, GNUstep defaults, drag and drop, room windows.
 */
#include "wmqtt-core.h"
#include <libintl.h>
#include <locale.h>
#define _(s) gettext(s)
#ifndef LOCALEDIR
#define LOCALEDIR "/usr/local/share/locale"
#endif
#include <WINGs/WINGs.h>
#include <WMaker.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>

#include "wmqtt-media.h"

#define APPNAME "WMQtt"
#define VERSION WQ_VERSION
#define sysLine wq_sys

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
#define DET(c) ((Det *)(c)->ui)

/* settings (kept in ~/GNUstep/Defaults/WMQtt) */
static char cfgHost[128] = "localhost";
static int cfgPort = 1883;
static int cfgTLS;
static char cfgUser[64];
static char cfgPass[128];	/* memory only, never written to disk */
static char cfgCA[256];		/* optional CA file for brokers with a private certificate */

/* ------------------------------------------------------------- UI globals */

static Display *dpy;
static WMScreen *scr;
static WMAppContext *appctx;
static WMWindow *win, *wireWin, *connWin;
static WMLabel *lblRooms, *lblPeople, *lblHead, *lblPath, *lblPin, *lblTyping, *lblSpell, *lblStatus, *lblCaps;
static WMList *convList, *peopleList;
static WMText *chat, *wire;
static WMTextField *input;
static WMPopUpButton *keepPop;
static WMButton *sendBtn, *connBtn, *wireBtn;
static WMTextField *cHost, *cPort, *cUser, *cPass, *cSpace, *cNick, *cPhrase;
static WMButton *cTLS;
static WMPopUpButton *cPreset;

/* servers to pick from: the WMQtt demo, then the lines of /usr/share/wmqtt/servers and
 * ~/GNUstep/Library/WMQtt/servers, each "name|host|port|tls(0 or 1)|space" */
static struct { char name[80], host[128], space[40]; int port, tls; } presets[24];
static int npresets;

static void loadPresets(void)
{
	char paths[3][700], line[400];
	npresets = 0;
	presets[npresets] = (typeof(presets[0])){ "WMQtt demo server (whitenode45.ddns.net)", "whitenode45.ddns.net", "lobby", 1883, 0 };
	npresets++;
	snprintf(paths[0], sizeof paths[0], "%s", SOUNDDIR "/../servers");
	snprintf(paths[1], sizeof paths[1], "/usr/share/wmqtt/servers");
	appDir(paths[2], sizeof paths[2]);
	strncat(paths[2], "/servers", sizeof paths[2] - strlen(paths[2]) - 1);
	for (int k = 0; k < 3; k++) {
		FILE *f = fopen(paths[k], "r");
		while (f && fgets(line, sizeof line, f) && npresets < 24) {
			char *fld[5] = { 0 }, *sv = NULL;
			int n = 0;
			line[strcspn(line, "\r\n")] = 0;
			if (line[0] == '#' || !line[0])
				continue;
			for (char *t = strtok_r(line, "|", &sv); t && n < 5; t = strtok_r(NULL, "|", &sv))
				fld[n++] = t;
			if (n < 3)
				continue;
			int dup = 0;
			for (int i = 0; i < npresets; i++)
				dup |= !strcmp(presets[i].name, fld[0]);
			if (dup)
				continue;
			scopy(presets[npresets].name, sizeof presets[0].name, fld[0]);
			scopy(presets[npresets].host, sizeof presets[0].host, fld[1]);
			presets[npresets].port = atoi(fld[2]) > 0 ? atoi(fld[2]) : 1883;
			presets[npresets].tls = n > 3 && atoi(fld[3]);
			scopy(presets[npresets].space, sizeof presets[0].space, n > 4 ? fld[4] : "lobby");
			npresets++;
		}
		if (f)
			fclose(f);
	}
}

static void presetPicked(WMWidget *w, void *d)
{
	(void)w; (void)d;
	int i = WMGetPopUpButtonSelectedItem(cPreset) - 1;
	if (i < 0 || i >= npresets)
		return;
	char port[12];
	snprintf(port, sizeof port, "%d", presets[i].port);
	WMSetTextFieldText(cHost, presets[i].host);
	WMSetTextFieldText(cPort, port);
	WMSetButtonSelected(cTLS, presets[i].tls);
	WMSetTextFieldText(cSpace, presets[i].space);
}
static WMFont *fNorm, *fBold, *fSmall, *fMono, *fBig, *fItalic;
static WMColor *cBlack, *cGray, *cMine, *cSys, *cBurn, *cIn, *cOut, *cNickCol[6], *cLink, *cCode;
static WMColor *icBg, *icHi, *icLo, *icText, *icDim, *icGreen, *icAmber, *icRed;
static Window iconWin;
static Conv *convRows[160];
static int peerRows[256];
static int winFocused = 1;
static int pendingCmd = -1, refocus, wireShown;
static volatile sig_atomic_t gotSignal;

static void refreshLists(void);
static void renderChat(void);
static void updateHeader(void);
static void updateStatus(void);
static void drawIcon(void);
static void playSound(const char *name, int every);
static void forgetImages(const char *dirPart);
static void wireLayout(void *self, WMNotification *n);
static void redraw(Conv *c);
static int seen(Conv *c);
static int markRead;	/* conversations in view: tell our other computers, at most every 2 s */
static WMLabel *label(WMWidget *p, WMFont *f, WMColor *c);
static void fixSpelling(void);
static void runPanel(volatile int *done);
static int keyWarnPending;	/* a key changed: the timer shows the panel */
static void detClose(WMWidget *w, void *data);

/* preferences (Preferences panel, stored with the other defaults) */
static int prefStartHidden, prefLiveIcon = 1, prefTicker = 1, prefQuiet, prefSpeak;
static char prefSpeakCmd[200] = "zack --voice robot";
static int serverChosen;	/* settings from before, or a server picked since: the first-run guide is done */

static int prefSounds = 1, prefSoundAll, prefNotify, prefImages = 1, prefShowLeft = 1, prefSpell = 1, prefCloseQuits;
static char prefSoundCmd[200];	/* empty: the first of paplay, pw-play, aplay found */
static pid_t speaker;
static char lastLine[160];	/* newest incoming line, scrolled through the app icon */
static int tickOff, hideSoon;
static Det *refocusDet;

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

/* --------------------------------------------------------- talking to the core */

static const int keepSecs[] = { 0, 15, 60, 600 };

static void mqttStart(void)
{
	serverChosen = 1;
	wq_set_space(cfgSpace, cfgPhrase);
	wq_log = on_log;
	wq_start(cfgHost, cfgPort, cfgTLS, cfgCA, cfgUser, cfgPass, 1);
	updateStatus();
	drawIcon();
}

static void mqttStop(int endSession)
{
	wq_stop(endSession);
}

static void afterChange(void)
{
	refreshLists();
	updateHeader();
	renderChat();
	drawIcon();
}

static void joinRoom(const char *name)
{
	wq_join(name);
	afterChange();
}

static void leaveRoom(Conv *c)
{
	wq_leave(c);
	afterChange();
}

static void setTopic(Conv *c, const char *text)
{
	wq_set_topic(c, text);
}

static void setPin(Conv *c, const char *text)
{
	wq_set_pin(c, text);
}

static void sendChat(Conv *c, const char *text)
{
	if (wq_say(c, text, keepSecs[WMGetPopUpButtonSelectedItem(keepPop)]))
		playSound("sent", 1);
}

static void sendFile(Conv *c, const char *path)
{
	wq_send_file(c, path);
}

static void sendTyping(void)
{
	wq_typing(cur);
}

static void setStatus(int st)
{
	wq_presence(st);
}

static void openDM(const char *nick)
{
	wq_open_dm(nick);
	afterChange();
}

static void command(char *line)
{
	wq_command(cur, line);
	afterChange();
}

/* ---- speaking lines aloud through Zack (or any command that takes the text as its last argument) */

static void speak(const char *text)
{
	if (!prefSpeak || !*prefSpeakCmd || !text || !*text)
		return;
	if (speaker > 0 && waitpid(speaker, NULL, WNOHANG) == 0)
		return;		/* still talking: skip rather than pile up */
	char cmd[200], *argv[24], *save = NULL;
	int n = 0;
	scopy(cmd, sizeof cmd, prefSpeakCmd);
	for (char *w = strtok_r(cmd, " ", &save); w && n < 22; w = strtok_r(NULL, " ", &save))
		argv[n++] = w;
	if (!n)
		return;
	char line[300];
	scopy(line, sizeof line, text);
	argv[n++] = line;	/* one argument, never through a shell */
	argv[n] = NULL;
	pid_t pid = fork();
	if (pid == 0) {
		int devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			dup2(devnull, 0);
			dup2(devnull, 1);
			dup2(devnull, 2);
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	speaker = pid;
}

/* ---- running a helper program quietly: never through a shell, output thrown away */

static pid_t runQuiet(char **argv)
{
	pid_t pid = fork();
	if (pid == 0) {
		int devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			dup2(devnull, 0);
			dup2(devnull, 1);
			dup2(devnull, 2);
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	return pid;
}

static int inPath(const char *prog)
{
	char path[2048], *save = NULL, f[600];
	scopy(path, sizeof path, getenv("PATH") ? getenv("PATH") : "/usr/bin:/bin");
	for (char *d = strtok_r(path, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
		snprintf(f, sizeof f, "%s/%s", d, prog);
		if (!access(f, X_OK))
			return 1;
	}
	return 0;
}

/* ---- sound effects: sounds/<name>.wav, played with paplay, pw-play or aplay.
 * A user's own ~/GNUstep/Library/WMQtt/sounds/<name>.wav replaces a built-in one. */

#ifndef SOUNDDIR
#define SOUNDDIR "/usr/local/share/wmqtt/sounds"
#endif

static char soundPlayer[200];

static void findPlayer(void)
{
	static const char *players[] = { "paplay", "pw-play", "aplay -q" };
	soundPlayer[0] = 0;
	for (size_t i = 0; i < sizeof players / sizeof players[0]; i++) {
		char prog[40];
		snprintf(prog, sizeof prog, "%s", players[i]);
		prog[strcspn(prog, " ")] = 0;
		if (inPath(prog)) {
			scopy(soundPlayer, sizeof soundPlayer, players[i]);
			return;
		}
	}
}

static int soundFile(const char *name, char *out, size_t n)
{
	char dirs[4][600];
	int nd = 0;
	if (getenv("WMQTT_SOUNDS"))
		scopy(dirs[nd++], sizeof dirs[0], getenv("WMQTT_SOUNDS"));
	appDir(dirs[nd], sizeof dirs[0]);
	strncat(dirs[nd++], "/sounds", sizeof dirs[0] - strlen(dirs[0]) - 1);
	char exe[512];
	ssize_t len = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (len > 0) {	/* run from the source folder */
		exe[len] = 0;
		char *sl = strrchr(exe, '/');
		if (sl)
			*sl = 0;
		snprintf(dirs[nd++], sizeof dirs[0], "%s/sounds", exe);
	}
	scopy(dirs[nd++], sizeof dirs[0], SOUNDDIR);
	for (int i = 0; i < nd; i++) {
		snprintf(out, n, "%s/%s.wav", dirs[i], name);
		if (!access(out, R_OK))
			return 1;
	}
	return 0;
}

/* plays one effect; "every" sounds only when the user wants sounds for everything */
static void playSound(const char *name, int every)
{
	static struct timeval last;
	struct timeval now;
	char file[700], cmd[200], *argv[24], *save = NULL;
	int n = 0;
	if (!prefSounds || (every && !prefSoundAll))
		return;
	gettimeofday(&now, NULL);
	if ((now.tv_sec - last.tv_sec) * 1000 + (now.tv_usec - last.tv_usec) / 1000 < 150)
		return;		/* a burst of messages makes one sound, not a racket */
	last = now;
	if (!soundFile(name, file, sizeof file))
		return;
	scopy(cmd, sizeof cmd, *prefSoundCmd ? prefSoundCmd : soundPlayer);
	for (char *w = strtok_r(cmd, " ", &save); w && n < 22; w = strtok_r(NULL, " ", &save))
		argv[n++] = w;
	if (!n)
		return;
	argv[n++] = file;
	argv[n] = NULL;
	runQuiet(argv);
}

/* ---- desktop notifications through notify-send (libnotify), when switched on */

static void notify(const char *title, const char *body)
{
	if (!prefNotify || !inPath("notify-send"))
		return;
	char t[120], b[400], icon[600];
	scopy(t, sizeof t, title);
	scopy(b, sizeof b, body);
	char *argv[] = { "notify-send", "-a", "WMQtt", "-i", icon, "--", t, b, NULL };
	snprintf(icon, sizeof icon, "%s", "/usr/share/pixmaps/wmqtt.xpm");
	if (access(icon, R_OK))
		snprintf(icon, sizeof icon, "%s", "/usr/local/share/pixmaps/wmqtt.xpm");
	if (access(icon, R_OK))
		scopy(icon, sizeof icon, "dialog-information");
	runQuiet(argv);
}

/* ---- hooks: the core tells us what changed */

static void hookMsg(Conv *c, Msg *m, int live)
{
	if (live && !m->mine && !m->sys) {
		int named = strcasestr(m->text, myNick) != NULL, isFile = m->file || m->parts;
		snprintf(lastLine, sizeof lastLine, "%s: %s", m->nick, m->text);
		tickOff = 0;
		if (!isFile)	/* a file makes its own sound once it has all arrived */
			playSound(named ? "mention" : !c->isRoom ? "direct" : "message", c->isRoom && !named);
		if (!seen(c) && !isFile && (!c->isRoom || named || !prefQuiet)) {
			char title[120];
			snprintf(title, sizeof title, "%s%s%s", m->nick, c->isRoom ? " in #" : "", c->isRoom ? c->name : "");
			notify(title, m->text);
		}
		if (seen(c))
			markRead = 1;
		if (!seen(c)) {
			c->unread++;
			/* urgency hint: always, or only for direct messages and lines naming us */
			if (!prefQuiet || !c->isRoom || strcasestr(m->text, myNick))
				setUrgent(1);
			refreshLists();
			drawIcon();
		}
		if (!c->isRoom || strcasestr(m->text, myNick)) {
			char say[300];
			snprintf(say, sizeof say, "%s says %s", m->nick, m->text);
			speak(say);
		}
	}
	redraw(c);
}

static void hookChanged(Conv *c)
{
	redraw(c);
}

static int dirShown;
static void dirFill(void);

static void hookLists(void)
{
	if (dirShown)
		dirFill();
	refreshLists();
	updateHeader();
	drawIcon();
}

static void hookStatus(void)
{
	updateStatus();
	drawIcon();
}

static void hookConnected(int resumed, const char *caps)
{
	(void)resumed;
	WMSetLabelText(lblCaps, caps);
}

static void hookJoined(Peer *p)
{
	char say[80];
	snprintf(say, sizeof say, "%s is online", p->nick);
	playSound("online", 1);
	speak(say);
}

static void hookLeft(Peer *p)
{
	(void)p;
	playSound("offline", 1);
}

static void hookEvent(Conv *c, const char *what)
{
	if (!strcmp(what, "file")) {
		playSound("file", 0);
		Msg *m = c && c->n ? &c->m[c->n - 1] : NULL;
		if (c && !seen(c) && m)
			notify("File received", m->text);
	} else if (!strcmp(what, "warning")) {
		playSound("warning", 0);
		notify("WMQtt warning", "Someone is using a known name with a different key.");
		keyWarnPending = 1;
	} else if (!strcmp(what, "key"))
		playSound("direct", 0);
	else if (!strcmp(what, "report")) {	/* moderators */
		playSound("warning", 0);
		Msg *m = c && c->n ? &c->m[c->n - 1] : NULL;
		notify("WMQtt report", m ? m->text : "Someone reported a message.");
	} else if (!strcmp(what, "avatar") || !strcmp(what, "sticker")) {
		forgetImages(!strcmp(what, "avatar") ? "/avatars/" : "/stickers/");
		renderChat();
	}
}

/* ----------------------------------------------------------------------- UI */

static WMText *putTarget;

/* ---- pictures people send, shown in the conversation (scaled to fit, cached) */

static struct { char path[700]; int w, h; WMPixmap *px; } imgs[400];
static int nimgs;

/* a picture changed on disk (a new avatar or sticker): load it again next time */
static void forgetImages(const char *dirPart)
{
	for (int i = 0; i < nimgs; i++)
		if (strstr(imgs[i].path, dirPart)) {
			imgs[i] = imgs[--nimgs];	/* the pixmap may still be in a text; it is small and left alone */
			i--;
		}
}

static int isImage(const char *path)
{
	static const char *ext[] = { ".png", ".jpg", ".jpeg", ".gif", ".xpm", ".tif", ".tiff", ".ppm", ".pgm", ".webp" };
	const char *dot = strrchr(path, '.');
	for (size_t i = 0; dot && i < sizeof ext / sizeof ext[0]; i++)
		if (!strcasecmp(dot, ext[i]))
			return 1;
	return 0;
}

static WMPixmap *imageSized(const char *path, int maxw, int maxh)
{
	for (int i = 0; i < nimgs; i++)
		if (!strcmp(imgs[i].path, path) && imgs[i].w == maxw && imgs[i].h == maxh)
			return imgs[i].px;
	if (nimgs == 400)
		return NULL;
	struct stat st;
	WMPixmap *px = NULL;
	if (!stat(path, &st) && S_ISREG(st.st_mode) && st.st_size < 30 * 1024 * 1024) {
		RImage *im = RLoadImage(WMScreenRContext(scr), path, 0);
		if (im && (im->width > maxw || im->height > maxh)) {
			double k = (double)maxw / im->width < (double)maxh / im->height ? (double)maxw / im->width : (double)maxh / im->height;
			RImage *sm = RSmoothScaleImage(im, (unsigned)(im->width * k) ? (unsigned)(im->width * k) : 1,
						       (unsigned)(im->height * k) ? (unsigned)(im->height * k) : 1);
			RReleaseImage(im);
			im = sm;
		}
		if (im) {
			px = WMCreatePixmapFromRImage(scr, im, 128);
			RReleaseImage(im);
		}
	}
	scopy(imgs[nimgs].path, sizeof imgs[0].path, path);
	imgs[nimgs].w = maxw;
	imgs[nimgs].h = maxh;
	imgs[nimgs++].px = px;
	return px;
}

static WMPixmap *imageFor(const char *path)
{
	return imageSized(path, 360, 260);
}

static void putPixmap(WMPixmap *px, const char *what, int newLine)
{
	void *tb = WMCreateTextBlockWithPixmap(putTarget, WMRetainPixmap(px), what, cBlack, newLine, 0);
	WMAppendTextBlock(putTarget, tb);
}

static void put(WMFont *f, WMColor *c, const char *s)
{
	WMSetTextDefaultFont(putTarget, f);
	WMSetTextDefaultColor(putTarget, c);
	WMAppendTextStream(putTarget, s);
}

static void putN(WMFont *f, WMColor *c, const char *s, size_t n, int underline)
{
	if (!n)
		return;
	char *tmp = strndup(s, n);
	if (!underline)
		put(f, c, tmp);
	else {	/* links: a block of their own, so they can be underlined */
		void *tb = WMCreateTextBlockWithText(putTarget, tmp, f, c, 0, (unsigned short)(n > 60000 ? 60000 : n));
		WMSetTextBlockProperties(putTarget, tb, 0, 0, 1, 0, NULL);
		WMAppendTextBlock(putTarget, tb);
	}
	free(tmp);
}

static int isLinkStart(const char *p)
{
	return !strncmp(p, "http://", 7) || !strncmp(p, "https://", 8);
}

static size_t linkLen(const char *p)
{
	size_t n = strcspn(p, " \t\n<>\"");
	while (n > 8 && strchr(".,;:!?)'", p[n - 1]))	/* trailing punctuation is not part of it */
		n--;
	return n;
}

static int wordEdge(const char *s, const char *p)
{
	return p == s || strchr(" \t\n(['\"", p[-1]) != NULL;
}

/* *bold*  _italic_  `code`  and links, in a message's text */
static const char *richRoom;	/* the room whose stickers :name: can show */

static void putRich(const char *s, WMColor *col)
{
	const char *p = s, *run = s;
	while (*p) {
		const char *end = NULL;
		WMFont *f = NULL;
		WMColor *c = col;
		int link = 0;
		if (*p == ':' && richRoom && prefImages) {	/* a sticker? */
			const char *q = strchr(p + 1, ':');
			char nm[40];
			if (q && q - p - 1 > 0 && q - p - 1 < 32) {
				snprintf(nm, sizeof nm, "%.*s", (int)(q - p - 1), p + 1);
				const char *sp = strspn(nm, "abcdefghijklmnopqrstuvwxyz0123456789-_") == strlen(nm) ? wq_sticker_path(richRoom, nm) : NULL;
				WMPixmap *px = sp ? imageSized(sp, 48, 48) : NULL;
				if (px) {
					putN(fNorm, col, run, (size_t)(p - run), 0);
					putPixmap(px, nm, 0);
					p = q + 1;
					run = p;
					continue;
				}
			}
		}
		if (isLinkStart(p) && wordEdge(s, p)) {
			end = p + linkLen(p);
			f = fNorm;
			c = cLink;
			link = 1;
		} else if (*p == '`' && (end = strchr(p + 1, '`')) && end > p + 1) {
			f = fMono;
			c = cCode;
		} else if ((*p == '*' || *p == '_') && wordEdge(s, p) && p[1] && p[1] != ' ' && p[1] != *p) {
			const char *q = strchr(p + 1, *p);
			if (q && q[-1] != ' ' && (!q[1] || strchr(" \t\n.,;:!?)'\"", q[1]))) {
				end = q;
				f = *p == '*' ? fBold : fItalic;
			}
		}
		if (!f) {
			p++;
			continue;
		}
		putN(fNorm, col, run, (size_t)(p - run), 0);
		if (link)
			putN(f, c, p, (size_t)(end - p), 1);
		else
			putN(f, c, p + 1, (size_t)(end - p - 1), 0);
		p = link ? end : end + 1;
		run = p;
	}
	putN(fNorm, col, run, strlen(run), 0);
}

/* the newest link in a conversation, for Message > Open last link */
static int lastLink(Conv *c, char *out, size_t n)
{
	for (int i = c ? c->n - 1 : -1; i >= 0; i--) {
		const char *t = c->m[i].text;
		const char *found = NULL;
		for (const char *p = t; p && *p; p++)
			if (isLinkStart(p) && wordEdge(t, p))
				found = p;
		if (found && !c->m[i].deleted) {
			snprintf(out, n, "%.*s", (int)linkLen(found), found);
			return 1;
		}
	}
	return 0;
}

/* draw one conversation into a text view: the main one or a room's own window */
static void renderConv(Conv *cv, WMText *t)
{
	putTarget = t;
	richRoom = cv && cv->isRoom ? cv->name : NULL;
	char buf[160];
	WMFreezeText(t);
	WMClearText(t);
	if (cv && cv->isRoom && !cv->joined)
		put(fNorm, cGray, "You have not joined this room. Double-click it in the list to join.");
	else if (cv && cv->denied)
		put(fNorm, cBurn, "This room is private and you are not a member.");
	else if (cv && cv->isRoom && cv->lockEpoch > cv->keyEpoch)
		put(fNorm, cBurn, cv->keyEpoch ? "The key of this locked room was changed and you were not given the new one."
		    : "This room is locked. Someone who has its key can invite you.");
	time_t now = time(NULL);
	int lines = cv && ((cv->isRoom && !cv->joined) || cv->denied || (cv->isRoom && cv->lockEpoch > cv->keyEpoch));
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
			const char *av = prefImages ? wq_avatar_path(m->mine ? myUid : m->uid) : NULL;
			WMPixmap *apx = av ? imageSized(av, 18, 18) : NULL;	/* their picture, small, before the name */
			if (apx) {
				putPixmap(apx, "picture", 0);
				put(fSmall, cGray, " ");
			}
			snprintf(buf, sizeof buf, "%s  ", m->nick);
			put(fBold, m->mine ? cMine : cNickCol[h % 6], buf);
			if (m->trust)
				put(fSmall, cBurn, m->trust == TRUST_UNSIGNED ? "[not signed]  " : m->trust == TRUST_CLASH
				    ? (wq_name_owner(m->nick) ? "[name registered to someone else]  " : "[name belongs to another key]  ")
				    : "[clock far ahead]  ");
			if (*m->ref) {	/* a reply: show what it answers */
				Msg *r = wq_msg(cv, m->ref);
				char q[120];
				if (r && !r->deleted)	/* a poll is quoted by its question */
					snprintf(q, sizeof q, "\xe2\x86\xaa %s: %s%.*s%s  ", r->nick, r->poll ? "poll: " : "",
						 (int)(r->poll ? strcspn(r->text, "|") : 50), r->text, !r->poll && strlen(r->text) > 50 ? "..." : "");
				else
					snprintf(q, sizeof q, "\xe2\x86\xaa %s  ", r ? "a deleted message" : "an earlier message");
				put(fSmall, cGray, q);
			}
			if (m->deleted == 2) {
				snprintf(buf, sizeof buf, "[removed by moderator %s]", m->deletedBy);
				put(fSmall, cBurn, buf);
			} else if (m->deleted)
				put(fSmall, cGray, "[message deleted]");
			else if (m->poll) {	/* question, then each option with its votes */
				char q[1500], *sv = NULL;
				scopy(q, sizeof q, m->text);
				char *part = strtok_r(q, "|", &sv);
				put(fBold, cBlack, "Poll: ");
				putRich(part ? part : "", cBlack);
				int total = m->nvotes, mineVote = 0;
				for (int v = 0; v < m->nvotes; v++)
					if (!strcmp(m->votes[v].uid, myUid))
						mineVote = m->votes[v].choice;
				for (int o = 1; o <= m->poll && (part = strtok_r(NULL, "|", &sv)); o++) {
					while (*part == ' ')
						part++;
					int cnt = 0;
					char who[300] = "";
					for (int v = 0; v < m->nvotes; v++)
						if (m->votes[v].choice == o) {
							cnt++;
							snprintf(who + strlen(who), sizeof who - strlen(who), "%s%s", *who ? ", " : "", m->votes[v].nick);
						}
					char bar[64] = "";
					for (int b = 0; b < (total ? cnt * 12 / total : 0); b++)
						strcat(bar, "\xe2\x96\x88");
					snprintf(buf, sizeof buf, "\n        %s%d) ", o == mineVote ? "\xe2\x9c\x93 " : "   ", o);
					put(fNorm, cGray, buf);
					put(o == mineVote ? fBold : fNorm, cBlack, part);
					snprintf(buf, sizeof buf, "  %s %d", bar, cnt);
					put(fSmall, cMine, buf);
					if (*who) {
						snprintf(buf, sizeof buf, "  (%s)", who);
						put(fSmall, cGray, buf);
					}
				}
				put(fSmall, cGray, "\n        Message > Vote, or /vote number");
			} else if (m->file && wm_is_voice(m->file)) {	/* a voice note */
				const char *sz = strchr(m->text, '(');
				snprintf(buf, sizeof buf, "\xe2\x96\xb6 voice note %.*s", sz ? (int)strcspn(sz, ")") + 1 : 0, sz ? sz : "");
				put(fBold, cMine, buf);
				put(fSmall, cGray, "   Message > Play last voice note");
			} else if (m->file && strstr(m->text, ", saved as /")) {	/* the folder is long: show it small */
				char *cut = strstr(m->text, ", saved as /"), *slash = strrchr(m->file, '/');
				char head[400];
				snprintf(head, sizeof head, "%.*s", (int)(cut - m->text), m->text);
				put(fNorm, cBlack, head);
				snprintf(buf, sizeof buf, "   in %.*s", slash ? (int)(slash - m->file) : 0, m->file);
				put(fSmall, cGray, buf);
			} else
				putRich(m->text, cBlack);
			if (m->parts) {	/* a big file on its way */
				snprintf(buf, sizeof buf, "   %s %d%%", m->mine ? "sending" : "receiving", m->partsGot * 100 / m->parts);
				put(fSmall, cGray, buf);
			}
			WMPixmap *px = prefImages && m->file && !m->deleted && !m->parts && isImage(m->file) ? imageFor(m->file) : NULL;
			if (px) {
				void *tb = WMCreateTextBlockWithPixmap(t, WMRetainPixmap(px), m->file, cBlack, 1, 0);
				WMAppendTextBlock(t, tb);
			}
			if (m->edited && !m->deleted)
				put(fSmall, cGray, "  (edited)");
			int nrep = *m->mid ? wq_replies(cv, m->mid) : 0;
			if (nrep && !*m->ref) {	/* the start of a thread */
				snprintf(buf, sizeof buf, "   [%d %s: Message > Show thread]", nrep, nrep == 1 ? "reply" : "replies");
				put(fSmall, cMine, buf);
			}
			if (m->nreact) {	/* reactions, grouped: [+1 alice, bob  ok carol] */
				char rb[300] = "   [";
				for (int a = 0; a < m->nreact; a++) {
					int first = 1;
					for (int b = 0; b < a; b++)
						first &= strcmp(m->react[b].what, m->react[a].what) != 0;
					if (!first)
						continue;
					snprintf(rb + strlen(rb), sizeof rb - strlen(rb), "%s%s ", a ? "  " : "", m->react[a].what);
					int k = 0;
					for (int b = a; b < m->nreact; b++)
						if (!strcmp(m->react[b].what, m->react[a].what))
							snprintf(rb + strlen(rb), sizeof rb - strlen(rb), "%s%s", k++ ? ", " : "", m->react[b].nick);
				}
				strncat(rb, "]", sizeof rb - strlen(rb) - 1);
				put(fSmall, cMine, rb);
			}
			if (m->burnAt) {
				snprintf(buf, sizeof buf, "   burns in %lds", (long)(m->burnAt - now));
				put(fSmall, cBurn, buf);
			}
			if (m->mine && m->waiting) {
				snprintf(buf, sizeof buf, "%s", _("   waiting: goes out when the connection is back"));
				put(fSmall, cGray, buf);
			} else if (m->mine) {
				if (m->acked < 0 && m->refusedWhy == MQTT_RC_NOT_AUTHORIZED)
					snprintf(buf, sizeof buf, "   not allowed here (read-only room)");
				else if (m->acked < 0)
					snprintf(buf, sizeof buf, "   refused by broker");
				else if (!m->acked)
					snprintf(buf, sizeof buf, "   sending");
				else if (m->nrecv)
					snprintf(buf, sizeof buf, "   delivered to %d", m->nrecv);
				else
					snprintf(buf, sizeof buf, "   sent");
				put(fSmall, m->acked < 0 ? cBurn : cGray, buf);
			}
			if (cv->isRoom && !m->sys) {	/* under the newest line: who has read this far */
				int last = 1;
				for (int k = i + 1; k < cv->n && last; k++)
					last = cv->m[k].sys;
				char who[200];
				if (last && wq_seen_by(cv, m, who, sizeof who)) {
					snprintf(buf, sizeof buf, _("   seen by %s"), who);
					put(fSmall, cGray, buf);
				}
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
	return (c == cur && winFocused) || (DET(c) && DET(c)->shown && DET(c)->focused);
}

static void threadRedraw(Conv *c);

static void redraw(Conv *c)
{
	if (c == cur)
		renderChat();
	threadRedraw(c);
	if (DET(c) && DET(c)->shown) {
		detHeader(DET(c));
		renderConv(c, DET(c)->text);
		if (DET(c)->focused)
			refocusDet = DET(c);
	}
}


static void updateHeader(void)
{
	char a[400], b[300];
	for (int i = 0; i < nconvs; i++)
		if (DET(convs[i]) && DET(convs[i])->shown)
			detHeader(DET(convs[i]));
	if (!cur) {
		WMSetLabelText(lblHead, _("No conversation"));
		WMSetLabelText(lblPath, "");
		WMSetLabelText(lblPin, "");
		return;
	}
	if (cur->isRoom) {
		snprintf(a, sizeof a, "#%s%s%s", cur->name, *cur->topic ? "  -  " : "", cur->topic);
		snprintf(b, sizeof b, _("%s/room/%s/msg   QoS 1, at least once, %s"), base, cur->name,
			 haveSpaceKey ? _("encrypted with the space passphrase") : _("signed, not encrypted"));
	} else {
		Peer *p = wq_peer(cur->key + 1);
		snprintf(a, sizeof a, "%s  (%s)%s%s", cur->name,
			 !p || p->status == ST_OFF ? _("offline, messages wait at the broker") : p->status == ST_AWAY ? _("away") : _("online"),
			 p && *p->note ? "  -  " : "", p ? p->note : "");
		snprintf(b, sizeof b, _("%s/user/%s/dm   QoS 2, exactly once, end-to-end encrypted"), base, cur->key + 1);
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
	const char *st = connState == 2 ? (wq_no_access() ? _("Connected, but not allowed to chat") : _("Connected")) :
		connState == 1 ? _("Connecting") : wantConn ? _("Offline") : _("Not connected");
	if (mosq || wantConn)
		snprintf(s, sizeof s, _(" %s  %s:%d%s  space %s  as %s%s%s%s"), st, cfgHost, cfgPort, cfgTLS ? " (TLS)" : "",
			 cfgSpace, myNick, myStatus == ST_AWAY ? _(" (away)") : "", *statusExtra ? "  -  " : "", statusExtra);
	else
		snprintf(s, sizeof s, _(" Not connected%s%s"), *statusExtra ? "  -  " : "", statusExtra);
	WMSetLabelText(lblStatus, s);
	WMSetButtonText(connBtn, mosq ? _("Disconnect") : _("Connect..."));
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
			if (kind != pass || row >= 160 || (kind == 1 && !prefShowLeft && c != cur))
				continue;
			if (kind == 1)
				snprintf(buf, sizeof buf, "#%s  (not joined)", c->name);
			else if (c->denied)
				snprintf(buf, sizeof buf, "#%s  (private)", c->name);
			else
				snprintf(buf, sizeof buf, "%s%s%s", c->isRoom ? "#" : "@", c->name,
					 c->lockEpoch ? c->lockEpoch > c->keyEpoch ? "  (locked, no key)" : "  (locked)" : "");
			if (c->unread && kind != 1 && !c->denied)
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "  (%d)", c->unread);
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
			snprintf(buf, sizeof buf, "%s %s%s%s%s%s", st == ST_ON ? "\xe2\x97\x8f" : st == ST_AWAY ? "\xe2\x97\x90" : "\xe2\x97\x8b", peers[i].nick,
				 peers[i].clash ? "  [other key]" : peers[i].verified ? "  \xe2\x9c\x93" : "",
				 *peers[i].account ? "  \xc2\xae" : "",	/* the broker vouches for the name */
				 *peers[i].note ? "  - " : "", peers[i].note);
			if (peers[i].ignored || peers[i].flooding)
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "  (%s)", peers[i].ignored ? "ignored" : "hidden: flooding");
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
	markRead = 1;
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
	WMResizeWidget(lblTyping, rw / 3, 16);
	WMMoveWidget(lblSpell, x + rw / 3, bottom);
	WMResizeWidget(lblSpell, rw - rw / 3, 16);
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
	prefSpeak = WMGetUDBoolForKey(ud, "SpeakLines");
	if ((s = WMGetUDStringForKey(ud, "SpeakCommand")))
		scopy(prefSpeakCmd, sizeof prefSpeakCmd, s);
	if (WMGetUDObjectForKey(ud, "LiveIcon"))
		prefLiveIcon = WMGetUDBoolForKey(ud, "LiveIcon");
	if (WMGetUDObjectForKey(ud, "IconTicker"))
		prefTicker = WMGetUDBoolForKey(ud, "IconTicker");
	if (WMGetUDObjectForKey(ud, "Sounds"))
		prefSounds = WMGetUDBoolForKey(ud, "Sounds");
	prefSoundAll = WMGetUDBoolForKey(ud, "SoundsForEverything");
	if ((s = WMGetUDStringForKey(ud, "SoundCommand")))
		scopy(prefSoundCmd, sizeof prefSoundCmd, s);
	prefNotify = WMGetUDBoolForKey(ud, "Notifications");
	if ((s = WMGetUDStringForKey(ud, "StatusText")))
		scopy(myNote, sizeof myNote, s);
	if (WMGetUDObjectForKey(ud, "ShowImages"))
		prefImages = WMGetUDBoolForKey(ud, "ShowImages");
	if (WMGetUDObjectForKey(ud, "ListLeftRooms"))
		prefShowLeft = WMGetUDBoolForKey(ud, "ListLeftRooms");
	if (WMGetUDObjectForKey(ud, "ShareSeen"))
		wq_share_seen = WMGetUDBoolForKey(ud, "ShareSeen");
	if (WMGetUDObjectForKey(ud, "SpellCheck"))
		prefSpell = WMGetUDBoolForKey(ud, "SpellCheck");
	prefCloseQuits = WMGetUDBoolForKey(ud, "CloseQuits");
	if (!*myNick)
		level(myNick, sizeof myNick, getenv("USER") ? getenv("USER") : "guest", 0);
	WMPropList *rooms = WMGetUDObjectForKey(ud, "Rooms");
	if (rooms && WMIsPLArray(rooms))
		for (int i = 0; i < WMGetPropListItemCount(rooms); i++) {
			WMPropList *it = WMGetFromPLArray(rooms, i);
			if (WMIsPLString(it)) {
				Conv *c = wq_room(WMGetFromPLString(it));
				if (c)
					c->joined = 1;
			}
		}
}

static void saveDefaults(void)
{
	WMUserDefaults *ud = WMGetStandardUserDefaults();
	if (serverChosen)	/* never a made-up "localhost" that would skip the guide next time */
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
	WMSetUDBoolForKey(ud, prefSpeak, "SpeakLines");
	WMSetUDStringForKey(ud, prefSpeakCmd, "SpeakCommand");
	WMSetUDBoolForKey(ud, prefLiveIcon, "LiveIcon");
	WMSetUDBoolForKey(ud, prefTicker, "IconTicker");
	WMSetUDBoolForKey(ud, prefSounds, "Sounds");
	WMSetUDBoolForKey(ud, prefSoundAll, "SoundsForEverything");
	WMSetUDStringForKey(ud, prefSoundCmd, "SoundCommand");
	WMSetUDBoolForKey(ud, prefNotify, "Notifications");
	WMSetUDStringForKey(ud, myNote, "StatusText");
	WMSetUDBoolForKey(ud, prefImages, "ShowImages");
	WMSetUDBoolForKey(ud, prefShowLeft, "ListLeftRooms");
	WMSetUDBoolForKey(ud, wq_share_seen, "ShareSeen");
	WMSetUDBoolForKey(ud, prefSpell, "SpellCheck");
	WMSetUDBoolForKey(ud, prefCloseQuits, "CloseQuits");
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
	for (int i = 0; i < nconvs; i++)	/* windows of the old space's rooms */
		if (DET(convs[i]) && *space && strcmp(space, cfgSpace))
			detClose(NULL, DET(convs[i]));
	wq_set_space(*space ? space : cfgSpace, cfgPhrase);	/* another space is another set of rooms */
	s = WMGetTextFieldText(cNick);
	if (s && *s)
		wq_set_nick(s);
	WMUnmapWidget(connWin);
	if (!wq_find("#general"))
		wq_room("general")->joined = 1;
	if (!cur)
		cur = wq_find("#general");
	saveDefaults();
	refreshLists();
	updateHeader();
	renderChat();
	mqttStart();
}

static void createAccount(WMWidget *w, void *d)
{
	(void)w; (void)d;
	char host[128], user[64], pass[128], out[220], *s;
	s = WMGetTextFieldText(cHost);
	scopy(host, sizeof host, s && *s ? s : "localhost");
	s = WMGetTextFieldText(cPort);
	int port = s && atoi(s) > 0 ? atoi(s) : 1883;
	scopy(user, sizeof user, WMGetTextFieldText(cUser));
	scopy(pass, sizeof pass, WMGetTextFieldText(cPass));
	if (!*user || strlen(pass) < 8) {
		WMRunAlertPanel(scr, connWin, _("Create account"), _("Choose a user name and a password of at least 8 characters\nin the fields above, then press Create account again."), _("OK"), NULL, NULL);
		return;
	}
	char *invite = WMRunInputPanel(scr, connWin, _("Create account"), _("Invite code, if this broker needs one:"), "", _("Create"), _("Cancel"));
	if (!invite)
		return;
	int ok = wq_signup(host, port, WMGetButtonSelected(cTLS), cfgCA, user, pass, invite, out, sizeof out);
	wfree(invite);
	if (ok)
		WMRunAlertPanel(scr, connWin, _("Account created"), _("Your account exists now. Press Connect to sign in."), _("OK"), NULL, NULL);
	else
		WMRunAlertPanel(scr, connWin, _("Create account"), out, _("OK"), NULL, NULL);
}

static WMTextField *field(WMWindow *p, const char *label, int y, const char *val, int w)
{
	WMLabel *l = WMCreateLabel(p);
	WMSetLabelText(l, gettext(label));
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
		WMSetWindowTitle(connWin, _("Connect to an MQTT broker"));
		WMResizeWidget(connWin, 340, 340);
		WMSetWindowCloseAction(connWin, connCancel, NULL);
		snprintf(port, sizeof port, "%d", cfgPort);
		loadPresets();
		cPreset = WMCreatePopUpButton(connWin);
		WMMoveWidget(cPreset, 14, 10);
		WMResizeWidget(cPreset, 312, 22);
		WMAddPopUpButtonItem(cPreset, _("Choose a server, or fill in below..."));
		for (int i = 0; i < npresets; i++)
			WMAddPopUpButtonItem(cPreset, presets[i].name);
		WMSetPopUpButtonSelectedItem(cPreset, 0);
		WMSetPopUpButtonAction(cPreset, presetPicked, NULL);
		cHost = field(connWin, "Broker host", 42, cfgHost, 220);
		cPort = field(connWin, "Port", 70, port, 70);
		cTLS = WMCreateSwitchButton(connWin);
		WMSetButtonText(cTLS, _("TLS (port 8883)"));
		WMMoveWidget(cTLS, 186, 71);
		WMResizeWidget(cTLS, 140, 20);
		WMSetButtonSelected(cTLS, cfgTLS);
		cUser = field(connWin, "Username", 98, cfgUser, 220);
		cPass = field(connWin, "Password", 126, cfgPass, 220);
		WMSetTextFieldSecure(cPass, True);
		cSpace = field(connWin, "Space", 162, cfgSpace, 220);
		cNick = field(connWin, "Nickname", 190, myNick, 220);
		WMLabel *note = WMCreateLabel(connWin);
		WMSetLabelFont(note, fSmall);
		WMSetLabelTextColor(note, cGray);
		cPhrase = field(connWin, "Passphrase", 218, cfgPhrase, 220);
		WMSetTextFieldSecure(cPhrase, True);
		WMSetLabelText(note, _("A space is a topic prefix: wmqtt/<space>/...\nThe passphrase encrypts its rooms; everyone in the space\nneeds the same one. Leave it empty for no room encryption.\nPassword and passphrase are kept in memory only."));
		WMMoveWidget(note, 16, 244);
		WMResizeWidget(note, 314, 54);
		WMButton *create = WMCreateCommandButton(connWin);
		WMSetButtonText(create, _("Create account..."));
		WMMoveWidget(create, 14, 304);
		WMResizeWidget(create, 126, 26);
		WMSetButtonAction(create, createAccount, NULL);
		WMButton *cancel = WMCreateCommandButton(connWin);
		WMSetButtonText(cancel, _("Cancel"));
		WMMoveWidget(cancel, 150, 304);
		WMResizeWidget(cancel, 84, 26);
		WMSetButtonAction(cancel, connCancel, NULL);
		WMButton *go = WMCreateCommandButton(connWin);
		WMSetButtonText(go, _("Connect"));
		WMMoveWidget(go, 242, 304);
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
		markRead = 1;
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
	Det *d = DET(c);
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
		c->ui = d;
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
		Det *d = DET(convs[i]);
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
static WMButton *pHidden, *pLive, *pTicker, *pQuiet, *pSpeak, *pSounds, *pSoundAll, *pNotify, *pImages, *pShowLeft, *pSeen, *pSpell, *pCloseQuits;
static WMTextField *pSoundCmd;
static WMTextField *pCA, *pSpeakCmd;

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
	prefSpeak = WMGetButtonSelected(pSpeak);
	prefSounds = WMGetButtonSelected(pSounds);
	prefSoundAll = WMGetButtonSelected(pSoundAll);
	prefNotify = WMGetButtonSelected(pNotify);
	prefImages = WMGetButtonSelected(pImages);
	prefShowLeft = WMGetButtonSelected(pShowLeft);
	wq_share_seen = WMGetButtonSelected(pSeen);
	prefSpell = WMGetButtonSelected(pSpell);
	prefCloseQuits = WMGetButtonSelected(pCloseQuits);
	scopy(prefSoundCmd, sizeof prefSoundCmd, WMGetTextFieldText(pSoundCmd));
	scopy(prefSpeakCmd, sizeof prefSpeakCmd, WMGetTextFieldText(pSpeakCmd));
	scopy(cfgCA, sizeof cfgCA, WMGetTextFieldText(pCA));
	saveDefaults();
	WMUnmapWidget(prefWin);
	drawIcon();
	refreshLists();
	renderChat();
	playSound("message", 0);	/* a sample, so the setting can be heard */
}

static WMButton *prefSwitch(const char *text, int y, int on)
{
	WMButton *b = WMCreateSwitchButton(prefWin);
	WMSetButtonText(b, gettext(text));
	WMMoveWidget(b, 16, y);
	WMResizeWidget(b, 388, 20);
	WMSetButtonSelected(b, on);
	return b;
}

static void showPrefs(void)
{
	if (!prefWin) {
		prefWin = WMCreatePanelWithStyleForWindow(win, "preferences", WMTitledWindowMask | WMClosableWindowMask);
		WMSetWindowTitle(prefWin, _("WMQtt preferences"));
		WMResizeWidget(prefWin, 420, 572);
		WMSetWindowCloseAction(prefWin, prefCancel, NULL);
		pHidden = prefSwitch("Start hidden: only the app icon, until you double-click it", 14, prefStartHidden);
		pLive = prefSwitch("Live app icon with status and counts (from the next start)", 40, prefLiveIcon);
		pTicker = prefSwitch("Scroll the newest unread line through the app icon", 66, prefTicker);
		pQuiet = prefSwitch("Ask for attention only for direct messages and my name", 92, prefQuiet);
		pSpeak = prefSwitch("Speak direct messages, my name and arrivals aloud with:", 118, prefSpeak);
		pSpeakCmd = WMCreateTextField(prefWin);
		WMMoveWidget(pSpeakCmd, 40, 142);
		WMResizeWidget(pSpeakCmd, 364, 22);
		WMLabel *sl = WMCreateLabel(prefWin);
		WMSetLabelFont(sl, fSmall);
		WMSetLabelTextColor(sl, cGray);
		WMSetLabelText(sl, _("Zack (github.com/lostfile1/zack) or any program that takes the text last"));
		WMMoveWidget(sl, 40, 166);
		WMResizeWidget(sl, 364, 14);
		pSounds = prefSwitch("Play sounds for direct messages, my name and files", 190, prefSounds);
		pSoundAll = prefSwitch("Also for every room message and people coming and going", 214, prefSoundAll);
		WMLabel *pl = WMCreateLabel(prefWin);
		WMSetLabelFont(pl, fSmall);
		WMSetLabelTextColor(pl, cGray);
		WMSetLabelText(pl, _("Player (empty: paplay, pw-play or aplay, whichever is installed):"));
		WMMoveWidget(pl, 40, 238);
		WMResizeWidget(pl, 364, 14);
		pSoundCmd = WMCreateTextField(prefWin);
		WMMoveWidget(pSoundCmd, 40, 254);
		WMResizeWidget(pSoundCmd, 364, 22);
		pNotify = prefSwitch("Desktop notifications (notify-send) for unseen messages", 284, prefNotify);
		pImages = prefSwitch("Show pictures people send inside the conversation", 308, prefImages);
		pShowLeft = prefSwitch("List rooms I have left, marked (not joined)", 332, prefShowLeft);
		pSeen = prefSwitch("Let rooms see how far I have read (\"seen by\")", 356, wq_share_seen);
		pSpell = prefSwitch("Check spelling as I type (needs hunspell)", 380, prefSpell);
		pCloseQuits = prefSwitch("The close button quits (instead of hiding to the app icon)", 404, prefCloseQuits);
		WMLabel *l = WMCreateLabel(prefWin);
		WMSetLabelText(l, _("CA file for a broker with a private TLS certificate:"));
		WMMoveWidget(l, 16, 438);
		WMResizeWidget(l, 388, 18);
		pCA = WMCreateTextField(prefWin);
		WMMoveWidget(pCA, 16, 460);
		WMResizeWidget(pCA, 388, 22);
		WMLabel *note = WMCreateLabel(prefWin);
		WMSetLabelFont(note, fSmall);
		WMSetLabelTextColor(note, cGray);
		WMSetLabelText(note, _("Your own sounds: ~/GNUstep/Library/WMQtt/sounds/<name>.wav"));
		WMMoveWidget(note, 16, 490);
		WMResizeWidget(note, 388, 16);
		WMButton *cancel = WMCreateCommandButton(prefWin);
		WMSetButtonText(cancel, _("Cancel"));
		WMMoveWidget(cancel, 228, 532);
		WMResizeWidget(cancel, 84, 26);
		WMSetButtonAction(cancel, prefCancel, NULL);
		WMButton *save = WMCreateCommandButton(prefWin);
		WMSetButtonText(save, _("Save"));
		WMMoveWidget(save, 320, 532);
		WMResizeWidget(save, 84, 26);
		WMSetButtonAction(save, prefSave, NULL);
		WMRealizeWidget(prefWin);
		WMMapSubwidgets(prefWin);
	}
	WMSetButtonSelected(pHidden, prefStartHidden);
	WMSetButtonSelected(pLive, prefLiveIcon);
	WMSetButtonSelected(pTicker, prefTicker);
	WMSetButtonSelected(pQuiet, prefQuiet);
	WMSetButtonSelected(pSpeak, prefSpeak);
	WMSetTextFieldText(pSpeakCmd, prefSpeakCmd);
	WMSetButtonSelected(pSounds, prefSounds);
	WMSetButtonSelected(pSoundAll, prefSoundAll);
	WMSetButtonSelected(pNotify, prefNotify);
	WMSetButtonSelected(pImages, prefImages);
	WMSetButtonSelected(pShowLeft, prefShowLeft);
	WMSetButtonSelected(pSeen, wq_share_seen);
	WMSetButtonSelected(pSpell, prefSpell);
	WMSetButtonSelected(pCloseQuits, prefCloseQuits);
	WMSetTextFieldText(pSoundCmd, prefSoundCmd);
	WMSetTextFieldText(pCA, cfgCA);
	WMMapWidget(prefWin);
}

enum { M_INFO, M_CONNECT, M_DISC, M_SIGNOUT, M_JOIN, M_LEAVE, M_TOPIC, M_PIN, M_UNPIN, M_ONLINE, M_AWAY, M_WIRE, M_HIDE, M_QUIT,
       M_PREFS, M_DETACH, M_SENDFILE, M_REPLY, M_REACT, M_EDIT, M_DELETE, M_REMOVE, M_FIND, M_NICK,
       M_LOCK, M_INVITE, M_REKEY, M_HOLDERS, M_VERIFY, M_WHO, M_DEVICES, M_EXPORT, M_IMPORT,
       M_STATUSTEXT, M_DIRECTORY, M_POLL, M_VOTE, M_THREAD, M_OPENLINK, M_RECORD, M_RECSTOP, M_RECCANCEL, M_PLAY, M_LOCALPASS,
       M_CHPASS, M_DELACCT, M_IGNORE, M_UNIGNORE, M_REPORT, M_PICTURE, M_NOPICTURE, M_STICKER, M_STICKERS, M_EMOJI,
       M_SPELL, M_SAVECONV, M_KEYS, M_ARCHIVE };

/* a picture made small enough to send: scaled to fit size x size and saved as PNG */
static int shrinkPicture(const char *in, const char *out, int size)
{
	RImage *im = RLoadImage(WMScreenRContext(scr), in, 0);
	if (!im)
		return 0;
	if (im->width > size || im->height > size) {
		double k = (double)size / im->width < (double)size / im->height ? (double)size / im->width : (double)size / im->height;
		RImage *sm = RSmoothScaleImage(im, (unsigned)(im->width * k) ? (unsigned)(im->width * k) : 1,
					       (unsigned)(im->height * k) ? (unsigned)(im->height * k) : 1);
		RReleaseImage(im);
		im = sm;
		if (!im)
			return 0;
	}
	/* PNG keeps sharp edges; JPEG when PNG cannot be written or comes out too big to send */
	struct stat st;
	int ok = RSaveImage(im, out, "PNG") && !stat(out, &st) && st.st_size <= 48 * 1024;
	if (!ok)
		ok = RSaveImage(im, out, "JPEG") && !stat(out, &st) && st.st_size <= 48 * 1024;
	RReleaseImage(im);
	return ok;
}

static char *pickFile(const char *title)
{
	WMOpenPanel *op = WMGetOpenPanel(scr);
	if (!WMRunModalFilePanelForDirectory(op, win, getenv("HOME") ? getenv("HOME") : "/", title, NULL))
		return NULL;
	return WMGetFilePanelFileName(op);
}

/* a passphrase asked for in a panel that shows dots */
static char *askSecret(const char *title, const char *prompt)
{
	WMInputPanel *p = WMCreateInputPanel(scr, win, title, prompt, "", "OK", "Cancel");
	WMSetTextFieldSecure(p->text, True);
	WMMapWidget(p->win);
	WMRunModalLoop(scr, WMWidgetView(p->win));
	char *r = p->result == WAPRDefault ? WMGetTextFieldText(p->text) : NULL;
	WMDestroyInputPanel(p);
	return r;
}

/* ---- links: double-click one to open it in the browser */

static void openLink(const char *url)
{
	char u[1000];
	if (!url || !isLinkStart(url))
		return;
	snprintf(u, sizeof u, "%.*s", (int)linkLen(url), url);
	char *argv[] = { "xdg-open", u, NULL };
	runQuiet(argv);
}

static void linkClick(XEvent *ev, void *data)
{
	static Time last;
	if (ev->type != ButtonRelease || ev->xbutton.button != Button1)
		return;
	if (ev->xbutton.time - last < 400) {	/* the second click of a double-click selected a word */
		char *sel = WMGetTextSelectedStream((WMText *)data);
		if (sel) {
			char *p = sel;
			while (*p == ' ' || *p == '\n')
				p++;
			if (isLinkStart(p))
				openLink(p);
			wfree(sel);
		}
	}
	last = ev->xbutton.time;
}

/* ---- the archive browser: one day of a room at a time, asked from the
 * server's archive and shown from what has arrived */

static WMWindow *archWin;
static WMText *archText;
static WMTextField *archDate;
static WMLabel *archNote;
static Conv *archConv;
static time_t archDay;
static int archLastN = -1;

static time_t dayStart(time_t t)
{
	struct tm tm = *localtime(&t);
	tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
	tm.tm_isdst = -1;
	return mktime(&tm);
}

static void archRender(void)
{
	if (!archWin || !archConv)
		return;
	char buf[200];
	struct tm tm = *localtime(&archDay);
	strftime(buf, sizeof buf, "%Y-%m-%d", &tm);
	WMSetTextFieldText(archDate, buf);
	time_t end = dayStart(archDay + 36 * 3600);	/* the next midnight, whatever the clock change */
	WMFreezeText(archText);
	WMClearText(archText);
	int shown = 0;
	for (int i = 0; i < archConv->n; i++) {
		Msg *m = &archConv->m[i];
		if (m->sys || m->deleted || m->ts < archDay || m->ts >= end)
			continue;
		char when[16], *line;
		struct tm mt = *localtime(&m->ts);
		strftime(when, sizeof when, "%H:%M", &mt);
		size_t n = strlen(m->text ? m->text : "") + 120;
		line = malloc(n);
		if (!line)
			break;
		snprintf(line, n, "%s%s  %s: %s", shown ? "\n" : "", when, m->mine ? myNick : m->nick, m->text ? m->text : "");
		WMAppendTextStream(archText, line);
		free(line);
		shown++;
	}
	if (!shown)
		WMAppendTextStream(archText, _("Nothing from this day yet. If the server keeps an archive, it may still be arriving."));
	WMThawText(archText);
	snprintf(buf, sizeof buf, _("#%s: %d lines"), archConv->name, shown);
	WMSetLabelText(archNote, buf);
	archLastN = archConv->n;
}

static void archLoad(void)
{
	if (!archConv)
		return;
	if (!wq_request_range(archConv, archDay - 1, dayStart(archDay + 36 * 3600) - 1))
		WMSetLabelText(archNote, _("Not connected: showing only what this computer has."));
	archRender();
}

static void archButton(WMWidget *w, void *data)
{
	(void)w;
	long step = (long)(intptr_t)data;
	if (step == 0) {	/* Go: the typed date */
		char *s = WMGetTextFieldText(archDate);
		struct tm tm;
		memset(&tm, 0, sizeof tm);
		if (s && sscanf(s, "%d-%d-%d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday) == 3) {
			tm.tm_year -= 1900;
			tm.tm_mon -= 1;
			tm.tm_isdst = -1;
			time_t t = mktime(&tm);
			if (t > 0)
				archDay = dayStart(t);
		}
		if (s)
			wfree(s);
	} else
		archDay = dayStart(archDay + 12 * 3600 + step * 86400);	/* from noon: right across clock changes */
	archLoad();
}

static void archClose(WMWidget *w, void *data)
{
	(void)w; (void)data;
	WMUnmapWidget(archWin);
	archConv = NULL;
}

static void showArchive(void)
{
	if (!cur || !cur->isRoom) {
		WMRunAlertPanel(scr, win, _("Browse the archive"), _("Open a room first."), _("OK"), NULL, NULL);
		return;
	}
	if (!archWin) {
		archWin = WMCreateWindow(scr, "archive");
		WMResizeWidget(archWin, 560, 440);
		WMSetWindowCloseAction(archWin, archClose, NULL);
		static const struct { const char *t; long step; int x; } b[] = { { "<", -1, 10 }, { ">", 1, 44 } };
		for (int i = 0; i < 2; i++) {
			WMButton *bt = WMCreateCommandButton(archWin);
			WMSetButtonText(bt, b[i].t);
			WMMoveWidget(bt, b[i].x, 10);
			WMResizeWidget(bt, 30, 24);
			WMSetButtonAction(bt, archButton, (void *)(intptr_t)b[i].step);
		}
		archDate = WMCreateTextField(archWin);
		WMMoveWidget(archDate, 82, 11);
		WMResizeWidget(archDate, 100, 22);
		WMButton *go = WMCreateCommandButton(archWin);
		WMSetButtonText(go, _("Go"));
		WMMoveWidget(go, 188, 10);
		WMResizeWidget(go, 44, 24);
		WMSetButtonAction(go, archButton, (void *)0);
		archNote = label(archWin, fSmall, cGray);
		WMMoveWidget(archNote, 244, 14);
		WMResizeWidget(archNote, 306, 16);
		archText = WMCreateTextForDocumentType(archWin, NULL, NULL);
		WMSetTextHasVerticalScroller(archText, True);
		WMSetTextEditable(archText, False);
		WMSetTextIgnoresNewline(archText, False);
		WMMoveWidget(archText, 10, 44);
		WMResizeWidget(archText, 540, 386);
		WMRealizeWidget(archWin);
		WMMapSubwidgets(archWin);
	}
	archConv = cur;
	char title[120];
	snprintf(title, sizeof title, _("#%s: archive"), cur->name);
	WMSetWindowTitle(archWin, title);
	archDay = dayStart(time(NULL) - 86400);	/* yesterday: today is in the window already */
	WMMapWidget(archWin);
	archLoad();
}

/* ---- saving a conversation */

static void saveConversation(void)
{
	if (!cur) {
		WMRunAlertPanel(scr, win, _("Save conversation"), _("Open a conversation first."), _("OK"), NULL, NULL);
		return;
	}
	WMSavePanel *sp = WMGetSavePanel(scr);
	if (!WMRunModalFilePanelForDirectory(sp, win, getenv("HOME") ? getenv("HOME") : "/", _("Save conversation (.txt, .html or .json)"), NULL))
		return;
	char *f = WMGetFilePanelFileName(sp);
	if (!f)
		return;
	const char *dot = strrchr(f, '.');
	const char *fmt = dot && !strcasecmp(dot, ".json") ? "json" : dot && (!strcasecmp(dot, ".html") || !strcasecmp(dot, ".htm")) ? "html" : "txt";
	if (wq_export(cur, f, fmt)) {
		char msg[800];
		snprintf(msg, sizeof msg, _("Saved to %s"), f);
		WMRunAlertPanel(scr, win, _("Save conversation"), msg, _("OK"), NULL, NULL);
	} else
		WMRunAlertPanel(scr, win, _("Save conversation"), _("That file could not be written."), _("OK"), NULL, NULL);
	wfree(f);
}

/* ---- key changes: a panel when one happens (from the timer, never from inside
 * the network callback), and the history on demand */


static void showKeyChanges(void)
{
	char out[4000];
	if (!wq_key_history(NULL, out, sizeof out))
		scopy(out, sizeof out, _("No key changes seen."));
	WMRunAlertPanel(scr, win, _("Key changes"), out, _("OK"), NULL, NULL);
}

static void keyWarning(void)
{
	if (WMRunAlertPanel(scr, win, _("A key changed"),
			    _("Someone is using a name you know with a different key.\n"
			      "It may be their new computer, or someone else.\n"
			      "Compare safety codes (People > Verify someone...) before trusting it."),
			    _("Show key changes"), _("Later"), NULL) == WAPRDefault)
		showKeyChanges();
}

/* ---- the first-run guide: a server, a name, an account, and in */

static WMWindow *guideWin;
static WMPopUpButton *gServer, *gAccount;
static WMTextField *gNick, *gUser, *gPass, *gInvite;
static volatile int guideDone, guideClicked;

static void guideAccountPicked(WMWidget *w, void *d)
{
	(void)w; (void)d;
	int none = WMGetPopUpButtonSelectedItem(gAccount) == 2;
	WMSetTextFieldEditable(gUser, !none);
	WMSetTextFieldEditable(gPass, !none);
	WMSetTextFieldEditable(gInvite, WMGetPopUpButtonSelectedItem(gAccount) == 0);
}

static void guideButton(WMWidget *w, void *d)
{
	(void)w;
	guideDone = (int)(intptr_t)d;
	guideClicked = 1;
}

static WMTextField *guideField(const char *label, int y, const char *val, int secure)
{
	WMLabel *l = WMCreateLabel(guideWin);
	WMSetLabelText(l, label);
	WMMoveWidget(l, 20, y + 3);
	WMResizeWidget(l, 150, 18);
	WMTextField *t = WMCreateTextField(guideWin);
	WMMoveWidget(t, 176, y);
	WMResizeWidget(t, 244, 22);
	WMSetTextFieldText(t, val);
	if (secure)
		WMSetTextFieldSecure(t, True);
	return t;
}

/* 1 when it connected (or started to), 0 when the person wants the full Connect window */
static int firstRun(void)
{
	loadPresets();
	guideWin = WMCreatePanelWithStyleForWindow(win, "welcome", WMTitledWindowMask);
	WMSetWindowTitle(guideWin, _("Welcome to WMQtt"));
	WMResizeWidget(guideWin, 440, 360);
	WMLabel *intro = WMCreateLabel(guideWin);
	WMSetLabelText(intro, _("Chat over MQTT. Pick a server, a name for yourself, and whether\n"
				"you have an account there. You can change all of this later\n"
				"in Connection > Connect..."));
	WMMoveWidget(intro, 20, 14);
	WMResizeWidget(intro, 400, 50);
	WMLabel *l = WMCreateLabel(guideWin);
	WMSetLabelText(l, _("Server"));
	WMMoveWidget(l, 20, 79);
	WMResizeWidget(l, 150, 18);
	gServer = WMCreatePopUpButton(guideWin);
	WMMoveWidget(gServer, 176, 76);
	WMResizeWidget(gServer, 244, 22);
	for (int i = 0; i < npresets; i++)
		WMAddPopUpButtonItem(gServer, presets[i].name);
	WMSetPopUpButtonSelectedItem(gServer, 0);
	gNick = guideField(_("Your nickname"), 110, myNick, 0);
	l = WMCreateLabel(guideWin);
	WMSetLabelText(l, _("Account"));
	WMMoveWidget(l, 20, 147);
	WMResizeWidget(l, 150, 18);
	gAccount = WMCreatePopUpButton(guideWin);
	WMMoveWidget(gAccount, 176, 144);
	WMResizeWidget(gAccount, 244, 22);
	WMAddPopUpButtonItem(gAccount, _("Create one on this server"));
	WMAddPopUpButtonItem(gAccount, _("I have one already"));
	WMAddPopUpButtonItem(gAccount, _("No account (if the server allows it)"));
	WMSetPopUpButtonSelectedItem(gAccount, 0);
	WMSetPopUpButtonAction(gAccount, guideAccountPicked, NULL);
	gUser = guideField(_("User name"), 178, myNick, 0);
	gPass = guideField(_("Password (8 or more)"), 208, "", 1);
	gInvite = guideField(_("Invite code, if asked"), 238, "", 0);
	guideAccountPicked(NULL, NULL);
	WMLabel *note = WMCreateLabel(guideWin);
	WMSetLabelFont(note, fSmall);
	WMSetLabelTextColor(note, cGray);
	WMSetLabelText(note, _("Your password stays in memory only. Your keys are made on this\ncomputer and never leave it."));
	WMMoveWidget(note, 20, 272);
	WMResizeWidget(note, 400, 30);
	WMButton *adv = WMCreateCommandButton(guideWin);
	WMSetButtonText(adv, _("Other server..."));
	WMMoveWidget(adv, 20, 318);
	WMResizeWidget(adv, 120, 26);
	WMSetButtonAction(adv, guideButton, (void *)0);
	WMButton *go = WMCreateCommandButton(guideWin);
	WMSetButtonText(go, _("Start chatting"));
	WMMoveWidget(go, 300, 318);
	WMResizeWidget(go, 120, 26);
	WMSetButtonAction(go, guideButton, (void *)1);
	WMRealizeWidget(guideWin);
	WMMapSubwidgets(guideWin);
	WMMapWidget(guideWin);
	for (;;) {
		guideDone = -1;
		guideClicked = 0;
		runPanel(&guideClicked);
		if (guideDone != 1)
			break;
		int pi = WMGetPopUpButtonSelectedItem(gServer), acct = WMGetPopUpButtonSelectedItem(gAccount);
		char *nick = WMGetTextFieldText(gNick), *user = WMGetTextFieldText(gUser), *pass = WMGetTextFieldText(gPass),
		     *inv = WMGetTextFieldText(gInvite);
		char err[300] = "";
		if (pi < 0 || pi >= npresets)
			pi = 0;
		if (!nick || !*nick)
			scopy(err, sizeof err, _("Choose a nickname."));
		else if (acct != 2 && (!user || !*user || !pass || strlen(pass) < (acct == 0 ? 8u : 1u)))
			scopy(err, sizeof err, acct == 0 ? _("Choose a user name and a password of at least 8 characters.")
			      : _("Fill in your user name and password."));
		else if (acct == 0) {
			char out[220];
			if (!wq_account("create", presets[pi].host, presets[pi].port, presets[pi].tls, *cfgCA ? cfgCA : NULL, user, pass,
					NULL, inv && *inv ? inv : NULL, out, sizeof out))
				snprintf(err, sizeof err, "%s", out);
		}
		if (!*err) {
			scopy(cfgHost, sizeof cfgHost, presets[pi].host);
			cfgPort = presets[pi].port;
			cfgTLS = presets[pi].tls;
			scopy(cfgSpace, sizeof cfgSpace, presets[pi].space);
			scopy(myNick, sizeof myNick, nick);
			scopy(cfgUser, sizeof cfgUser, acct == 2 ? "" : user);
			scopy(cfgPass, sizeof cfgPass, acct == 2 ? "" : pass);
			cfgPhrase[0] = 0;
		}
		if (pass)
			memset(pass, 0, strlen(pass));
		wfree(nick);
		wfree(user);
		wfree(pass);
		wfree(inv);
		if (!*err) {
			WMDestroyWidget(guideWin);
			guideWin = NULL;
			saveDefaults();
			wq_room("general")->joined = 1;
			cur = wq_room("general");
			refreshLists();
			mqttStart();
			wq_sys(cur, _("Welcome! You are in #general. Room > Join or create... finds other rooms, "
				      "Room > Room directory... lists them, and /help shows every command."));
			renderChat();
			return 1;
		}
		WMRunAlertPanel(scr, guideWin, _("Welcome to WMQtt"), err, _("OK"), NULL, NULL);
	}
	WMDestroyWidget(guideWin);
	guideWin = NULL;
	return 0;
}

/* ---- the room directory */

static WMWindow *dirWin;
static WMList *dirList;
static char dirRooms[160][40];

static void dirFill(void)
{
	WqRoomInfo ri[160];
	char buf[320];
	int n = wq_directory(ri, 160);
	int sel = WMGetListSelectedItemRow(dirList);
	WMClearList(dirList);
	for (int i = 0; i < n; i++) {
		snprintf(buf, sizeof buf, "#%s   %d here%s%s%s%s%s", ri[i].room, ri[i].here, ri[i].joined ? ", joined" : "",
			 ri[i].locked ? ", locked" : "", ri[i].private_ ? ", private" : "", *ri[i].topic ? "   -  " : "", ri[i].topic);
		WMAddListItem(dirList, buf);
		scopy(dirRooms[i], sizeof dirRooms[0], ri[i].room);
	}
	if (sel >= 0 && sel < n)
		WMSelectListItem(dirList, sel);
}

static void dirJoin(WMWidget *w, void *d)
{
	(void)w; (void)d;
	int r = WMGetListSelectedItemRow(dirList);
	if (r < 0)
		return;
	joinRoom(dirRooms[r]);
	saveDefaults();
	dirFill();
}

static void dirClose(WMWidget *w, void *d)
{
	(void)w; (void)d;
	WMUnmapWidget(dirWin);
	dirShown = 0;
}

static void showDirectory(void)
{
	if (!dirWin) {
		dirWin = WMCreateWindow(scr, "wmqtt-directory");
		WMSetWindowTitle(dirWin, _("WMQtt room directory"));
		WMResizeWidget(dirWin, 460, 340);
		WMSetWindowCloseAction(dirWin, dirClose, NULL);
		WMLabel *l = label(dirWin, fSmall, cGray);
		WMSetLabelText(l, _("Rooms seen in this space, busiest first. Double-click to join."));
		WMMoveWidget(l, 12, 8);
		WMResizeWidget(l, 436, 16);
		dirList = WMCreateList(dirWin);
		WMMoveWidget(dirList, 12, 28);
		WMResizeWidget(dirList, 436, 262);
		WMSetListDoubleAction(dirList, dirJoin, NULL);
		WMButton *b = WMCreateCommandButton(dirWin);
		WMSetButtonText(b, _("Join"));
		WMMoveWidget(b, 272, 302);
		WMResizeWidget(b, 84, 26);
		WMSetButtonAction(b, dirJoin, NULL);
		WMButton *c = WMCreateCommandButton(dirWin);
		WMSetButtonText(c, _("Close"));
		WMMoveWidget(c, 364, 302);
		WMResizeWidget(c, 84, 26);
		WMSetButtonAction(c, dirClose, NULL);
		WMRealizeWidget(dirWin);
		WMMapSubwidgets(dirWin);
	}
	dirFill();
	WMMapWidget(dirWin);
	dirShown = 1;
}

/* ---- a thread in a window of its own: the first message and every reply to it */

static struct {
	WMWindow *w;
	WMLabel *head;
	WMText *text;
	WMTextField *in;
	WMTextFieldDelegate del;
	Conv *c;
	char root[24];
	int shown;
} tw;

static void renderThread(void)
{
	char buf[200];
	Msg *r = wq_msg(tw.c, tw.root);
	if (!r)
		return;
	putTarget = tw.text;
	richRoom = tw.c->isRoom ? tw.c->name : NULL;
	WMFreezeText(tw.text);
	WMClearText(tw.text);
	snprintf(buf, sizeof buf, "%s  ", r->nick);
	put(fBold, cBlack, buf);
	if (r->deleted)
		put(fSmall, cGray, "[message deleted]");
	else if (r->poll) {
		char qq[400];
		snprintf(qq, sizeof qq, "Poll: %.*s", (int)strcspn(r->text, "|"), r->text);
		putRich(qq, cBlack);
	} else
		putRich(r->text, cBlack);
	int n = 0;
	for (int i = 0; i < tw.c->n; i++) {
		Msg *m = &tw.c->m[i];
		if (m->sys || !wq_in_thread(tw.c, m, tw.root))
			continue;
		n++;
		snprintf(buf, sizeof buf, "\n    \xe2\x86\xaa %s  ", m->nick);
		put(fBold, m->mine ? cMine : cNickCol[n % 6], buf);
		if (m->deleted)
			put(fSmall, cGray, "[message deleted]");
		else
			putRich(m->text, cBlack);
	}
	if (!n)
		put(fSmall, cGray, "\n    No replies yet: type one below.");
	WMThawText(tw.text);
	toEnd(tw.text);
}

static void threadRedraw(Conv *c)
{
	if (tw.shown && tw.c == c)
		renderThread();
}

static void threadEnded(WMTextFieldDelegate *self, WMNotification *n)
{
	(void)self;
	if ((long)WMGetNotificationClientData(n) != WMReturnTextMovement)
		return;
	char *s = WMGetTextFieldText(tw.in);
	if (s && *s && tw.c)
		wq_send(tw.c, NULL, tw.root, s, (int)strlen(s), NULL, 0, s, 0);	/* a reply to the thread's first message */
	if (s)
		wfree(s);
	WMSetTextFieldText(tw.in, "");
	renderThread();
}

static void threadClose(WMWidget *w, void *d)
{
	(void)w; (void)d;
	WMUnmapWidget(tw.w);
	tw.shown = 0;
}

static void showThread(Conv *c, Msg *m)
{
	char head[300];
	while (m && *m->ref && wq_msg(c, m->ref))	/* from any reply up to where it started */
		m = wq_msg(c, m->ref);
	if (!c || !m)
		return;
	if (!tw.w) {
		tw.w = WMCreateWindow(scr, "wmqtt-thread");
		WMResizeWidget(tw.w, 480, 360);
		WMSetWindowCloseAction(tw.w, threadClose, NULL);
		tw.head = label(tw.w, fBold, cBlack);
		WMMoveWidget(tw.head, 10, 6);
		WMResizeWidget(tw.head, 460, 18);
		tw.text = WMCreateText(tw.w);
		WMMoveWidget(tw.text, 10, 28);
		WMResizeWidget(tw.text, 460, 286);
		WMSetTextHasVerticalScroller(tw.text, True);
		WMSetTextEditable(tw.text, False);
		WMCreateEventHandler(WMWidgetView(tw.text), ButtonReleaseMask, linkClick, tw.text);
		tw.in = WMCreateTextField(tw.w);
		WMMoveWidget(tw.in, 10, 324);
		WMResizeWidget(tw.in, 460, 24);
		tw.del.didEndEditing = threadEnded;
		WMSetTextFieldDelegate(tw.in, &tw.del);
		WMRealizeWidget(tw.w);
		WMMapSubwidgets(tw.w);
	}
	tw.c = c;
	scopy(tw.root, sizeof tw.root, m->mid);
	snprintf(head, sizeof head, "Thread in %s%s, started by %s", c->isRoom ? "#" : "", c->name, m->nick);
	WMSetLabelText(tw.head, head);
	WMSetWindowTitle(tw.w, head);
	renderThread();
	WMMapWidget(tw.w);
	tw.shown = 1;
	WMSetFocusToWidget(tw.in);
}

/* ---- voice notes */

static Conv *recConv;
static pid_t voicePlayer;

static void voiceStart(void)
{
	char err[300];
	if (!cur || (cur->isRoom && !cur->joined)) {
		WMRunAlertPanel(scr, win, _("Voice note"), _("Open a room you have joined, or a direct chat, first."), _("OK"), NULL, NULL);
		return;
	}
	if (!wm_record_start(err, sizeof err)) {
		WMRunAlertPanel(scr, win, _("Voice note"), err, _("OK"), NULL, NULL);
		return;
	}
	recConv = cur;
	playSound("sent", 0);
}

static void voiceStopSend(void)
{
	char path[700], err[300];
	if (wm_recording() < 0 && !recConv)
		return;
	if (!wm_record_stop(path, sizeof path, err, sizeof err))
		WMRunAlertPanel(scr, win, _("Voice note"), err, _("OK"), NULL, NULL);
	else if (recConv)
		sendFile(recConv, path);
	recConv = NULL;
	WMSetLabelText(lblTyping, "");
}

static void voicePlayLast(void)
{
	char err[300];
	for (int i = cur ? cur->n - 1 : -1; i >= 0; i--) {
		Msg *m = &cur->m[i];
		if (m->file && !m->deleted && wm_is_voice(m->file)) {
			if (voicePlayer > 0)
				kill(-voicePlayer, SIGTERM);	/* only one at a time */
			voicePlayer = wm_play(m->file, err, sizeof err);
			if (!voicePlayer)
				WMRunAlertPanel(scr, win, _("Voice note"), err, _("OK"), NULL, NULL);
			return;
		}
	}
	WMRunAlertPanel(scr, win, _("Voice note"), _("There is no voice note in this conversation."), _("OK"), NULL, NULL);
}

/* ---- the local passphrase for keys and history */

static void localPassphrase(void)
{
	char err[300];
	int on = wq_storage_protected(), act;
	if (on)
		act = WMRunAlertPanel(scr, win, _("Local passphrase"), _("Your keys and history are protected by a passphrase,\nasked for when WMQtt starts."),
				      _("Change it"), _("Remove it"), _("Cancel"));
	else
		act = WMRunAlertPanel(scr, win, _("Local passphrase"), _("Protect your keys, room keys, name book and history on disk\n"
				      "with a passphrase, asked for when WMQtt starts. Received files\nare not included. If you forget it, nothing can be recovered."),
				      _("Set one"), _("Cancel"), NULL);
	if ((on && act == WAPRAlternate) || act == WAPRDefault) {
		char *a = NULL, *b = NULL;
		int remove = on && act == WAPRAlternate;
		if (!remove) {
			a = askSecret(_("Local passphrase"), _("New passphrase (8 characters or more):"));
			b = a ? askSecret("Local passphrase", "The same again:") : NULL;
			if (!a || !b || strcmp(a, b)) {
				if (a && b)
					WMRunAlertPanel(scr, win, _("Local passphrase"), _("The two did not match. Nothing changed."), _("OK"), NULL, NULL);
				goto done;
			}
		}
		if (wq_storage_set(remove ? NULL : a, err, sizeof err))
			WMRunAlertPanel(scr, win, _("Local passphrase"), remove ? _("Removed: files are plain again.") : _("Done: everything is sealed with it."), _("OK"), NULL, NULL);
		else
			WMRunAlertPanel(scr, win, _("Local passphrase"), err, _("OK"), NULL, NULL);
done:
		if (a) {
			memset(a, 0, strlen(a));
			wfree(a);
		}
		if (b) {
			memset(b, 0, strlen(b));
			wfree(b);
		}
	}
}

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
				_("MQTT 5 chat for Window Maker.\n\nRetained presence with Last Will, persistent sessions,\n"
				"QoS 1 rooms, QoS 2 direct messages, receipts over\nresponse topics, expiring messages, topic aliases.\n\n"
				"Signed and timestamped messages, verified nicknames,\nforward-secret direct messages, passphrase rooms,\n"
				"edits, replies, reactions and moderated rooms.\n\n"
				"Locked rooms with their own keys, safety codes,\none identity on several computers, files up to 100 MB,\n"
				"pictures in the conversation, sounds and notifications."),
				_("OK"), NULL, NULL);
		break;
	case M_CONNECT:
		showConnect();
		break;
	case M_PREFS:
		showPrefs();
		break;
	case M_REPLY:
	case M_REACT:
	case M_EDIT:
	case M_REMOVE:
	case M_FIND:
	case M_NICK: {	/* ask, then run it as the matching command */
		static const struct { int cmd; const char *title, *prompt, *verb; } q[] = {
			{ M_REPLY, "Reply", "Reply to the last message (start with a name to answer that person):", "/reply " },
			{ M_REACT, "React", "Reaction to the last message (a word or emoji; add a name to pick whose):", "/react " },
			{ M_EDIT, "Edit", "New text for your last message:", "/edit " },
			{ M_REMOVE, "Remove (moderators)", "Remove the last message from:", "/remove " },
			{ M_FIND, "Find in history", "Words to look for in all your conversations:", "/search " },
			{ M_NICK, "Change nickname", "Your new nickname:", "/nick " },
		};
		for (size_t k = 0; k < sizeof q / sizeof q[0]; k++) {
			if (q[k].cmd != cmd)
				continue;
			const char *def = "";
			Msg *mine = cmd == M_EDIT ? wq_last(cur, myUid, NULL) : NULL;
			if (mine)
				def = mine->text;
			else if (cmd == M_NICK)
				def = myNick;
			if ((s = WMRunInputPanel(scr, win, q[k].title, q[k].prompt, def, _("OK"), _("Cancel")))) {
				char line[1200];
				snprintf(line, sizeof line, "%s%s", q[k].verb, s);
				if (*s)
					command(line);
				if (cmd == M_NICK)
					saveDefaults();
				wfree(s);
			}
		}
		break;
	}
	case M_DELETE:
		command("/delete");
		break;
	case M_STATUSTEXT:
		if ((s = WMRunInputPanel(scr, win, _("Status text"), _("Shown next to your name (empty to clear):"), myNote, _("Set"), _("Cancel")))) {
			wq_set_note(s);
			saveDefaults();
			wfree(s);
		}
		break;
	case M_DIRECTORY:
		showDirectory();
		break;
	case M_POLL:
		if (cur && (s = WMRunInputPanel(scr, win, _("New poll"), _("Question and 2 to 10 options, separated by |\n"
						"for example: Lunch where? | pizza | tacos | noodles"), "", _("Ask"), _("Cancel")))) {
			char line[1600];
			snprintf(line, sizeof line, "/poll %s", s);
			if (*s)
				command(line);
			wfree(s);
		}
		break;
	case M_VOTE:
		if (cur && (s = WMRunInputPanel(scr, win, _("Vote"), _("Your choice in the last poll (its number):"), "", _("Vote"), _("Cancel")))) {
			char line[80];
			snprintf(line, sizeof line, "/vote %s", s);
			if (*s)
				command(line);
			wfree(s);
		}
		break;
	case M_THREAD: {
		Msg *m = NULL;
		for (int i = cur ? cur->n - 1 : -1; i >= 0 && !m; i--)
			if (!cur->m[i].sys && *cur->m[i].mid && (*cur->m[i].ref || wq_replies(cur, cur->m[i].mid)))
				m = &cur->m[i];	/* the newest message that is part of a thread */
		for (int i = cur ? cur->n - 1 : -1; i >= 0 && !m; i--)
			if (!cur->m[i].sys && *cur->m[i].mid)
				m = &cur->m[i];
		if (m)
			showThread(cur, m);
		break;
	}
	case M_OPENLINK: {
		char url[1000];
		if (lastLink(cur, url, sizeof url))
			openLink(url);
		break;
	}
	case M_RECORD:
		voiceStart();
		break;
	case M_RECSTOP:
		voiceStopSend();
		break;
	case M_RECCANCEL:
		wm_record_cancel();
		recConv = NULL;
		WMSetLabelText(lblTyping, "");
		break;
	case M_PLAY:
		voicePlayLast();
		break;
	case M_LOCALPASS:
		localPassphrase();
		break;
	case M_CHPASS:
	case M_DELACCT: {
		char out[220];
		int del = cmd == M_DELACCT;
		if (!*cfgUser) {
			WMRunAlertPanel(scr, win, _("Account"), _("You are not using an account on this broker (no user name in Connect)."), _("OK"), NULL, NULL);
			break;
		}
		if (del && WMRunAlertPanel(scr, win, "Delete my account", "This deletes your account on this broker for good.\n"
					   "Your identity, keys and history on this computer stay.", "Delete it", "Cancel", NULL) != WAPRDefault)
			break;
		char *old = askSecret(del ? _("Delete my account") : _("Change password"), _("Current password:"));
		char *a = old && !del ? askSecret("Change password", "New password (8 characters or more):") : NULL;
		char *b = a ? askSecret("Change password", "The new password again:") : NULL;
		if (old && (del || (a && b && !strcmp(a, b)))) {
			int ok = wq_account(del ? "delete" : "password", cfgHost, cfgPort, cfgTLS, cfgCA, cfgUser, old, a, NULL, out, sizeof out);
			if (ok && !del)
				scopy(cfgPass, sizeof cfgPass, a);
			WMRunAlertPanel(scr, win, del ? _("Delete my account") : _("Change password"),
					ok ? (del ? _("Your account is deleted.") : _("Your password is changed.")) : out, _("OK"), NULL, NULL);
			if (ok && del) {
				wq_stop(1);
				cfgUser[0] = cfgPass[0] = 0;
				saveDefaults();
			}
		} else if (a && b)
			WMRunAlertPanel(scr, win, _("Change password"), _("The two new passwords did not match."), _("OK"), NULL, NULL);
		char *secrets[3] = { old, a, b };
		for (int k = 0; k < 3; k++)
			if (secrets[k]) {
				memset(secrets[k], 0, strlen(secrets[k]));
				wfree(secrets[k]);
			}
		break;
	}
	case M_IGNORE:
	case M_UNIGNORE:
		if ((s = WMRunInputPanel(scr, win, cmd == M_IGNORE ? _("Ignore someone") : _("Stop ignoring"),
					 cmd == M_IGNORE ? _("Hide everything from (nickname):") : _("Show again (nickname):"), "", _("OK"), _("Cancel")))) {
			if (*s)
				wq_ignore(s, cmd == M_IGNORE);
			wfree(s);
		}
		break;
	case M_REPORT:
		if (cur && (s = WMRunInputPanel(scr, win, _("Report someone"), _("Nickname, then why (their last lines in this\n"
						"conversation go along to the moderators):"), "", _("Report"), _("Cancel")))) {
			char line[600];
			snprintf(line, sizeof line, "/report %s", s);
			if (*s)
				command(line);
			wfree(s);
		}
		break;
	case M_PICTURE: {
		char *f = pickFile("Your picture");
		if (f) {
			char tmp[700];
			appDir(tmp, sizeof tmp);
			strncat(tmp, "/my-picture.png", sizeof tmp - strlen(tmp) - 1);
			if (shrinkPicture(f, tmp, 64) && wq_set_avatar(tmp))
				WMRunAlertPanel(scr, win, _("Your picture"), _("Set. Others see it next to your name."), _("OK"), NULL, NULL);
			else
				WMRunAlertPanel(scr, win, _("Your picture"), _("That picture could not be read or sent."), _("OK"), NULL, NULL);
			wfree(f);
		}
		break;
	}
	case M_NOPICTURE:
		wq_set_avatar(NULL);
		break;
	case M_STICKER:
		if (cur && cur->isRoom && (s = WMRunInputPanel(scr, win, _("Add a sticker"), "Its name (letters, digits, - and _);\n"
							       "then :name: in a message shows it:", "", "Choose picture...", "Cancel"))) {
			char *f = *s ? pickFile("Sticker picture") : NULL;
			if (f) {
				char tmp[700];
				appDir(tmp, sizeof tmp);
				strncat(tmp, "/sticker.png", sizeof tmp - strlen(tmp) - 1);
				if (!shrinkPicture(f, tmp, 96) || !wq_set_sticker(cur, s, tmp))
					WMRunAlertPanel(scr, win, _("Add a sticker"), _("That picture could not be read or sent."), _("OK"), NULL, NULL);
				wfree(f);
			}
			wfree(s);
		}
		break;
	case M_STICKERS:
		command("/stickers");
		break;
	case M_EMOJI:
		command("/emoji");
		break;
	case M_SPELL:
		fixSpelling();
		break;
	case M_SAVECONV:
		saveConversation();
		break;
	case M_KEYS:
		showKeyChanges();
		break;
	case M_ARCHIVE:
		showArchive();
		break;
	case M_LOCK:
		if (cur && cur->isRoom && WMRunAlertPanel(scr, win, _("Lock this room"),
		    _("From now on, messages in this room are sealed with a key\nonly the people you invite will have.\n"
		    "Whoever has the key can invite others and change the key."), _("Lock"), _("Cancel"), NULL) == WAPRDefault)
			command("/lock");
		break;
	case M_INVITE:
		if ((s = WMRunInputPanel(scr, win, _("Invite to a locked room"), _("Give the room key to (nickname):"), "", _("Invite"), _("Cancel")))) {
			char line[200];
			snprintf(line, sizeof line, "/invite %s", s);
			if (*s)
				command(line);
			wfree(s);
		}
		break;
	case M_REKEY:
		if ((s = WMRunInputPanel(scr, win, _("Change the room key"),
		     _("Leave these people out of the new key (names, or empty to just change it):"), "", _("Change key"), _("Cancel")))) {
			char line[600];
			snprintf(line, sizeof line, "/rekey %s", s);
			command(line);
			wfree(s);
		}
		break;
	case M_HOLDERS:
		command("/holders");
		break;
	case M_WHO:
		command("/who");
		break;
	case M_DEVICES:
		command("/devices");
		break;
	case M_VERIFY:
		if ((s = WMRunInputPanel(scr, win, _("Verify someone"), _("Nickname:"), "", _("Show code"), _("Cancel")))) {
			Peer *p = *s ? wq_peer_nick(s) : NULL;
			const char *code = p && !p->clash ? wq_safety_code(p) : NULL;
			if (!code)
				WMRunAlertPanel(scr, win, _("Verify someone"), p ? _("This name is in use with an unexpected key.") : _("Nobody with that name has been seen."), _("OK"), NULL, NULL);
			else {
				char text[400];
				snprintf(text, sizeof text, "Safety code for you and %s:\n\n%s\n\nCompare it with %s in person or on a call.\n"
					 "If both of you see the same numbers, nobody is in between.", p->nick, code, p->nick);
				if (WMRunAlertPanel(scr, win, "Safety code", text, "Same: mark verified", "Not now", NULL) == WAPRDefault) {
					char line[80];
					snprintf(line, sizeof line, "/verify %s yes", p->nick);
					command(line);
				}
			}
			wfree(s);
		}
		break;
	case M_EXPORT: {
		WMSavePanel *sp = WMGetSavePanel(scr);
		if (WMRunModalFilePanelForDirectory(sp, win, getenv("HOME") ? getenv("HOME") : "/", "Save a copy of your identity", NULL)) {
			char *f = WMGetFilePanelFileName(sp), err[300];
			char *pass = f ? askSecret("Identity copy", "A passphrase to protect the copy (8 characters or more):") : NULL;
			if (pass) {
				if (wq_export_identity(f, pass, err, sizeof err))
					WMRunAlertPanel(scr, win, _("Identity copy"), _("Saved. On the other computer: WMQtt > Identity > Use a copy.\n"
							"Anyone with the file and the passphrase can be you: keep both safe."), _("OK"), NULL, NULL);
				else
					WMRunAlertPanel(scr, win, _("Identity copy"), err, _("OK"), NULL, NULL);
				memset(pass, 0, strlen(pass));
				wfree(pass);
			}
			if (f)
				wfree(f);
		}
		break;
	}
	case M_IMPORT: {
		if (WMRunAlertPanel(scr, win, "Use an identity copy", "This computer will become the same person as the copy.\n"
				    "Its own identity is kept as identity.key.old.", "Choose file", "Cancel", NULL) != WAPRDefault)
			break;
		WMOpenPanel *op = WMGetOpenPanel(scr);
		if (WMRunModalFilePanelForDirectory(op, win, getenv("HOME") ? getenv("HOME") : "/", "Identity copy", NULL)) {
			char *f = WMGetFilePanelFileName(op), err[300];
			char *pass = f ? askSecret("Identity copy", "Passphrase of the copy:") : NULL;
			if (pass) {
				if (wq_import_identity(f, pass, err, sizeof err))
					WMRunAlertPanel(scr, win, _("Identity copy"), _("Done. Quit and start WMQtt again to use it."), _("OK"), NULL, NULL);
				else
					WMRunAlertPanel(scr, win, _("Identity copy"), err, _("OK"), NULL, NULL);
				memset(pass, 0, strlen(pass));
				wfree(pass);
			}
			if (f)
				wfree(f);
		}
		break;
	}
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
		if ((s = WMRunInputPanel(scr, win, _("Join or create a room"), _("Room name (letters, digits, - and _):"), "", _("Join"), _("Cancel")))) {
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
		if (cur && cur->isRoom && (s = WMRunInputPanel(scr, win, _("Room topic"), _("Topic line for this room:"), cur->topic, _("Set"), _("Cancel")))) {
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
	WMMenu *conn = WMMenuCreate(appctx, _("Connection"));
	WMMenu *room = WMMenuCreate(appctx, _("Room"));
	WMMenu *stat = WMMenuCreate(appctx, _("Status"));
	item(menu, _("Info..."), M_INFO, NULL);
	item(menu, _("Preferences..."), M_PREFS, NULL);
	item(conn, _("Connect..."), M_CONNECT, NULL);
	item(conn, _("Disconnect, keep session"), M_DISC, NULL);
	item(conn, _("Sign out, end session"), M_SIGNOUT, NULL);
	item(conn, _("Change password..."), M_CHPASS, NULL);
	item(conn, _("Delete my account..."), M_DELACCT, NULL);
	WMMenuAddSubmenu(menu, _("Connection"), conn);
	item(room, _("Join or create..."), M_JOIN, NULL);
	item(room, _("Leave"), M_LEAVE, NULL);
	item(room, _("Set topic..."), M_TOPIC, NULL);
	item(room, _("Pin last message"), M_PIN, NULL);
	item(room, _("Unpin"), M_UNPIN, NULL);
	item(room, _("Send file..."), M_SENDFILE, NULL);
	item(room, _("Open in own window"), M_DETACH, "o");
	item(room, _("Lock room..."), M_LOCK, NULL);
	item(room, _("Invite to locked room..."), M_INVITE, NULL);
	item(room, _("Change room key..."), M_REKEY, NULL);
	item(room, _("Key holders"), M_HOLDERS, NULL);
	item(room, _("Room directory..."), M_DIRECTORY, "d");
	item(room, _("Browse the archive..."), M_ARCHIVE, NULL);
	item(room, _("Save conversation..."), M_SAVECONV, NULL);
	item(room, _("New poll..."), M_POLL, NULL);
	item(room, _("Add a sticker..."), M_STICKER, NULL);
	item(room, _("Stickers here"), M_STICKERS, NULL);
	item(room, _("Emoji you can type"), M_EMOJI, NULL);
	WMMenuAddSubmenu(menu, _("Room"), room);
	WMMenu *people = WMMenuCreate(appctx, _("People"));
	item(people, _("Who is online"), M_WHO, NULL);
	item(people, _("Verify someone..."), M_VERIFY, NULL);
	item(people, _("Key changes"), M_KEYS, NULL);
	item(people, _("Ignore someone..."), M_IGNORE, NULL);
	item(people, _("Stop ignoring..."), M_UNIGNORE, NULL);
	item(people, _("Report someone..."), M_REPORT, NULL);
	WMMenuAddSubmenu(menu, _("People"), people);
	WMMenu *ident = WMMenuCreate(appctx, _("Identity"));
	item(ident, _("My computers"), M_DEVICES, NULL);
	item(ident, _("Copy for another computer..."), M_EXPORT, NULL);
	item(ident, _("Use a copy..."), M_IMPORT, NULL);
	item(ident, _("Local passphrase..."), M_LOCALPASS, NULL);
	item(ident, _("Set my picture..."), M_PICTURE, NULL);
	item(ident, _("Remove my picture"), M_NOPICTURE, NULL);
	WMMenuAddSubmenu(menu, _("Identity"), ident);
	WMMenu *msgm = WMMenuCreate(appctx, _("Message"));
	item(msgm, _("Reply..."), M_REPLY, "r");
	item(msgm, _("React..."), M_REACT, NULL);
	item(msgm, _("Fix spelling..."), M_SPELL, ";");
	item(msgm, _("Edit my last..."), M_EDIT, "e");
	item(msgm, _("Delete my last"), M_DELETE, NULL);
	item(msgm, _("Remove someone's (moderators)..."), M_REMOVE, NULL);
	item(msgm, _("Show thread"), M_THREAD, "t");
	item(msgm, _("Vote..."), M_VOTE, NULL);
	item(msgm, _("Open last link"), M_OPENLINK, "l");
	item(msgm, _("Record voice note"), M_RECORD, "v");
	item(msgm, _("Stop and send voice note"), M_RECSTOP, "s");
	item(msgm, _("Cancel recording"), M_RECCANCEL, NULL);
	item(msgm, _("Play last voice note"), M_PLAY, "p");
	WMMenuAddSubmenu(menu, _("Message"), msgm);
	item(menu, _("Find in history..."), M_FIND, "f");
	item(stat, _("Online"), M_ONLINE, NULL);
	item(stat, _("Away"), M_AWAY, NULL);
	item(stat, _("Change nickname..."), M_NICK, NULL);
	item(stat, _("Set status text..."), M_STATUSTEXT, NULL);
	WMMenuAddSubmenu(menu, _("Status"), stat);
	item(menu, _("Wire inspector"), M_WIRE, NULL);
	item(menu, _("Hide"), M_HIDE, "h");
	item(menu, _("Quit"), M_QUIT, "q");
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
		markRead = 1;
		if (cur && cur->unread) {
			cur->unread = 0;
			refreshLists();
			drawIcon();
		}
	}
}

/* Window Maker announces itself with a noticeboard window on the root window */
static int windowMakerRunning(void)
{
	Display *dpy = WMScreenDisplay(scr);
	Atom nb = XInternAtom(dpy, "_WINDOWMAKER_NOTICEBOARD", True);
	if (nb == None)
		return 0;
	Atom type;
	int format;
	unsigned long n, after;
	unsigned char *data = NULL;
	int ok = XGetWindowProperty(dpy, DefaultRootWindow(dpy), nb, 0, 1, False, XA_WINDOW, &type, &format, &n, &after, &data) == Success &&
		 type == XA_WINDOW && n == 1;
	if (data)
		XFree(data);
	return ok;
}

static void closeMain(WMWidget *w, void *d)
{
	(void)w; (void)d;
	/* Under Window Maker closing hides to the app icon, which keeps counting and
	 * brings the window back.  Elsewhere there is no app icon to come back from,
	 * so it quits, as it does when the preference says so. */
	if (appctx && !prefCloseQuits && windowMakerRunning())
		WMHideApplication(appctx);
	else
		quit();
}

/* A panel with pop-up lists can't use WMRunModalLoop: it passes events only to the
 * panel's own window, and a pop-up's list is a window of its own.  This loop
 * serves every window until *done is set. */
static void runPanel(volatile int *done)
{
	Display *dpy = WMScreenDisplay(scr);
	while (!*done) {
		XEvent ev;
		WMNextEvent(dpy, &ev);
		WMHandleEvent(&ev);
	}
}

/* ---- spelling: hunspell when it is installed (loaded at run time, so WMQtt
 * works without it), the dictionary for your language, and your own words */

typedef void Hunhandle;
static Hunhandle *(*hsCreate)(const char *aff, const char *dic);
static int (*hsSpell)(Hunhandle *h, const char *word);
static int (*hsSuggest)(Hunhandle *h, char ***list, const char *word);
static void (*hsFree)(Hunhandle *h, char ***list, int n);
static int (*hsAdd)(Hunhandle *h, const char *word);
static Hunhandle *speller;
static int spellTried;
static char spellSeen[2048];
static char badWord[8][64], badFix[8][64];
static int nbad;

static void wordsPath(char *p, size_t n)
{
	appDir(p, n);
	strncat(p, "/words", n - strlen(p) - 1);
}

static int spellReady(void)
{
	if (spellTried)
		return speller != NULL;
	spellTried = 1;
	void *lib = dlopen("libhunspell-1.7.so.0", RTLD_NOW);
	if (!lib)
		lib = dlopen("libhunspell.so", RTLD_NOW);
	if (!lib)
		return 0;
	hsCreate = (Hunhandle *(*)(const char *, const char *))dlsym(lib, "Hunspell_create");
	hsSpell = (int (*)(Hunhandle *, const char *))dlsym(lib, "Hunspell_spell");
	hsSuggest = (int (*)(Hunhandle *, char ***, const char *))dlsym(lib, "Hunspell_suggest");
	hsFree = (void (*)(Hunhandle *, char ***, int))dlsym(lib, "Hunspell_free_list");
	hsAdd = (int (*)(Hunhandle *, const char *))dlsym(lib, "Hunspell_add");
	if (!hsCreate || !hsSpell || !hsSuggest || !hsFree)
		return 0;
	/* the language you read WMQtt in: es_ES.UTF-8 -> es_ES, then es, then English */
	char lang[32] = "", tries[3][32];
	const char *env = getenv("LC_ALL");
	if (!env || !*env)
		env = getenv("LC_MESSAGES");
	if (!env || !*env)
		env = getenv("LANG");
	if (env)
		snprintf(lang, sizeof lang, "%.*s", (int)strcspn(env, ".@"), env);
	snprintf(tries[0], sizeof tries[0], "%s", lang);
	snprintf(tries[1], sizeof tries[1], "%.2s", lang);
	snprintf(tries[2], sizeof tries[2], "en_US");
	static const char *dirs[] = { "/usr/share/hunspell", "/usr/share/myspell/dicts", "/usr/share/myspell", "/usr/local/share/hunspell" };
	for (int t = 0; t < 3 && !speller; t++)
		for (size_t d = 0; t[tries][0] && d < sizeof dirs / sizeof dirs[0] && !speller; d++) {
			char aff[300], dic[300];
			snprintf(aff, sizeof aff, "%s/%s.aff", dirs[d], tries[t]);
			snprintf(dic, sizeof dic, "%s/%s.dic", dirs[d], tries[t]);
			if (!access(aff, R_OK) && !access(dic, R_OK))
				speller = hsCreate(aff, dic);
		}
	if (speller && hsAdd) {	/* your own words */
		char path[700], line[80];
		wordsPath(path, sizeof path);
		FILE *f = fopen(path, "r");
		while (f && fgets(line, sizeof line, f)) {
			line[strcspn(line, "\r\n")] = 0;
			if (*line)
				hsAdd(speller, line);
		}
		if (f)
			fclose(f);
	}
	return speller != NULL;
}

/* the words of a line worth checking: not commands, links, names, codes or numbers */
static int nextWord(const char *s, size_t *at, char *w, size_t n)
{
	size_t i = *at;
	while (s[i]) {
		while (s[i] == ' ' || s[i] == '\t')
			i++;
		size_t st = i;
		while (s[i] && s[i] != ' ' && s[i] != '\t')
			i++;
		size_t en = i;
		*at = i;
		if (en == st)
			break;
		char tok[128];
		snprintf(tok, sizeof tok, "%.*s", (int)(en - st), s + st);
		if (strchr("@#:/*_`", tok[0]) || strstr(tok, "://") || !strncasecmp(tok, "www.", 4) || strchr(tok, '@'))
			continue;
		/* trim punctuation around it */
		char *b = tok, *e = tok + strlen(tok);
		while (*b && !isalpha((unsigned char)*b) && (unsigned char)*b < 0x80)
			b++;
		while (e > b && !isalpha((unsigned char)e[-1]) && (unsigned char)e[-1] < 0x80)
			e--;
		*e = 0;
		if (strlen(b) < 2 || strlen(b) >= n)
			continue;
		int odd = 0, upper = 0;
		for (char *q = b; *q; q++) {
			if (isdigit((unsigned char)*q) || strchr("/._=+<>{}[]()|\\", *q))
				odd = 1;
			if (isupper((unsigned char)*q))
				upper++;
		}
		if (odd || (upper == (int)strlen(b) && strlen(b) <= 5))	/* LOL, NASA */
			continue;
		scopy(w, n, b);
		return 1;
	}
	return 0;
}

static void spellScan(const char *text)
{
	nbad = 0;
	if (!prefSpell || !text || text[0] == '/' || !spellReady())
		return;
	size_t at = 0;
	char w[64];
	while (nbad < 8 && nextWord(text, &at, w, sizeof w)) {
		if (hsSpell(speller, w))
			continue;
		int dup = 0;
		for (int i = 0; i < nbad; i++)
			dup |= !strcmp(badWord[i], w);
		if (dup)
			continue;
		char **list = NULL;
		int ns = hsSuggest(speller, &list, w);
		scopy(badWord[nbad], sizeof badWord[0], w);
		scopy(badFix[nbad], sizeof badFix[0], ns > 0 ? list[0] : "");
		if (list)
			hsFree(speller, &list, ns);
		nbad++;
	}
}

/* called from the timer: the hint above the input follows what you type */
static void spellUpdate(void)
{
	if (!lblSpell)
		return;
	char *t = WMGetTextFieldText(input);
	if (!t)
		return;
	if (strcmp(t, spellSeen)) {
		scopy(spellSeen, sizeof spellSeen, t);
		spellScan(t);
		char hint[400] = "";
		for (int i = 0; i < nbad && strlen(hint) < 300; i++)
			snprintf(hint + strlen(hint), sizeof hint - strlen(hint), "%s%s%s%s", i ? ", " : _("Spelling: "),
				 badWord[i], *badFix[i] ? " \xe2\x86\x92 " : "", badFix[i]);
		if (nbad == 1)
			strncat(hint, _("  (Message > Fix spelling)"), sizeof hint - strlen(hint) - 1);
		WMSetLabelText(lblSpell, hint);
	}
	wfree(t);
}

/* replace every whole-word wrong with right in s */
static void replaceWord(char *s, size_t n, const char *wrong, const char *right)
{
	char out[2048] = "";
	size_t wl = strlen(wrong);
	for (const char *p = s; *p; ) {
		const char *hit = strstr(p, wrong);
		if (!hit) {
			snprintf(out + strlen(out), sizeof out - strlen(out), "%s", p);
			break;
		}
		int before = hit == s || !(isalnum((unsigned char)hit[-1]) || (unsigned char)hit[-1] >= 0x80);
		int after = !(isalnum((unsigned char)hit[wl]) || (unsigned char)hit[wl] >= 0x80);
		/* not inside a link, @name, #room or :code: (the words the checker skips too) */
		const char *ts = hit, *te = hit;
		while (ts > s && ts[-1] != ' ' && ts[-1] != '\t')
			ts--;
		while (*te && *te != ' ' && *te != '\t')
			te++;
		char tok[256];
		snprintf(tok, sizeof tok, "%.*s", (int)(te - ts), ts);
		int skip = strchr("@#:/*_`", tok[0]) || strstr(tok, "://") || !strncasecmp(tok, "www.", 4) || strchr(tok, '@');
		snprintf(out + strlen(out), sizeof out - strlen(out), "%.*s%s", (int)(hit - p), p, before && after && !skip ? right : wrong);
		p = hit + wl;
	}
	scopy(s, n, out);
}

static volatile int spellDone;

static void spellButton(WMWidget *w, void *data)
{
	(void)w;
	*(int *)data = 1;
	spellDone = 1;
}

static void fixSpelling(void)
{
	char *t = WMGetTextFieldText(input);
	if (!t)
		return;
	char text[2048];
	scopy(text, sizeof text, t);
	wfree(t);
	if (!spellReady()) {
		WMRunAlertPanel(scr, win, _("Fix spelling"), _("Spell checking needs hunspell and a dictionary\n(on Debian: apt install libhunspell-1.7-0 hunspell-en-us)."),
				_("OK"), NULL, NULL);
		return;
	}
	int saved = prefSpell;
	prefSpell = 1;
	spellScan(text);
	prefSpell = saved;
	if (!nbad) {
		WMRunAlertPanel(scr, win, _("Fix spelling"), _("No spelling mistakes found."), _("OK"), NULL, NULL);
		return;
	}
	int n = nbad;
	char words[8][64];
	memcpy(words, badWord, sizeof words);
	WMWindow *p = WMCreatePanelWithStyleForWindow(win, "spelling", WMTitledWindowMask);
	WMSetWindowTitle(p, _("Fix spelling"));
	WMResizeWidget(p, 380, 30 + n * 30 + 50);
	WMPopUpButton *pops[8];
	int counts[8];
	for (int i = 0; i < n; i++) {
		WMLabel *l = WMCreateLabel(p);
		WMSetLabelText(l, words[i]);
		WMMoveWidget(l, 14, 20 + i * 30);
		WMResizeWidget(l, 130, 20);
		pops[i] = WMCreatePopUpButton(p);
		WMMoveWidget(pops[i], 150, 18 + i * 30);
		WMResizeWidget(pops[i], 216, 22);
		char keep[100];
		snprintf(keep, sizeof keep, _("keep \"%s\""), words[i]);
		WMAddPopUpButtonItem(pops[i], keep);
		char **list = NULL;
		int ns = hsSuggest(speller, &list, words[i]);
		for (int k = 0; k < ns && k < 10; k++)
			WMAddPopUpButtonItem(pops[i], list[k]);
		counts[i] = ns < 10 ? ns : 10;
		if (list)
			hsFree(speller, &list, ns);
		WMAddPopUpButtonItem(pops[i], _("add to my words"));
		WMSetPopUpButtonSelectedItem(pops[i], counts[i] ? 1 : 0);
	}
	int ok = 0, cancel = 0;
	WMButton *bc = WMCreateCommandButton(p);
	WMSetButtonText(bc, _("Cancel"));
	WMMoveWidget(bc, 196, 30 + n * 30 + 10);
	WMResizeWidget(bc, 80, 24);
	WMSetButtonAction(bc, spellButton, &cancel);
	WMButton *bo = WMCreateCommandButton(p);
	WMSetButtonText(bo, _("Fix"));
	WMMoveWidget(bo, 286, 30 + n * 30 + 10);
	WMResizeWidget(bo, 80, 24);
	WMSetButtonAction(bo, spellButton, &ok);
	WMRealizeWidget(p);
	WMMapSubwidgets(p);
	WMMapWidget(p);
	spellDone = 0;
	runPanel(&spellDone);
	if (ok) {
		for (int i = 0; i < n; i++) {
			int sel = WMGetPopUpButtonSelectedItem(pops[i]);
			if (sel == counts[i] + 1) {	/* add to my words */
				char path[700];
				wordsPath(path, sizeof path);
				FILE *f = fopen(path, "a");
				if (f) {
					fprintf(f, "%s\n", words[i]);
					fclose(f);
				}
				if (hsAdd)
					hsAdd(speller, words[i]);
			} else if (sel > 0) {
				char *right = WMGetPopUpButtonItem(pops[i], sel);
				if (right)
					replaceWord(text, sizeof text, words[i], right);
			}
		}
		WMSetTextFieldText(input, text);
		spellSeen[0] = 0;
	}
	WMDestroyWidget(p);
}

/* network pump: libmosquitto runs inside the WINGs event loop, no threads */
static void tick(void *d)
{
	(void)d;
	static time_t lastSec, lastMark;
	if (gotSignal)
		quit();
	spellUpdate();
	if (keyWarnPending) {
		keyWarnPending = 0;
		keyWarning();
	}
	if (archConv && archConv->n != archLastN)	/* the archive's lines arriving */
		archRender();
	if (markRead && time(NULL) - lastMark >= 2) {
		markRead = 0;
		lastMark = time(NULL);
		for (int i = 0; i < nconvs; i++)
			if (seen(convs[i]))
				wq_seen(convs[i]);
	}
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
	wq_loop();
	while (waitpid(-1, NULL, WNOHANG) > 0)	/* sound players and notifications that finished */
		;
	static int beat;
	if (wireShown && wireDirty && ++beat % 5 == 0)
		renderWire();
	time_t now = time(NULL);
	if (now != lastSec) {
		lastSec = now;
		for (int k = 0; k < nconvs; k++) {	/* count burning messages down wherever they show */
			Conv *c = convs[k];
			int burning = 0;
			if (c != cur && !(DET(c) && DET(c)->shown))
				continue;
			for (int i = 0; i < c->n; i++)
				burning |= c->m[i].burnAt != 0 && c->m[i].burnAt >= now - 1;
			if (burning)
				redraw(c);
		}
		int rec = wm_recording();
		if (rec >= VOICE_MAX)
			voiceStopSend();	/* long enough: send what there is */
		else if (rec >= 0) {
			char b[120];
			snprintf(b, sizeof b, "\xe2\x97\x8f Recording %d:%02d for %s%s  -  Message > Stop and send", rec / 60, rec % 60,
				 recConv && recConv->isRoom ? "#" : "", recConv ? recConv->name : "");
			WMSetLabelText(lblTyping, b);
		} else if (cur && cur->typingUntil > now) {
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
	for (int i = 1; i < argc; i++)
		if (!strcmp(argv[i], "--version")) {
			printf("wmqtt %s\n", WQ_VERSION);
			return 0;
		}
	setlocale(LC_ALL, "");
	bindtextdomain("wmqtt", LOCALEDIR);
	bind_textdomain_codeset("wmqtt", "UTF-8");
	textdomain("wmqtt");
	setlocale(LC_NUMERIC, "C");	/* settings and numbers on the wire keep their dot */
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
	fItalic = WMCreateFont(scr, "sans-serif:slant=100:pixelsize=12");	/* fontconfig's name for italic */
	if (!fItalic)
		fItalic = WMCopyFontWithStyle(scr, fNorm, WFSItalic);
	if (!fItalic)
		fItalic = fNorm;
	cBlack = rgb(0, 0, 0);
	cGray = rgb(105, 105, 110);
	cMine = rgb(30, 70, 150);
	cSys = rgb(90, 90, 120);
	cBurn = rgb(170, 60, 20);
	cIn = rgb(20, 105, 60);
	cOut = rgb(30, 70, 150);
	cLink = rgb(20, 60, 200);
	cCode = rgb(120, 30, 80);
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

	if (wq_storage_locked()) {	/* a local passphrase protects keys and history */
		int ok = 0;
		for (int tries = 0; tries < 3 && !ok; tries++) {
			char *pw = askSecret(_("Unlock WMQtt"), tries ? _("Wrong passphrase. Local passphrase:") : _("Local passphrase:"));
			if (!pw)
				return 0;
			ok = wq_storage_unlock(pw);
			memset(pw, 0, strlen(pw));
			wfree(pw);
		}
		if (!ok)
			return 1;
	}
	if (!wq_init(NULL)) {
		WMRunAlertPanel(scr, NULL, _("WMQtt"), _("Your identity file (~/GNUstep/Library/WMQtt/identity.key) cannot be read."), _("Quit"), NULL, NULL);
		return 1;
	}
	loadDefaults();
	wq_set_space(cfgSpace, NULL);
	if (!nconvs)
		wq_room("general")->joined = 1;
	cur = convs[0];

	/* main window */
	win = WMCreateWindow(scr, "wmqtt");
	WMSetWindowTitle(win, _("WMQtt"));
	WMSetWindowMiniwindowTitle(win, _("WMQtt"));
	WMResizeWidget(win, 760, 480);
	WMSetWindowMinSize(win, 560, 320);
	WMSetWindowCloseAction(win, closeMain, NULL);
	lblRooms = label(win, fBold, cBlack);
	WMSetLabelText(lblRooms, _("Rooms and chats"));
	lblPeople = label(win, fBold, cBlack);
	WMSetLabelText(lblPeople, _("People"));
	convList = WMCreateList(win);
	WMSetListAction(convList, selectConv, NULL);
	WMSetListDoubleAction(convList, joinFromList, NULL);
	peopleList = WMCreateList(win);
	WMSetListDoubleAction(peopleList, dmFromList, NULL);
	connBtn = WMCreateCommandButton(win);
	WMSetButtonAction(connBtn, connButton, NULL);
	wireBtn = WMCreateCommandButton(win);
	WMSetButtonText(wireBtn, _("Wire"));
	WMSetButtonAction(wireBtn, showWire, NULL);
	lblHead = label(win, fBold, cBlack);
	lblPath = label(win, fSmall, cGray);
	lblPin = label(win, fSmall, cBurn);
	lblTyping = label(win, fSmall, cGray);
	lblSpell = label(win, fSmall, WMCreateRGBColor(scr, 0xb000, 0x2000, 0x2000, True));
	WMSetLabelTextAlignment(lblSpell, WARight);
	lblStatus = label(win, fSmall, cBlack);
	WMSetLabelRelief(lblStatus, WRSunken);
	chat = WMCreateText(win);
	WMCreateEventHandler(WMWidgetView(chat), ButtonReleaseMask, linkClick, chat);	/* double-click a link to open it */
	WMSetTextHasVerticalScroller(chat, True);
	WMSetTextEditable(chat, False);
	WMSetTextRelief(chat, WRSunken);
	input = WMCreateTextField(win);
	WMSetTextFieldDelegate(input, &inputDelegate);
	keepPop = WMCreatePopUpButton(win);
	WMAddPopUpButtonItem(keepPop, _("Keep"));
	WMAddPopUpButtonItem(keepPop, _("Burn in 15 s"));
	WMAddPopUpButtonItem(keepPop, _("Burn in 1 min"));
	WMAddPopUpButtonItem(keepPop, _("Burn in 10 min"));
	WMSetPopUpButtonSelectedItem(keepPop, 0);
	WMSetPopUpButtonAction(keepPop, keepPicked, NULL);
	sendBtn = WMCreateCommandButton(win);
	WMSetButtonText(sendBtn, _("Send"));
	WMSetButtonAction(sendBtn, sendInput, NULL);
	WMSetViewNotifySizeChanges(WMWidgetView(win), True);
	WMAddNotificationObserver(layout, NULL, WMViewSizeDidChangeNotification, WMWidgetView(win));

	/* wire inspector */
	wireWin = WMCreateWindow(scr, "wire");
	WMSetWindowTitle(wireWin, _("WMQtt wire inspector"));
	WMResizeWidget(wireWin, 620, 340);
	WMSetWindowCloseAction(wireWin, hideWire, NULL);
	lblCaps = label(wireWin, fSmall, cBlack);
	WMSetLabelText(lblCaps, _("Broker capabilities appear here after CONNACK."));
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

	wq_hooks.msg = hookMsg;
	wq_hooks.changed = hookChanged;
	wq_hooks.lists = hookLists;
	wq_hooks.status = hookStatus;
	wq_hooks.connected = hookConnected;
	wq_hooks.joined = hookJoined;
	wq_hooks.left = hookLeft;
	wq_hooks.event = hookEvent;
	findPlayer();
	refreshLists();
	updateHeader();
	updateStatus();
	renderChat();
	WMSetFocusToWidget(input);
	WMAddPersistentTimerHandler(40, tick, NULL);
	signal(SIGTERM, onSignal);
	signal(SIGINT, onSignal);

	WMUserDefaults *ud = WMGetStandardUserDefaults();
	serverChosen |= WMGetUDStringForKey(ud, "Host") != NULL;
	if (WMGetUDStringForKey(ud, "Host") && !WMGetUDBoolForKey(ud, "Encrypted")) {
		mqttStart();	/* known broker: reconnect and collect what was queued */
		if (prefStartHidden)
			hideSoon = 15;
	} else if (WMGetUDStringForKey(ud, "Host") || !firstRun())
		showConnect();	/* the space passphrase is needed again, or another server */
	WMScreenMainLoop(scr);
	return 0;
}
