/*
 * wmqtt-dock - a Window Maker dockapp for WMQtt: unread counts at a glance.
 *
 * A 64x64 tile for the Dock or Clip showing the rooms and direct chats with
 * unread messages.  It connects as a quiet extra computer of your identity
 * (never in anyone's people list, writes no history), reads the window
 * client's settings from ~/GNUstep/Defaults/WMQtt, and its counts drop as you
 * read in the window client on any of your computers.  Double-click opens
 * WMQtt; right-click shows every joined room, also those with nothing new.
 *
 *   wmqtt-dock &        broker password in WMQTT_PASSWORD, if the broker needs one
 *   wmqtt-dock -e "wmqtt-term"   what a double-click starts (default: wmqtt)
 */
#define _GNU_SOURCE
#include "wmqtt-core.h"
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static char cfgHost[128] = "localhost", cfgUser[64], cfgCA[256];
static int cfgPort = 1883, cfgTLS;
static char cfgRooms[16][40];
static int ncfgRooms;

static void unquote(char *v)
{
	size_t n = strlen(v);
	while (n && (v[n - 1] == ';' || isspace((unsigned char)v[n - 1])))
		v[--n] = 0;
	if (n >= 2 && v[0] == '"' && v[n - 1] == '"') {
		memmove(v, v + 1, n - 2);
		v[n - 2] = 0;
	}
}

/* just enough of the GNUstep property list format for ~/GNUstep/Defaults/WMQtt */
static void readDefaults(void)
{
	char path[600], line[600];
	const char *root = getenv("GNUSTEP_USER_ROOT");
	if (root && *root)
		snprintf(path, sizeof path, "%s/Defaults/WMQtt", root);
	else
		snprintf(path, sizeof path, "%s/GNUstep/Defaults/WMQtt", getenv("HOME") ? getenv("HOME") : ".");
	FILE *f = fopen(path, "r");
	int inRooms = 0;
	while (f && fgets(line, sizeof line, f)) {
		char *s = line;
		while (isspace((unsigned char)*s))
			s++;
		if (inRooms) {
			if (*s == ')') {
				inRooms = 0;
				continue;
			}
			char r[40];
			s[strcspn(s, ",\n")] = 0;
			unquote(s);
			level(r, sizeof r, s, 1);
			if (*r && ncfgRooms < 16)
				scopy(cfgRooms[ncfgRooms++], sizeof cfgRooms[0], r);
			continue;
		}
		char *eq = strchr(s, '=');
		if (!eq)
			continue;
		*eq = 0;
		char key[64], *v = eq + 1;
		scopy(key, sizeof key, s);
		for (char *k = key + strlen(key); k > key && isspace((unsigned char)k[-1]); )
			*--k = 0;
		while (isspace((unsigned char)*v))
			v++;
		v[strcspn(v, "\n")] = 0;
		if (!strcmp(key, "Rooms")) {
			inRooms = strchr(v, '(') && !strchr(v, ')');
			char *o = strchr(v, '('), *c = strchr(v, ')');
			if (o && c) {	/* all on one line */
				*c = 0;
				char *save = NULL;
				for (char *t = strtok_r(o + 1, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
					char r[40], tmp[60];
					scopy(tmp, sizeof tmp, t);
					while (*tmp == ' ')
						memmove(tmp, tmp + 1, strlen(tmp));
					unquote(tmp);
					level(r, sizeof r, tmp, 1);
					if (*r && ncfgRooms < 16)
						scopy(cfgRooms[ncfgRooms++], sizeof cfgRooms[0], r);
				}
			}
			continue;
		}
		unquote(v);
		if (!strcmp(key, "Host"))
			scopy(cfgHost, sizeof cfgHost, v);
		else if (!strcmp(key, "Port"))
			cfgPort = atoi(v) > 0 ? atoi(v) : 1883;
		else if (!strcmp(key, "TLS"))
			cfgTLS = !strcasecmp(v, "YES");
		else if (!strcmp(key, "CAFile"))
			scopy(cfgCA, sizeof cfgCA, v);
		else if (!strcmp(key, "Username"))
			scopy(cfgUser, sizeof cfgUser, v);
		else if (!strcmp(key, "Nick"))
			scopy(myNick, sizeof myNick, v);
		else if (!strcmp(key, "Space"))
			level(cfgSpace, sizeof cfgSpace, v, 1);
	}
	if (f)
		fclose(f);
}

static Display *dpy;
static Window win, icon;
static GC gc;
static XFontStruct *font;
static unsigned long cBack, cFrame, cText, cDim, cHot, cOk, cBad;
static int dirty = 1, showAll;
static const char *launch = "wmqtt";

static unsigned long color(const char *name, unsigned long fallback)
{
	XColor c, exact;
	return XAllocNamedColor(dpy, DefaultColormap(dpy, DefaultScreen(dpy)), name, &c, &exact) ? c.pixel : fallback;
}

/* what arrived after the read mark that any of your computers last set */
static int unreadOf(const Conv *c)
{
	int n = 0;
	for (int i = 0; i < c->n; i++)
		if (!c->m[i].mine && !c->m[i].sys && !c->m[i].deleted && c->m[i].ts > c->readTs)
			n++;
	return n;
}

static int countAll(void)
{
	int n = 0;
	for (int i = 0; i < nconvs; i++)
		n += unreadOf(convs[i]);
	return n;
}

static void text(int x, int y, unsigned long col, const char *s)
{
	XSetForeground(dpy, gc, col);
	XDrawString(dpy, icon, gc, x, y, s, (int)strlen(s));
}

static void draw(void)
{
	char buf[40];
	XSetForeground(dpy, gc, cBack);
	XFillRectangle(dpy, icon, gc, 0, 0, 64, 64);
	XSetForeground(dpy, gc, cFrame);	/* the sunken LCD of classic dockapps */
	XDrawLine(dpy, icon, gc, 3, 3, 60, 3);
	XDrawLine(dpy, icon, gc, 3, 3, 3, 60);
	XSetForeground(dpy, gc, color("#e8e8e8", WhitePixel(dpy, 0)));
	XDrawLine(dpy, icon, gc, 4, 60, 60, 60);
	XDrawLine(dpy, icon, gc, 60, 4, 60, 60);
	int total = countAll();
	XSetForeground(dpy, gc, connState == 2 ? (wq_no_access() ? cBad : cOk) : cBad);
	XFillArc(dpy, icon, gc, 7, 7, 6, 6, 0, 360 * 64);
	snprintf(buf, sizeof buf, "MQTT %d", total);
	text(16, 13, total ? cHot : cText, buf);
	XSetForeground(dpy, gc, cDim);
	XDrawLine(dpy, icon, gc, 6, 16, 57, 16);
	/* conversations, the ones with most unread first */
	Conv *order[128];
	int cnt[128], n = 0;
	for (int i = 0; i < nconvs && n < 128; i++) {
		int u = unreadOf(convs[i]);
		if (u || (showAll && convs[i]->isRoom && convs[i]->joined)) {
			order[n] = convs[i];
			cnt[n++] = u;
		}
	}
	for (int i = 1; i < n; i++) {
		Conv *t = order[i];
		int tu = cnt[i], j = i;
		for (; j > 0 && cnt[j - 1] < tu; j--) {
			order[j] = order[j - 1];
			cnt[j] = cnt[j - 1];
		}
		order[j] = t;
		cnt[j] = tu;
	}
	int y = 26;
	for (int i = 0; i < n && y <= 58; i++, y += 10) {
		char name[12];
		snprintf(name, sizeof name, "%s%.6s", order[i]->isRoom ? "#" : "@", order[i]->name);
		text(7, y, cnt[i] ? cText : cDim, name);
		snprintf(buf, sizeof buf, "%d", cnt[i]);
		text(57 - XTextWidth(font, buf, (int)strlen(buf)), y, cnt[i] ? cHot : cDim, buf);
	}
	if (!n)
		text(7, 36, cDim, connState == 2 ? (wq_no_access() ? "no access" : "all read") : "offline");
	XFlush(dpy);
	dirty = 0;
}

static void hookLists(void)
{
	dirty = 1;
}

static void hookMsg(Conv *c, Msg *m, int live)
{
	(void)c; (void)m; (void)live;
	dirty = 1;
}

static void hookStatus(void)
{
	dirty = 1;
}

static void startClient(void)
{
	if (fork() == 0) {
		setsid();
		if (fork() == 0) {
			execlp("/bin/sh", "sh", "-c", launch, (char *)NULL);	/* the user's own command, like a Dock entry */
			_exit(127);
		}
		_exit(0);
	}
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
}

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--version")) {
			printf("wmqtt-dock %s\n", WQ_VERSION);
			return 0;
		} else if (!strcmp(argv[i], "-e") && i + 1 < argc)
			launch = argv[++i];
		else {
			fprintf(stderr, "usage: wmqtt-dock [-e command]   (WMQTT_PASSWORD, WMQTT_PHRASE, WMQTT_LOCAL_PHRASE as needed)\n");
			return 2;
		}
	}
	dpy = XOpenDisplay(NULL);
	if (!dpy) {
		fprintf(stderr, "wmqtt-dock: cannot open the display\n");
		return 1;
	}
	signal(SIGPIPE, SIG_IGN);
	mosquitto_lib_init();
	if (wq_storage_locked() && !wq_storage_unlock(getenv("WMQTT_LOCAL_PHRASE") ? getenv("WMQTT_LOCAL_PHRASE") : "")) {
		fprintf(stderr, "wmqtt-dock: your files are protected: set WMQTT_LOCAL_PHRASE\n");
		return 1;
	}
	readDefaults();
	scopy(wq_device_tag, sizeof wq_device_tag, "dock");	/* a computer of its own next to the window client */
	if (!wq_init(NULL)) {
		fprintf(stderr, "wmqtt-dock: cannot read your identity\n");
		return 1;
	}
	wq_set_space(*cfgSpace ? cfgSpace : "lobby", getenv("WMQTT_PHRASE"));
	wq_quiet = 1;
	wq_keep_history = 0;
	wq_want_history = 0;
	wq_claim_name = 0;
	wq_share_rooms = 0;
	wq_hooks.lists = hookLists;
	wq_hooks.msg = hookMsg;
	wq_hooks.status = hookStatus;
	for (int i = 0; i < ncfgRooms; i++)
		wq_room(cfgRooms[i])->joined = 1;
	if (!ncfgRooms)
		wq_room("general")->joined = 1;
	wq_start(cfgHost, cfgPort, cfgTLS, *cfgCA ? cfgCA : NULL, *cfgUser ? cfgUser : NULL, getenv("WMQTT_PASSWORD"), 0);

	int scr = DefaultScreen(dpy);
	Window root = RootWindow(dpy, scr);
	cBack = color("#202424", BlackPixel(dpy, scr));
	cFrame = color("#606060", BlackPixel(dpy, scr));
	cText = color("#20e8a0", WhitePixel(dpy, scr));
	cDim = color("#287058", WhitePixel(dpy, scr));
	cHot = color("#ffc030", WhitePixel(dpy, scr));
	cOk = color("#30e040", WhitePixel(dpy, scr));
	cBad = color("#e04030", WhitePixel(dpy, scr));
	win = XCreateSimpleWindow(dpy, root, 0, 0, 64, 64, 0, 0, cBack);
	icon = XCreateSimpleWindow(dpy, root, 0, 0, 64, 64, 0, 0, cBack);
	XClassHint ch = { "wmqtt-dock", "DockApp" };
	XSetClassHint(dpy, win, &ch);
	XSetClassHint(dpy, icon, &ch);
	XWMHints wh = { 0 };
	wh.flags = StateHint | IconWindowHint | WindowGroupHint | IconPositionHint;
	wh.initial_state = WithdrawnState;	/* what makes Window Maker dock it */
	wh.icon_window = icon;
	wh.window_group = win;
	XSetWMHints(dpy, win, &wh);
	XSetCommand(dpy, win, argv, argc);
	XStoreName(dpy, win, "wmqtt-dock");
	XSelectInput(dpy, icon, ExposureMask | ButtonPressMask);
	XSelectInput(dpy, win, ExposureMask | ButtonPressMask);
	gc = XCreateGC(dpy, icon, 0, NULL);
	font = XLoadQueryFont(dpy, "-misc-fixed-medium-r-*-*-10-*-*-*-*-*-*-*");
	if (!font)
		font = XLoadQueryFont(dpy, "fixed");
	if (font)
		XSetFont(dpy, gc, font->fid);
	XMapWindow(dpy, win);

	Time lastClick = 0;
	struct timeval lastDraw = { 0, 0 };
	for (;;) {
		while (XPending(dpy)) {
			XEvent ev;
			XNextEvent(dpy, &ev);
			if (ev.type == Expose)
				dirty = 1;
			else if (ev.type == ButtonPress && ev.xbutton.button == Button1) {
				if (ev.xbutton.time - lastClick < 400)
					startClient();
				lastClick = ev.xbutton.time;
			} else if (ev.type == ButtonPress && ev.xbutton.button == Button3) {
				showAll = !showAll;
				dirty = 1;
			}
		}
		wq_loop();
		struct timeval now;
		gettimeofday(&now, NULL);
		if (dirty || now.tv_sec - lastDraw.tv_sec >= 2) {	/* the dot follows the connection too */
			draw();
			lastDraw = now;
		}
		usleep(30000);
	}
}
