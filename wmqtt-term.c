/*
 * wmqtt-term - the WMQtt chat in a terminal, for servers and machines without X.
 *
 * Same protocol, identity, history and settings as the Window Maker client:
 * it reads ~/GNUstep/Defaults/WMQtt for the broker, nickname, space and rooms,
 * and keeps history in ~/GNUstep/Library/WMQtt.  Run one client per identity
 * at a time; starting a second one takes the session over from the first.
 *
 *   wmqtt-term [-h host] [-p port] [-u user] [--tls] [--cafile file] [-s space] [-n nick]
 *   Passwords: WMQTT_PASSWORD (broker) and WMQTT_PHRASE (space), or asked for.
 *
 * Keys: Enter sends, Tab / Ctrl-N next conversation, Ctrl-P previous,
 *       PgUp / PgDn scroll, Ctrl-L redraw, Ctrl-C or /quit leaves.
 */
#define _GNU_SOURCE
#define _XOPEN_SOURCE_EXTENDED 1
#include "wmqtt-core.h"
#include "wmqtt-media.h"

#include <ctype.h>
#include <locale.h>
#include <ncurses.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <wchar.h>

static int dirty = 1, scrollBack, quitNow;
static wchar_t inbuf[1024];
static int inlen, incur;
static volatile sig_atomic_t gotSignal, resized;

/* ---------------------------------------------- settings shared with the GUI */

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

/* ------------------------------------------------------------------ drawing */

enum { C_SYS = 1, C_MINE, C_WARN, C_DIM, C_BAR, C_REACT, C_NICK0 };

static void colors(void)
{
	if (!has_colors())
		return;
	start_color();
	use_default_colors();
	init_pair(C_SYS, COLOR_CYAN, -1);
	init_pair(C_MINE, COLOR_BLUE, -1);
	init_pair(C_WARN, COLOR_RED, -1);
	init_pair(C_DIM, COLOR_WHITE, -1);
	init_pair(C_BAR, COLOR_BLACK, COLOR_CYAN);
	init_pair(C_REACT, COLOR_MAGENTA, -1);
	short nc[] = { COLOR_RED, COLOR_GREEN, COLOR_YELLOW, COLOR_MAGENTA, COLOR_CYAN, COLOR_BLUE };
	for (int i = 0; i < 6; i++)
		init_pair((short)(C_NICK0 + i), nc[i], -1);
}

static Conv *recConv;	/* where the voice note being recorded goes */

/* one display line: pieces of text with an attribute each */
typedef struct {
	wchar_t *text;
	attr_t attr;
	short pair;
} Piece;

#define MAXLINES 4000
static struct { Piece p[32]; int np; } dl[MAXLINES];
static int ndl;

static void dlReset(void)
{
	for (int i = 0; i < ndl; i++)
		for (int j = 0; j < dl[i].np; j++)
			free(dl[i].p[j].text);
	ndl = 0;
}

static wchar_t *wide(const char *s)
{
	size_t n = mbstowcs(NULL, s, 0);
	if (n == (size_t)-1) {	/* not valid in this locale: keep the ASCII */
		wchar_t *w = calloc(strlen(s) + 1, sizeof(wchar_t));
		for (size_t i = 0, j = 0; s[i]; i++)
			if ((unsigned char)s[i] < 128)
				w[j++] = (wchar_t)s[i];
		return w;
	}
	wchar_t *w = calloc(n + 1, sizeof(wchar_t));
	mbstowcs(w, s, n + 1);
	for (size_t i = 0; i < n; i++)
		if (w[i] < 32 || w[i] == 127)
			w[i] = L' ';
	return w;
}

/* lay out one message as pieces and wrap it at width w */
static void addWrapped(Piece *pieces, int np, int w)
{
	int col = 0;
	if (ndl >= MAXLINES)
		return;
	dl[ndl].np = 0;
	for (int i = 0; i < np; i++) {
		wchar_t *t = pieces[i].text;
		size_t len = wcslen(t), start = 0;
		while (start < len || (len == 0 && start == 0)) {
			size_t end = start;
			int width = col;
			while (end < len) {
				int cw = wcwidth(t[end]);
				if (cw < 0)
					cw = 1;
				if (width + cw > w)
					break;
				width += cw;
				end++;
			}
			if (end < len && end > start) {	/* break at a space when there is one */
				size_t sp = end;
				while (sp > start && t[sp] != L' ')
					sp--;
				if (sp > start)
					end = sp + 1;
			}
			if (dl[ndl].np < 32) {
				Piece *q = &dl[ndl].p[dl[ndl].np++];
				q->text = calloc(end - start + 1, sizeof(wchar_t));
				wcsncpy(q->text, t + start, end - start);
				q->attr = pieces[i].attr;
				q->pair = pieces[i].pair;
			}
			for (size_t k = start; k < end; k++) {
				int cw = wcwidth(t[k]);
				col += cw < 0 ? 1 : cw;
			}
			start = end;
			if (start < len || len == 0) {
				if (len == 0)
					break;
				if (++ndl >= MAXLINES)
					return;
				dl[ndl].np = 0;
				col = 2;	/* continuation lines are indented */
				Piece *q = &dl[ndl].p[dl[ndl].np++];
				q->text = wcsdup(L"  ");
				q->attr = 0;
				q->pair = 0;
			}
		}
		free(t);
	}
	ndl++;
}

/* *bold* _italic_ `code` and links, as pieces with their own attributes */
static int isLink(const char *p)
{
	return !strncmp(p, "http://", 7) || !strncmp(p, "https://", 8);
}

static void richPieces(const char *s, Piece *p, int *np, int max)
{
	const char *q = s, *run = s;
	char tmp[2000];
	while (*q && *np < max - 2) {
		const char *end = NULL;
		attr_t at = 0;
		short pair = 0;
		int edge = q == s || strchr(" (['\"", q[-1]);
		int link = 0;
		if (edge && isLink(q)) {
			end = q + strcspn(q, " \t<>\"");
			while (end > q + 8 && strchr(".,;:!?)'", end[-1]))
				end--;
			at = A_UNDERLINE;
			pair = C_MINE;
			link = 1;
		} else if (*q == '`' && (end = strchr(q + 1, '`')) && end > q + 1) {
			at = A_BOLD;
			pair = C_REACT;
		} else if ((*q == '*' || *q == '_') && edge && q[1] && q[1] != ' ' && q[1] != *q) {
			const char *e = strchr(q + 1, *q);
			if (e && e[-1] != ' ' && (!e[1] || strchr(" .,;:!?)'\"", e[1]))) {
				end = e;
				at = *q == '*' ? A_BOLD : A_ITALIC;
			}
		}
		if (!end) {
			q++;
			continue;
		}
		if (q > run) {
			snprintf(tmp, sizeof tmp, "%.*s", (int)(q - run), run);
			p[(*np)++] = (Piece){ wide(tmp), 0, 0 };
		}
		snprintf(tmp, sizeof tmp, "%.*s", link ? (int)(end - q) : (int)(end - q - 1), link ? q : q + 1);
		p[(*np)++] = (Piece){ wide(tmp), at, pair };
		q = link ? end : end + 1;
		run = q;
	}
	p[(*np)++] = (Piece){ wide(run), 0, 0 };
}

static void layoutConv(Conv *c, int w)
{
	dlReset();
	if (!c)
		return;
	time_t now = time(NULL);
	for (int i = c->n > 600 ? c->n - 600 : 0; i < c->n; i++) {
		Msg *m = &c->m[i];
		Piece p[32];
		int np = 0;
		char buf[600];
		if (m->burnAt && m->burnAt <= now)
			continue;
		struct tm *tm = localtime(&m->ts);
		snprintf(buf, sizeof buf, "%02d:%02d ", tm->tm_hour, tm->tm_min);
		p[np++] = (Piece){ wide(buf), A_DIM, 0 };
		if (m->sys) {
			p[np++] = (Piece){ wide(m->text), 0, C_SYS };
			addWrapped(p, np, w);
			continue;
		}
		unsigned h = 0;
		for (const char *s = m->uid; *s; s++)
			h = h * 31 + (unsigned char)*s;
		snprintf(buf, sizeof buf, "%s ", m->nick);
		p[np++] = (Piece){ wide(buf), A_BOLD, (short)(m->mine ? C_MINE : C_NICK0 + (int)(h % 6)) };
		if (m->trust)
			p[np++] = (Piece){ wide(m->trust == TRUST_UNSIGNED ? "[not signed] " : m->trust == TRUST_CLASH
						 ? (wq_name_owner(m->nick) ? "[name registered to someone else] " : "[name belongs to another key] ")
						 : "[clock far ahead] "), 0, C_WARN };
		if (*m->ref) {
			Msg *r = wq_msg(c, m->ref);
			if (r && !r->deleted)
				snprintf(buf, sizeof buf, "(re %s: %.*s%s) ", r->nick, (int)(r->poll ? strcspn(r->text, "|") : 40), r->text,
					 !r->poll && strlen(r->text) > 40 ? "..." : "");
			else
				snprintf(buf, sizeof buf, "(re an earlier message) ");
			p[np++] = (Piece){ wide(buf), A_DIM, 0 };
		}
		if (m->deleted == 2) {
			snprintf(buf, sizeof buf, "[removed by moderator %s]", m->deletedBy);
			p[np++] = (Piece){ wide(buf), 0, C_WARN };
		} else if (m->deleted)
			p[np++] = (Piece){ wide("[message deleted]"), A_DIM, 0 };
		else if (m->poll) {	/* the question here, each option on a line of its own below */
			char q[1500], *sv = NULL;
			scopy(q, sizeof q, m->text);
			char *part = strtok_r(q, "|", &sv);
			p[np++] = (Piece){ wide("Poll: "), A_BOLD, 0 };
			richPieces(part ? part : "", p, &np, 20);
			addWrapped(p, np, w);
			for (int o = 1; o <= m->poll && (part = strtok_r(NULL, "|", &sv)); o++) {
				int cnt = 0, mine = 0;
				for (int v = 0; v < m->nvotes; v++) {
					cnt += m->votes[v].choice == o;
					mine |= m->votes[v].choice == o && !strcmp(m->votes[v].uid, myUid);
				}
				while (*part == ' ')
					part++;
				snprintf(buf, sizeof buf, "      %s%d) %s  [%d]", mine ? "* " : "  ", o, part, cnt);
				Piece op[1] = { { wide(buf), mine ? A_BOLD : 0, 0 } };
				addWrapped(op, 1, w);
			}
			snprintf(buf, sizeof buf, "      /vote number");
			Piece hint[1] = { { wide(buf), A_DIM, 0 } };
			addWrapped(hint, 1, w);
			continue;
		} else if (m->file && wm_is_voice(m->file)) {
			const char *sz = strchr(m->text, '(');
			snprintf(buf, sizeof buf, "> voice note %.*s  (/play)", sz ? (int)strcspn(sz, ")") + 1 : 0, sz ? sz : "");
			p[np++] = (Piece){ wide(buf), A_BOLD, C_MINE };
		} else
			richPieces(m->text, p, &np, 24);
		buf[0] = 0;
		if (m->edited && !m->deleted)
			strcat(buf, " (edited)");
		if (m->burnAt)
			snprintf(buf + strlen(buf), sizeof buf - strlen(buf), " burns in %lds", (long)(m->burnAt - now));
		if (m->mine)
			strcat(buf, m->waiting ? " waiting for the connection" :
			       m->acked < 0 ? (m->refusedWhy == MQTT_RC_NOT_AUTHORIZED ? " not allowed here" : " refused") :
			       !m->acked ? " sending" : m->nrecv ? " delivered" : " sent");
		if (c->isRoom && !m->sys) {	/* under the newest line: who has read this far */
			int last = 1;
			for (int k = i + 1; k < c->n && last; k++)
				last = c->m[k].sys;
			char who[200];
			if (last && wq_seen_by(c, m, who, sizeof who))
				snprintf(buf + strlen(buf), sizeof buf - strlen(buf), " seen by %s", who);
		}
		if (*buf)
			p[np++] = (Piece){ wide(buf), A_DIM, 0 };
		int nrep = *m->mid && !*m->ref ? wq_replies(c, m->mid) : 0;
		if (nrep && np < 28) {
			snprintf(buf, sizeof buf, " [%d %s: /thread %s]", nrep, nrep == 1 ? "reply" : "replies", m->nick);
			p[np++] = (Piece){ wide(buf), 0, C_REACT };
		}
		if (m->nreact && np < 30) {
			char rb[300] = " [";
			for (int a = 0; a < m->nreact; a++)
				snprintf(rb + strlen(rb), sizeof rb - strlen(rb), "%s%s %s", a ? ", " : "", m->react[a].what, m->react[a].nick);
			strncat(rb, "]", sizeof rb - strlen(rb) - 1);
			p[np++] = (Piece){ wide(rb), 0, C_REACT };
		}
		addWrapped(p, np, w);
	}
}

static void draw(void)
{
	int H, W;
	getmaxyx(stdscr, H, W);
	erase();
	/* title */
	char t[600];
	if (!cur)
		snprintf(t, sizeof t, " WMQtt");
	else if (cur->isRoom)
		snprintf(t, sizeof t, " #%s%s%s%s%s", cur->name, *cur->topic ? "  -  " : "", cur->topic,
			 cur->denied ? "   (private: not a member)" : !cur->joined ? "   (not joined: /join)" : "",
			 cur->lockEpoch > cur->keyEpoch ? "   (locked: you do not have the key)" : cur->lockEpoch ? "   (locked)" : "");
	else {
		Peer *p = wq_peer(cur->key + 1);
		snprintf(t, sizeof t, " %s  (%s, end-to-end encrypted%s)", cur->name,
			 !p || p->status == ST_OFF ? "offline" : p->status == ST_AWAY ? "away" : "online",
			 p && p->verified ? ", verified" : p && p->clash ? ", UNEXPECTED KEY" : "");
	}
	attron(COLOR_PAIR(C_BAR));
	mvhline(0, 0, ' ', W);
	mvaddnstr(0, 0, t, W);
	attroff(COLOR_PAIR(C_BAR));
	int top = 1;
	if (cur && *cur->pin) {
		attron(COLOR_PAIR(C_WARN));
		mvprintw(1, 0, " Pinned  %.*s", W - 10, cur->pin);
		attroff(COLOR_PAIR(C_WARN));
		top = 2;
	}
	/* messages */
	int rows = H - top - 2;
	layoutConv(cur, W - 1);
	int maxScroll = ndl > rows ? ndl - rows : 0;
	if (scrollBack > maxScroll)
		scrollBack = maxScroll;
	int first = ndl - rows - scrollBack;
	if (first < 0)
		first = 0;
	for (int r = 0; r < rows && first + r < ndl; r++) {
		move(top + r, 0);
		for (int j = 0; j < dl[first + r].np; j++) {
			Piece *p = &dl[first + r].p[j];
			attr_set(p->attr, p->pair, NULL);
			addwstr(p->text);
		}
		attr_set(A_NORMAL, 0, NULL);
	}
	/* status bar: connection and conversations */
	char s[1200];
	snprintf(s, sizeof s, " %s %s%s ", connState == 2 ? "on" : connState == 1 ? ".." : "off", myNick, myStatus == ST_AWAY ? " (away)" : "");
	for (int i = 0; i < nconvs; i++) {
		Conv *c = convs[i];
		if (c->isRoom && !c->joined && c != cur)
			continue;
		char item[100];
		snprintf(item, sizeof item, c == cur ? "[%s%s]" : "%s%s", c->isRoom ? "#" : "@", c->name);
		if (c->unread)
			snprintf(item + strlen(item), sizeof item - strlen(item), "(%d)", c->unread);
		snprintf(s + strlen(s), sizeof s - strlen(s), " %s", item);
	}
	if (cur && cur->typingUntil > time(NULL))
		snprintf(s + strlen(s), sizeof s - strlen(s), "   %s is typing...", cur->typing);
	else if (*statusExtra && connState != 2)
		snprintf(s + strlen(s), sizeof s - strlen(s), "   %s", statusExtra);
	if (scrollBack)
		snprintf(s + strlen(s), sizeof s - strlen(s), "   (scrolled back: PgDn)");
	attron(COLOR_PAIR(C_BAR));
	mvhline(H - 2, 0, ' ', W);
	mvaddnstr(H - 2, 0, s, W);
	attroff(COLOR_PAIR(C_BAR));
	/* input line, scrolled so the cursor stays visible */
	int off = incur > W - 4 ? incur - (W - 4) : 0;
	mvaddstr(H - 1, 0, "> ");
	addnwstr(inbuf + off, W - 3);
	move(H - 1, 2 + incur - off);
	refresh();
	dirty = 0;
}

/* ------------------------------------------------------------------- hooks */

static void hookMsg(Conv *c, Msg *m, int live)
{
	if (live && !m->mine && !m->sys && c != cur) {
		c->unread++;
		if (!c->isRoom || strcasestr(m->text, myNick) || m->file)
			beep();
	}
	dirty = 1;
}

static void hookAny(void)
{
	dirty = 1;
}

static void hookConv(Conv *c)
{
	(void)c;
	dirty = 1;
}

static void hookConnected(int resumed, const char *caps)
{
	(void)resumed; (void)caps;
	dirty = 1;
}

/* ------------------------------------------------------------------- input */

static void switchConv(int dir)
{
	int idx = -1, n = 0;
	Conv *list[128];
	for (int i = 0; i < nconvs; i++)
		if (!convs[i]->isRoom || convs[i]->joined || convs[i] == cur)
			list[n++] = convs[i];
	for (int i = 0; i < n; i++)
		if (list[i] == cur)
			idx = i;
	if (!n)
		return;
	cur = list[((idx < 0 ? 0 : idx) + dir + n) % n];
	wq_seen(cur);
	scrollBack = 0;
	dirty = 1;
}

static void submit(void)
{
	char line[4096];
	inbuf[inlen] = 0;
	size_t n = wcstombs(line, inbuf, sizeof line - 1);
	if (n == (size_t)-1)
		return;
	line[n] = 0;
	inlen = incur = 0;
	inbuf[0] = 0;
	scrollBack = 0;
	if (!*line)
		return;
	if (!strcmp(line, "/quit") || !strcmp(line, "/exit")) {
		quitNow = 1;
		return;
	}
	if (!strncmp(line, "/go ", 4)) {	/* switch to a conversation by name */
		const char *name = line + 4 + (line[4] == '#' || line[4] == '@');
		for (int i = 0; i < nconvs; i++)
			if (!strcasecmp(convs[i]->name, name)) {
				cur = convs[i];
				wq_seen(cur);
			}
		dirty = 1;
		return;
	}
	if (!strcmp(line, "/record") || !strcmp(line, "/stop") || !strcmp(line, "/cancel") || !strcmp(line, "/play")) {
		char err[300], path[700];
		if (!strcmp(line, "/record")) {
			if (!cur || (cur->isRoom && !cur->joined))
				wq_sys(cur, "Open a joined room or a direct chat first.");
			else if (wm_record_start(err, sizeof err)) {
				recConv = cur;
				wq_sys(cur, "Recording a voice note (up to %d s). /stop sends it, /cancel throws it away.", VOICE_MAX);
			} else
				wq_sys(cur, "%s", err);
		} else if (!strcmp(line, "/stop")) {
			if (!wm_record_stop(path, sizeof path, err, sizeof err))
				wq_sys(cur, "%s", err);
			else if (recConv)
				wq_send_file(recConv, path);
			recConv = NULL;
		} else if (!strcmp(line, "/cancel")) {
			wm_record_cancel();
			recConv = NULL;
			wq_sys(cur, "Recording thrown away.");
		} else {
			const char *f = NULL;
			for (int i = cur ? cur->n - 1 : -1; i >= 0 && !f; i--)
				if (cur->m[i].file && !cur->m[i].deleted && wm_is_voice(cur->m[i].file))
					f = cur->m[i].file;
			if (!f)
				wq_sys(cur, "No voice note in this conversation.");
			else if (!wm_play(f, err, sizeof err))
				wq_sys(cur, "%s", err);
		}
		dirty = 1;
		return;
	}
	if (line[0] == '/') {
		if (!strcmp(line, "/help"))
			wq_sys(cur, "In wmqtt-term also: /go name  /quit  /record  /stop  /cancel  /play   Keys: Tab next conversation, PgUp/PgDn scroll");
		wq_command(cur, line);
	} else if (cur)
		wq_say(cur, line, 0);
	dirty = 1;
}

static void key(wint_t ch, int isKey)
{
	if (isKey) {
		switch (ch) {
		case KEY_BACKSPACE:
			if (incur > 0) {
				memmove(inbuf + incur - 1, inbuf + incur, sizeof(wchar_t) * (size_t)(inlen - incur));
				incur--;
				inlen--;
			}
			break;
		case KEY_DC:
			if (incur < inlen) {
				memmove(inbuf + incur, inbuf + incur + 1, sizeof(wchar_t) * (size_t)(inlen - incur - 1));
				inlen--;
			}
			break;
		case KEY_LEFT: if (incur > 0) incur--; break;
		case KEY_RIGHT: if (incur < inlen) incur++; break;
		case KEY_HOME: incur = 0; break;
		case KEY_END: incur = inlen; break;
		case KEY_PPAGE: scrollBack += LINES / 2; break;
		case KEY_NPAGE: scrollBack = scrollBack > LINES / 2 ? scrollBack - LINES / 2 : 0; break;
		case KEY_ENTER: submit(); break;
		case KEY_RESIZE: break;
		}
		dirty = 1;
		return;
	}
	switch (ch) {
	case '\n':
	case '\r':
		submit();
		break;
	case '\t':
	case 14:		/* Ctrl-N */
		switchConv(1);
		break;
	case 16:		/* Ctrl-P */
		switchConv(-1);
		break;
	case 12:		/* Ctrl-L */
		clearok(stdscr, TRUE);
		break;
	case 127:
	case 8:
		key(KEY_BACKSPACE, 1);
		return;
	case 21:		/* Ctrl-U clears the line */
		inlen = incur = 0;
		break;
	default:
		if (ch >= 32 && inlen < (int)(sizeof inbuf / sizeof inbuf[0]) - 1) {
			memmove(inbuf + incur + 1, inbuf + incur, sizeof(wchar_t) * (size_t)(inlen - incur));
			inbuf[incur++] = (wchar_t)ch;
			inlen++;
			if (cur)
				wq_typing(cur);
		}
	}
	dirty = 1;
}

static void onSignal(int sig)
{
	if (sig == SIGWINCH)
		resized = 1;
	else
		gotSignal = 1;
}

static void ask(const char *prompt, char *out, size_t n)
{
	char *s = getpass(prompt);	/* no echo */
	scopy(out, n, s ? s : "");
	if (s)
		memset(s, 0, strlen(s));
}

int main(int argc, char **argv)
{
	setlocale(LC_ALL, "");
	char nickArg[40] = "", spaceArg[40] = "", pass[128] = "", phrase[128] = "";
	for (int i = 1; i < argc; i++)
		if (!strcmp(argv[i], "--version")) {
			printf("wmqtt-term %s\n", WQ_VERSION);
			return 0;
		}
	if (wq_storage_locked()) {	/* keys and history are protected by a local passphrase */
		char lp[200];
		if (getenv("WMQTT_LOCAL_PHRASE"))
			scopy(lp, sizeof lp, getenv("WMQTT_LOCAL_PHRASE"));
		else
			ask("Local passphrase: ", lp, sizeof lp);
		int ok = wq_storage_unlock(lp);
		memset(lp, 0, sizeof lp);
		if (!ok) {
			fprintf(stderr, "wmqtt-term: wrong local passphrase\n");
			return 1;
		}
	}
	if (!wq_init(NULL)) {
		fprintf(stderr, "wmqtt-term: cannot read your identity (~/GNUstep/Library/WMQtt/identity.key)\n");
		return 1;
	}
	readDefaults();
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (!strcmp(a, "-h") && v) { scopy(cfgHost, sizeof cfgHost, v); i++; }
		else if (!strcmp(a, "-p") && v) { cfgPort = atoi(v); i++; }
		else if (!strcmp(a, "-u") && v) { scopy(cfgUser, sizeof cfgUser, v); i++; }
		else if (!strcmp(a, "-s") && v) { scopy(spaceArg, sizeof spaceArg, v); i++; }
		else if (!strcmp(a, "-n") && v) { scopy(nickArg, sizeof nickArg, v); i++; }
		else if (!strcmp(a, "--cafile") && v) { scopy(cfgCA, sizeof cfgCA, v); cfgTLS = 1; i++; }
		else if (!strcmp(a, "--tls")) cfgTLS = 1;
		else {
			fprintf(stderr, "usage: wmqtt-term [-h host] [-p port] [-u user] [--tls] [--cafile file] [-s space] [-n nick]\n"
				"       passwords: WMQTT_PASSWORD (broker), WMQTT_PHRASE (space passphrase), or asked for\n"
				"       --version   /help inside lists the commands\n");
			return 2;
		}
	}
	if (*nickArg)
		scopy(myNick, sizeof myNick, nickArg);
	if (getenv("WMQTT_PASSWORD"))
		scopy(pass, sizeof pass, getenv("WMQTT_PASSWORD"));
	else if (*cfgUser) {
		char prompt[200];
		snprintf(prompt, sizeof prompt, "Broker password for %s: ", cfgUser);
		ask(prompt, pass, sizeof pass);
	}
	if (getenv("WMQTT_PHRASE"))
		scopy(phrase, sizeof phrase, getenv("WMQTT_PHRASE"));
	else if (isatty(0))
		ask("Space passphrase (empty for none): ", phrase, sizeof phrase);

	mosquitto_lib_init();
	wq_set_space(*spaceArg ? spaceArg : cfgSpace, phrase);
	memset(phrase, 0, sizeof phrase);
	for (int i = 0; i < ncfgRooms; i++)
		wq_room(cfgRooms[i])->joined = 1;
	if (!nconvs)
		wq_room("general")->joined = 1;
	cur = convs[0];
	wq_hooks.msg = hookMsg;
	wq_hooks.changed = hookConv;
	wq_hooks.typing = hookConv;
	wq_hooks.lists = hookAny;
	wq_hooks.status = hookAny;
	wq_hooks.connected = hookConnected;

	signal(SIGINT, onSignal);
	signal(SIGTERM, onSignal);
	signal(SIGWINCH, onSignal);
	initscr();
	raw();
	noecho();
	keypad(stdscr, TRUE);
	nodelay(stdscr, TRUE);
	set_escdelay(25);
	colors();
	wq_start(cfgHost, cfgPort, cfgTLS, cfgCA, cfgUser, pass, 1);
	memset(pass, 0, sizeof pass);
	wq_sys(cur, "Connected to %s:%d as %s in space %s. /help lists the commands, Tab switches conversations.", cfgHost, cfgPort, myNick, cfgSpace);

	time_t lastSec = 0;
	while (!quitNow && !gotSignal) {
		struct pollfd pf[2] = { { 0, POLLIN, 0 }, { mosq ? mosquitto_socket(mosq) : -1, POLLIN, 0 } };
		poll(pf, 2, 50);
		wq_loop();
		if (recConv && wm_recording() >= VOICE_MAX) {	/* long enough: send what there is */
			char err[300], path[700];
			if (wm_record_stop(path, sizeof path, err, sizeof err))
				wq_send_file(recConv, path);
			recConv = NULL;
			dirty = 1;
		}
		wint_t ch;
		int r;
		while ((r = get_wch(&ch)) != ERR) {
			if (r == KEY_CODE_YES)
				key(ch, 1);
			else if (ch == 3)	/* Ctrl-C in raw mode */
				quitNow = 1;
			else
				key(ch, 0);
		}
		if (resized) {
			resized = 0;
			endwin();
			refresh();
			dirty = 1;
		}
		if (time(NULL) != lastSec) {	/* typing notices and burn countdowns */
			lastSec = time(NULL);
			dirty = 1;
		}
		if (dirty)
			draw();
	}
	endwin();
	wq_stop(0);
	return 0;
}
