/*
 * wmqtt-status - a small status page for a WMQtt server.
 *
 * Connects like a client that never shows up in anyone's people list, and
 * every minute writes one self-contained HTML file: how many people are
 * online, the public rooms and how many are in each, and how long it has been
 * running.  Serve the file with any web server, or open it locally.
 *
 *   wmqtt-status -s lobby -o /var/www/html/wmqtt.html --title "My server"
 *
 * Private and locked rooms are never listed, and names of people are shown
 * only with --names.
 */
#define _GNU_SOURCE
#include "wmqtt-core.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>

static volatile sig_atomic_t stop;

static void onSignal(int sig)
{
	(void)sig;
	stop = 1;
}

static void html(FILE *f, const char *s)
{
	for (; s && *s; s++)
		switch (*s) {
		case '<': fputs("&lt;", f); break;
		case '>': fputs("&gt;", f); break;
		case '&': fputs("&amp;", f); break;
		case '"': fputs("&quot;", f); break;
		default: fputc(*s, f);
		}
}

static long dirSize(const char *d)
{
	long total = 0;
	DIR *dd = opendir(d);
	struct dirent *e;
	char p[900];
	struct stat st;
	while (dd && (e = readdir(dd))) {
		if (e->d_name[0] == '.')
			continue;
		snprintf(p, sizeof p, "%s/%s", d, e->d_name);
		if (!stat(p, &st))
			total += S_ISDIR(st.st_mode) ? dirSize(p) : st.st_size;
	}
	if (dd)
		closedir(dd);
	return total;
}

static void writePage(const char *out, const char *title, const char *host, int names, const char *archive, time_t started)
{
	char tmp[700];
	snprintf(tmp, sizeof tmp, "%s.new", out);
	FILE *f = fopen(tmp, "w");
	if (!f)
		return;
	int online = 0;
	for (int i = 0; i < npeers; i++)
		online += peers[i].status != ST_OFF;
	WqRoomInfo ri[160];
	int n = wq_directory(ri, 160);
	long up = (long)(time(NULL) - started);
	char when[64];
	time_t now = time(NULL);
	strftime(when, sizeof when, "%Y-%m-%d %H:%M %Z", localtime(&now));
	fprintf(f, "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
		"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
		"<meta http-equiv=\"refresh\" content=\"60\">\n<title>");
	html(f, title);
	fprintf(f, "</title>\n<style>\n"
		"body{font:15px/1.5 sans-serif;max-width:46em;margin:2em auto;padding:0 1em;color:#222;background:#eeeae4}\n"
		"h1{font-size:1.5em;margin:0 0 .2em}.sub{color:#666;margin:0 0 1.5em}\n"
		".big{display:flex;gap:1em;flex-wrap:wrap;margin-bottom:1.5em}\n"
		".big div{background:#fff;border:1px solid #ccc;padding:.6em 1em;min-width:8em}\n"
		".big b{display:block;font-size:1.6em}table{border-collapse:collapse;width:100%%;background:#fff}\n"
		"th,td{text-align:left;padding:.35em .6em;border-bottom:1px solid #ddd}th{background:#ddd8d0}\n"
		".dot{color:%s}code{background:#fff;padding:.1em .3em}footer{color:#777;margin-top:2em;font-size:.9em}\n"
		"</style></head><body>\n<h1><span class=\"dot\">&#9679;</span> ", connState == 2 ? "#2a2" : "#c33");
	html(f, title);
	fprintf(f, "</h1>\n<p class=\"sub\">WMQtt chat on <code>");
	html(f, host);
	fprintf(f, "</code>, space <code>");
	html(f, cfgSpace);
	fprintf(f, "</code> &middot; %s</p>\n<div class=\"big\"><div><b>%d</b>online now</div>", connState == 2 ? "up" : "cannot reach the broker", online);
	fprintf(f, "<div><b>%d</b>rooms seen</div><div><b>%ldd %ldh %ldm</b>this page running</div>", n, up / 86400, up % 86400 / 3600, up % 3600 / 60);
	if (archive && *archive)
		fprintf(f, "<div><b>%.1f MB</b>archive</div>", (double)dirSize(archive) / 1048576.0);
	fprintf(f, "</div>\n<h2>Rooms</h2>\n<table><tr><th>Room</th><th>Here now</th><th>Topic</th></tr>\n");
	int shown = 0;
	for (int i = 0; i < n; i++) {
		if (ri[i].private_ || ri[i].locked)
			continue;	/* never list private or locked rooms */
		fprintf(f, "<tr><td>#");
		html(f, ri[i].room);
		fprintf(f, "</td><td>%d</td><td>", ri[i].here > 0 ? ri[i].here - (ri[i].joined ? 1 : 0) : 0);
		if (strncmp(ri[i].topic, "(unsigned) ", 11))	/* a public page shows only signed topics */
			html(f, ri[i].topic);
		fprintf(f, "</td></tr>\n");
		shown++;
	}
	if (!shown)
		fprintf(f, "<tr><td colspan=\"3\">No public rooms seen yet.</td></tr>\n");
	fprintf(f, "</table>\n");
	if (names && online) {
		fprintf(f, "<h2>Online</h2>\n<p>");
		int first = 1;
		for (int i = 0; i < npeers; i++)
			if (peers[i].status != ST_OFF) {
				fprintf(f, "%s", first ? "" : ", ");
				html(f, peers[i].nick);
				if (*peers[i].note) {
					fprintf(f, " <i>(");
					html(f, peers[i].note);
					fprintf(f, ")</i>");
				}
				first = 0;
			}
		fprintf(f, "</p>\n");
	}
	fprintf(f, "<footer>Updated %s, every minute. Join with the WMQtt clients: "
		"<a href=\"https://github.com/lostfile1/wmqtt\">github.com/lostfile1/wmqtt</a></footer>\n</body></html>\n", when);
	if (fclose(f) == 0)
		rename(tmp, out);
	else
		unlink(tmp);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: wmqtt-status -o page.html [-s space] [-h host] [-p port] [-u user] [--tls] [--cafile file]\n"
		"                    [--title text] [--names] [--archive dir] [--every seconds] [--dir dir]\n"
		"       environment: WMQTT_PASSWORD, WMQTT_PHRASE\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *host = "localhost", *user = NULL, *cafile = NULL, *space = "lobby", *out = NULL, *title = "WMQtt server",
		   *archive = NULL, *dir = NULL;
	int port = 1883, tls = 0, names = 0, every = 60;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (!strcmp(a, "--version")) {
			printf("wmqtt-status %s\n", WQ_VERSION);
			return 0;
		} else if (!strcmp(a, "-o") && v) out = v, i++;
		else if (!strcmp(a, "-s") && v) space = v, i++;
		else if (!strcmp(a, "-h") && v) host = v, i++;
		else if (!strcmp(a, "-p") && v) port = atoi(v), i++;
		else if (!strcmp(a, "-u") && v) user = v, i++;
		else if (!strcmp(a, "--tls")) tls = 1;
		else if (!strcmp(a, "--cafile") && v) cafile = v, tls = 1, i++;
		else if (!strcmp(a, "--title") && v) title = v, i++;
		else if (!strcmp(a, "--names")) names = 1;
		else if (!strcmp(a, "--archive") && v) archive = v, i++;
		else if (!strcmp(a, "--every") && v) every = atoi(v) > 5 ? atoi(v) : 5, i++;
		else if (!strcmp(a, "--dir") && v) dir = v, i++;
		else usage();
	}
	if (!out)
		usage();
	char d[600];
	if (dir)
		snprintf(d, sizeof d, "%s", dir);
	else
		snprintf(d, sizeof d, "%s/.wmqtt-status", getenv("HOME") ? getenv("HOME") : "/tmp");
	mkdir(d, 0700);
	setenv("GNUSTEP_USER_ROOT", d, 1);
	signal(SIGINT, onSignal);
	signal(SIGTERM, onSignal);
	mosquitto_lib_init();
	scopy(myNick, sizeof myNick, "status-page");
	if (!wq_init(NULL)) {
		fprintf(stderr, "wmqtt-status: cannot read the identity in %s\n", d);
		return 1;
	}
	wq_set_space(space, getenv("WMQTT_PHRASE"));
	wq_quiet = 1;		/* never in anyone's people list */
	wq_keep_history = 0;
	wq_want_history = 0;
	wq_claim_name = 0;
	wq_share_rooms = 0;
	time_t started = time(NULL), last = 0;
	wq_start(host, port, tls, cafile, user, getenv("WMQTT_PASSWORD"), 0);
	printf("wmqtt-status %s: space %s on %s:%d, writing %s every %d s\n", WQ_VERSION, space, host, port, out, every);
	fflush(stdout);
	while (!stop) {
		wq_loop();
		if (time(NULL) - last >= every || (!last && time(NULL) - started >= 3)) {
			last = time(NULL);
			writePage(out, title, host, names, archive, started);
		}
		usleep(50000);
	}
	wq_stop(0);
	return 0;
}
