/*
 * wmqtt-bot - a chat bot made of small scripts.
 *
 * Someone types "!roll 2d6" in a room the bot is in (or in a direct message to
 * it), and the bot runs the program "roll" from its scripts folder with "2d6"
 * as its argument.  Every line the program prints is posted back, as it comes.
 * Programs run directly, never through a shell, and only programs in the
 * folder can be run.
 *
 * Special output lines:
 *   @reply text       answers the message that asked
 *   @file path        sends a file          @voice path   sends a voice note
 *   @status text      sets the bot's status @poll question | option | option
 *   @dm text          a direct message to whoever asked (or who just arrived)
 *
 * Scripts named every-<N>m-<name> (or <N>h) run on their own every N minutes
 * (hours); what they print goes to the first room.  A script named on-arrival runs
 * when someone comes online, with WMQTT_FIRST=1 the first time the bot sees them:
 * the place for a welcome.  Output is paced to two lines a second.
 *
 * Environment for every script: WMQTT_ROOM (room name, or empty in a direct
 * message), WMQTT_NICK and WMQTT_UID of who asked, WMQTT_VERIFIED (1 if they
 * are verified or the broker vouches for their name), WMQTT_TEXT (everything
 * after the command), WMQTT_BOT_STATE (a folder of its own to keep things in).
 *
 *   wmqtt-bot -r general -r ops --bots ~/my-bots
 */
#define _GNU_SOURCE
#include "wmqtt-core.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef BOTDIR
#define BOTDIR "/usr/local/share/wmqtt/bots"
#endif

#define MAXJOBS 16
#define PER_PERSON 3		/* running jobs one person may have at once */

typedef struct {
	pid_t pid;
	int fd;
	char convKey[80], askMid[24], name[40], uid[20], dmNick[40], buf[4096];
	size_t len;
	time_t deadline;
	int lines;
} Job;

static Job jobs[MAXJOBS];
static char botDir[600], stateDir[600], prefix[8] = "!", only[600];
static long maxTime = 86400;
static int maxLines = 20;

/* output waits here and goes out at the pace the core allows (2 a second) */
typedef struct { char convKey[80], askMid[24], dmNick[40], line[1200]; } Out;
static Out outq[256];
static int outHead, outTail;
static volatile sig_atomic_t stop;

static void onSignal(int sig)
{
	(void)sig;
	stop = 1;
}

static int allowed(const char *nick)
{
	if (!*only)
		return 1;
	char list[600], *sv = NULL;
	scopy(list, sizeof list, only);
	for (char *n = strtok_r(list, ", ", &sv); n; n = strtok_r(NULL, ", ", &sv))
		if (!strcasecmp(n, nick))
			return 1;
	return 0;
}

/* a script name: letters, digits, - and _ only, and it must be an executable file in the folder */
static int scriptPath(const char *name, char *out, size_t n)
{
	struct stat st;
	if (!*name || strlen(name) > 32)
		return 0;
	for (const char *p = name; *p; p++)
		if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_')
			return 0;
	snprintf(out, n, "%s/%s", botDir, name);
	return !stat(out, &st) && S_ISREG(st.st_mode) && !access(out, X_OK);
}

static void sendOut(const Out *o);

static void post(Job *j, const char *line)
{
	if (!*line)
		return;
	if (j->lines++ >= maxLines) {
		if (j->lines == maxLines + 1)
			line = "(more output cut off)";
		else
			return;
	}
	if ((outTail + 1) % 256 == outHead)
		return;		/* the queue is full: drop rather than flood */
	Out *o = &outq[outTail];
	scopy(o->convKey, sizeof o->convKey, j->convKey);
	scopy(o->askMid, sizeof o->askMid, j->askMid);
	scopy(o->dmNick, sizeof o->dmNick, j->dmNick);
	scopy(o->line, sizeof o->line, line);
	outTail = (outTail + 1) % 256;
}

static void pumpOut(void)
{
	while (outHead != outTail && wq_rate_wait() == 0) {
		sendOut(&outq[outHead]);
		outHead = (outHead + 1) % 256;
	}
}

static void sendOut(const Out *o)
{
	Conv *c = wq_find(o->convKey);
	const char *line = o->line;
	if (!c)
		return;
	if (!strncmp(line, "@dm ", 4)) {
		Peer *p = *o->dmNick ? wq_peer_nick(o->dmNick) : NULL;
		Conv *dm = p ? wq_dm(p->uid, p->nick) : NULL;
		if (dm)
			wq_say(dm, line + 4, 0);
		return;
	}
	if (!strncmp(line, "@reply ", 7))
		wq_send(c, NULL, o->askMid, line + 7, (int)strlen(line + 7), NULL, 0, line + 7, 0);
	else if (!strncmp(line, "@file ", 6) || !strncmp(line, "@voice ", 7))
		wq_send_file(c, strchr(line, ' ') + 1);
	else if (!strncmp(line, "@status ", 8))
		wq_set_note(line + 8);
	else if (!strncmp(line, "@poll ", 6)) {
		char cmd[1200];
		snprintf(cmd, sizeof cmd, "/poll %s", line + 6);
		wq_command(c, cmd);
	} else
		wq_say(c, line, 0);
}

static void start(Conv *c, const char *name, const char *args, const Msg *m, int verified, const Peer *arrived)
{
	char path[700], state[700];
	int slot = -1, theirs = 0;
	for (int i = 0; i < MAXJOBS; i++) {
		if (!jobs[i].pid && slot < 0)
			slot = i;
		if (jobs[i].pid && m && !strcmp(jobs[i].uid, m->uid))
			theirs++;
	}
	if (m && theirs >= PER_PERSON) {
		char note[120];
		snprintf(note, sizeof note, "%s, you already have %d things running; wait for one to finish.", m->nick, theirs);
		wq_say(c, note, 0);
		return;
	}
	if (slot < 0) {
		wq_say(c, "Busy right now, try again in a moment.", 0);
		return;
	}
	if (!scriptPath(name, path, sizeof path))
		return;
	snprintf(state, sizeof state, "%s/%s", stateDir, name);
	mkdir(state, 0700);
	int pfd[2];
	if (pipe(pfd))
		return;
	pid_t pid = fork();
	if (pid == 0) {
		setpgid(0, 0);
		dup2(pfd[1], 1);
		close(pfd[0]);
		close(pfd[1]);
		int devnull = open("/dev/null", O_RDONLY);
		if (devnull >= 0)
			dup2(devnull, 0);
		setenv("WMQTT_ROOM", c->isRoom ? c->name : "", 1);
		setenv("WMQTT_NICK", m ? m->nick : arrived ? arrived->nick : "", 1);
		setenv("WMQTT_UID", m ? m->uid : arrived ? arrived->uid : "", 1);
		setenv("WMQTT_VERIFIED", verified ? "1" : "0", 1);
		setenv("WMQTT_TEXT", args, 1);
		setenv("WMQTT_BOT_STATE", state, 1);
		setenv("WMQTT_BOT_NICK", myNick, 1);
		char argsCopy[1200], *argv[34], *sv = NULL;
		int a = 0;
		argv[a++] = path;
		scopy(argsCopy, sizeof argsCopy, args);
		for (char *w = strtok_r(argsCopy, " ", &sv); w && a < 33; w = strtok_r(NULL, " ", &sv))
			argv[a++] = w;
		argv[a] = NULL;
		execv(path, argv);
		_exit(127);
	}
	close(pfd[1]);
	if (pid < 0) {
		close(pfd[0]);
		return;
	}
	fcntl(pfd[0], F_SETFL, O_NONBLOCK);
	Job *j = &jobs[slot];
	memset(j, 0, sizeof *j);
	j->pid = pid;
	j->fd = pfd[0];
	j->deadline = time(NULL) + maxTime;
	scopy(j->convKey, sizeof j->convKey, c->key);
	scopy(j->askMid, sizeof j->askMid, m ? m->mid : "");
	scopy(j->name, sizeof j->name, name);
	scopy(j->uid, sizeof j->uid, m ? m->uid : "");
	scopy(j->dmNick, sizeof j->dmNick, m ? m->nick : arrived ? arrived->nick : "");
	printf("ran %s for %s in %s%s\n", name, m ? m->nick : arrived ? arrived->nick : "the timer", c->isRoom ? "#" : "@", c->name);
	fflush(stdout);
}

static void builtinHelp(Conv *c)
{
	char list[1500] = "";
	DIR *d = opendir(botDir);
	struct dirent *e;
	char path[700];
	while (d && (e = readdir(d)))
		if (strncmp(e->d_name, "every-", 6) && strcmp(e->d_name, "on-arrival") && scriptPath(e->d_name, path, sizeof path))
			snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s%s", *list ? "  " : "", prefix, e->d_name);
	if (d)
		closedir(d);
	char out[1700];
	snprintf(out, sizeof out, "Commands: %s", *list ? list : "(none yet: put programs in the scripts folder)");
	wq_say(c, out, 0);
}

static void hookMsg(Conv *c, Msg *m, int live)
{
	size_t pl = strlen(prefix);
	if (!live || m->mine || m->sys || m->deleted || strncmp(m->text, prefix, pl))
		return;
	if (m->trust != TRUST_OK && m->trust != TRUST_CLOCK)
		return;		/* unsigned or impostor names never run anything */
	if (!allowed(m->nick))
		return;
	char name[40], args[1200] = "";
	const char *t = m->text + pl;
	size_t n = strcspn(t, " ");
	snprintf(name, sizeof name, "%.*s", n < sizeof name ? (int)n : 0, t);
	for (char *p = name; *p; p++)
		*p = (char)tolower((unsigned char)*p);
	if (t[n])
		scopy(args, sizeof args, t + n + 1);
	char path[700];
	Peer *p = wq_peer(m->uid);
	int verified = p && (p->verified || *p->account);
	if (scriptPath(name, path, sizeof path) && strncmp(name, "every-", 6) && strcmp(name, "on-arrival"))
		start(c, name, args, m, verified, NULL);
	else if (!strcmp(name, "help"))
		builtinHelp(c);
}

/* someone came online: on-arrival, with WMQTT_FIRST=1 if the bot never saw them before */
static const char *firstRoom;

static void hookArrived(Peer *p)
{
	char path[700], seen[700], line[64];
	if (p->ignored || !scriptPath("on-arrival", path, sizeof path))
		return;
	snprintf(seen, sizeof seen, "%s/seen-people", stateDir);
	int first = 1;
	FILE *f = fopen(seen, "r");
	while (f && fgets(line, sizeof line, f))
		if (!strncmp(line, p->uid, 16))
			first = 0;
	if (f)
		fclose(f);
	if (first && (f = fopen(seen, "a"))) {
		fprintf(f, "%s\n", p->uid);
		fclose(f);
	}
	setenv("WMQTT_FIRST", first ? "1" : "0", 1);	/* inherited by the script */
	start(wq_room(firstRoom), "on-arrival", "", NULL, p->verified || *p->account, p);
	unsetenv("WMQTT_FIRST");
}

/* drain output; finish what has ended or run out of time */
static void pumpJobs(void)
{
	time_t now = time(NULL);
	for (int i = 0; i < MAXJOBS; i++) {
		Job *j = &jobs[i];
		if (!j->pid)
			continue;
		ssize_t r;
		while ((r = read(j->fd, j->buf + j->len, sizeof j->buf - 1 - j->len)) > 0) {
			j->len += (size_t)r;
			j->buf[j->len] = 0;
			char *nl;
			while ((nl = strchr(j->buf, '\n'))) {
				*nl = 0;
				post(j, j->buf);
				size_t rest = j->len - (size_t)(nl + 1 - j->buf);
				memmove(j->buf, nl + 1, rest + 1);
				j->len = rest;
			}
			if (j->len == sizeof j->buf - 1) {	/* a very long line: post what there is */
				post(j, j->buf);
				j->len = 0;
			}
		}
		int ended = r == 0;
		if (now > j->deadline) {
			kill(-j->pid, SIGKILL);
			ended = 1;
		}
		if (ended) {
			if (j->len) {
				j->buf[j->len] = 0;
				post(j, j->buf);
			}
			close(j->fd);
			waitpid(j->pid, NULL, 0);
			j->pid = 0;
		}
	}
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
}

/* every-<N>m-name / every-<N>h-name */
static struct { char name[64]; long every; time_t next; } timers[32];
static int ntimers;

static void findTimers(void)
{
	DIR *d = opendir(botDir);
	struct dirent *e;
	char path[700];
	ntimers = 0;
	while (d && (e = readdir(d)) && ntimers < 32) {
		long n;
		char unit;
		if (strncmp(e->d_name, "every-", 6) || sscanf(e->d_name + 6, "%ld%c", &n, &unit) != 2 || n < 1 ||
		    (unit != 'm' && unit != 'h') || !scriptPath(e->d_name, path, sizeof path))
			continue;
		scopy(timers[ntimers].name, sizeof timers[0].name, e->d_name);
		timers[ntimers].every = n * (unit == 'h' ? 3600 : 60);
		timers[ntimers].next = time(NULL) + timers[ntimers].every;
		ntimers++;
	}
	if (d)
		closedir(d);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: wmqtt-bot -r room [-r room]... [options]\n"
		"connection: -h host  -p port  -u user  --tls  --cafile file  -s space  -n nick (default bot)\n"
		"            --dir dir (identity and state, default ~/.wmqtt-bot)  --claim-name\n"
		"            environment: WMQTT_PASSWORD, WMQTT_PHRASE, WMQTT_LOCAL_PHRASE\n"
		"bot:        --bots folder (default <dir>/bots, else " BOTDIR ")\n"
		"            --prefix ! (what starts a command)   --only nick,nick (who may use it)\n"
		"            --max-time seconds (per run, default 86400)   --max-lines n (per run, default 20)\n"
		"            --version\n"
		"scripts:    !word runs bots/word; bots/on-arrival runs when someone appears (WMQTT_FIRST=1\n"
		"            the first time). A line starting @dm goes to the asker privately.\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *host = "localhost", *user = NULL, *cafile = NULL, *space = "lobby", *nick = "bot", *dir = NULL, *bots = NULL;
	const char *rooms[16];
	int nrooms = 0, port = 1883, tls = 0, claim = 0;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
#define TAKE(dst) do { if (!v) usage(); dst = v; i++; } while (0)
		if (!strcmp(a, "--version")) {
			printf("wmqtt-bot %s\n", WQ_VERSION);
			return 0;
		}
		if (!strcmp(a, "-h")) TAKE(host);
		else if (!strcmp(a, "-p") && v) { port = atoi(v); i++; }
		else if (!strcmp(a, "-u")) TAKE(user);
		else if (!strcmp(a, "-s")) TAKE(space);
		else if (!strcmp(a, "-n")) TAKE(nick);
		else if (!strcmp(a, "--dir")) TAKE(dir);
		else if (!strcmp(a, "--bots")) TAKE(bots);
		else if (!strcmp(a, "--cafile")) { TAKE(cafile); tls = 1; }
		else if (!strcmp(a, "--tls")) tls = 1;
		else if (!strcmp(a, "--claim-name")) claim = 1;
		else if (!strcmp(a, "-r") && v && nrooms < 16) { rooms[nrooms++] = v; i++; }
		else if (!strcmp(a, "--prefix") && v) { scopy(prefix, sizeof prefix, v); i++; }
		else if (!strcmp(a, "--only") && v) { scopy(only, sizeof only, v); i++; }
		else if (!strcmp(a, "--max-time") && v) { maxTime = atol(v); i++; }
		else if (!strcmp(a, "--max-lines") && v) { maxLines = atoi(v); i++; }
		else usage();
	}
	if (!nrooms)
		usage();
	char d[600];
	if (dir)
		scopy(d, sizeof d, dir);
	else
		snprintf(d, sizeof d, "%s/.wmqtt-bot", getenv("HOME") ? getenv("HOME") : ".");
	mkdir(d, 0700);
	setenv("GNUSTEP_USER_ROOT", d, 1);
	snprintf(stateDir, sizeof stateDir, "%s/state", d);
	mkdir(stateDir, 0700);
	if (bots)
		scopy(botDir, sizeof botDir, bots);
	else {
		struct stat st;
		snprintf(botDir, sizeof botDir, "%s/bots", d);
		if (stat(botDir, &st))
			scopy(botDir, sizeof botDir, BOTDIR);
	}
	signal(SIGINT, onSignal);
	signal(SIGTERM, onSignal);
	signal(SIGPIPE, SIG_IGN);
	mosquitto_lib_init();
	if (wq_storage_locked() && !wq_storage_unlock(getenv("WMQTT_LOCAL_PHRASE") ? getenv("WMQTT_LOCAL_PHRASE") : "")) {
		fprintf(stderr, "wmqtt-bot: set WMQTT_LOCAL_PHRASE to the local passphrase\n");
		return 1;
	}
	scopy(myNick, sizeof myNick, nick);
	if (!wq_init(NULL)) {
		fprintf(stderr, "wmqtt-bot: cannot read the identity in %s\n", d);
		return 1;
	}
	wq_set_space(space, getenv("WMQTT_PHRASE"));
	wq_claim_name = claim;
	wq_want_history = 0;	/* only what is said while it runs */
	wq_hooks.msg = hookMsg;
	wq_hooks.joined = hookArrived;
	firstRoom = rooms[0];
	for (int r = 0; r < nrooms; r++)
		wq_room(rooms[r])->joined = 1;
	findTimers();
	if (wq_start(host, port, tls, cafile, user, getenv("WMQTT_PASSWORD"), 1) != MOSQ_ERR_SUCCESS && connState != 1)
		fprintf(stderr, "wmqtt-bot: cannot reach %s:%d, will keep trying\n", host, port);
	printf("wmqtt-bot %s: scripts from %s, %d timer%s, in", WQ_VERSION, botDir, ntimers, ntimers == 1 ? "" : "s");
	for (int r = 0; r < nrooms; r++)
		printf(" #%s", rooms[r]);
	printf("\n");
	fflush(stdout);
	while (!stop) {
		wq_loop();
		pumpJobs();
		pumpOut();
		time_t now = time(NULL);
		for (int t = 0; t < ntimers && connState == 2; t++)
			if (now >= timers[t].next) {
				timers[t].next = now + timers[t].every;
				start(wq_room(rooms[0]), timers[t].name, "", NULL, 0, NULL);
			}
		usleep(20000);
	}
	for (int i = 0; i < MAXJOBS; i++)
		if (jobs[i].pid)
			kill(-jobs[i].pid, SIGTERM);
	wq_stop(0);
	return 0;
}
