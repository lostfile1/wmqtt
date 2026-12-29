/*
 * wmqtt-say - post to WMQtt rooms and people from scripts, cron jobs and bots,
 * or listen and print what arrives.  Messages are signed (and encrypted)
 * exactly as the chat clients do it.
 *
 *   wmqtt-say -r alerts "disk almost full"            one line to a room
 *   df -h | wmqtt-say -r alerts                         every line from stdin
 *   wmqtt-say -t alice "build finished"                 a direct message
 *   wmqtt-say -r general --file report.pdf              a file
 *   wmqtt-say -r general --listen                       print what arrives
 *   wmqtt-say --signup bot1 (password in WMQTT_PASSWORD, invite in WMQTT_INVITE)
 *   wmqtt-say -r general --cmd /lock --cmd "/invite alice"   any chat command
 *   wmqtt-say --as-me --export-identity id.wmqtt        your identity, for another computer
 *
 * By default it has an identity of its own (a bot), kept in ~/.wmqtt-say.
 * --as-me uses your own WMQtt identity instead.
 */
#define _GNU_SOURCE
#include "wmqtt-core.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static volatile sig_atomic_t stop;
static int raw, listening, showSys, sending;	/* sending: our own message is being added */
static long seenCount, wantCount;

static void onSignal(int sig)
{
	(void)sig;
	stop = 1;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: wmqtt-say [connection] [-r room]... [-t nick] [options] [text...]\n"
		"connection: -h host  -p port  -u user  --tls  --cafile file  -s space  -n nick\n"
		"            -k keyfile  --dir dir  --as-me  --claim-name (bind the account name to this identity)\n"
		"            environment: WMQTT_PASSWORD (broker), WMQTT_PHRASE (space passphrase)\n"
		"send:       text arguments, or lines from stdin when there are none\n"
		"            --file path   --burn seconds   --reply MID\n"
		"            --edit MID text   --delete MID   --react MID what   --remove MID (moderators)\n"
		"            --topic text   --pin text\n"
		"            --cmd \"/command args\" (any chat command: /lock /invite /rekey /verify /devices ...)\n"
		"listen:     --listen [--history] [--raw] [--for seconds] [--count n]   --who\n"
		"account:    --signup user   (password WMQTT_PASSWORD, invite WMQTT_INVITE)\n"
		"            -u user --change-password (WMQTT_PASSWORD, WMQTT_NEW_PASSWORD)   -u user --delete-account\n"
		"identity:   --export-identity file   --import-identity file   (passphrase WMQTT_ID_PHRASE, or asked)\n"
		"storage:    --protect / --unprotect: a local passphrase for keys and history on disk\n"
		"            (WMQTT_LOCAL_PHRASE unlocks, WMQTT_NEW_LOCAL_PHRASE sets; asked for otherwise)\n");
	exit(2);
}

/* pump the network for a while (seconds <= 0: until stopped) or until a condition holds */
static void run(double seconds, int (*until)(void))
{
	for (long long i = 0; (seconds <= 0 || i < (long long)(seconds * 50)) && !stop; i++) {
		wq_loop();
		if (until && until())
			return;
		usleep(20000);
	}
}

static int isConnected(void)
{
	return connState == 2 || (!wantConn && connState == 0);
}

static char pendingMid[24];
static Conv *pendingConv;

/* looked up each time: the message array may move as messages arrive */
static Msg *pendingMsg(void)
{
	return pendingConv && *pendingMid ? wq_msg(pendingConv, pendingMid) : NULL;
}

static int isAcked(void)
{
	Msg *m = pendingMsg();
	return !m || m->acked != 0 || connState != 2;
}

/* answered by the broker either way, also after a reconnect resent it */
static int answered(void)
{
	Msg *m = pendingMsg();
	return !m || m->acked != 0 || (!wantConn && connState == 0);
}

static int outboxEmpty(void)
{
	return wq_waiting() == 0 || (!wantConn && connState == 0);	/* or the broker refused us: no point waiting */
}

static void setPending(Msg *m)
{
	scopy(pendingMid, sizeof pendingMid, m ? m->mid : "");
}

/* ---- printing for --listen */

static void field(const char *s)
{
	for (; s && *s; s++)
		putchar(*s == '\t' || *s == '\n' ? ' ' : *s);
}

static const char *trustWord(int t)
{
	return t == TRUST_OK ? "ok" : t == TRUST_UNSIGNED ? "unsigned" : t == TRUST_CLASH ? "clash" : "clock";
}

static const char *where(Conv *c, char *buf, size_t n)
{
	snprintf(buf, n, "%s%s", c->isRoom ? "#" : "@", c->name);
	return buf;
}

static void hookMsg(Conv *c, Msg *m, int live)
{
	char w[80];
	if (!listening && !(m->sys && showSys))
		return;
	if (m->sys) {
		if (!listening && showSys) {
			field(m->text);
			putchar('\n');
			fflush(stdout);
			return;
		}
		if (raw)
			printf("sys\t%s\t\t\t\t\t", where(c, w, sizeof w));
		else
			printf("-- %s  ", where(c, w, sizeof w));
		field(m->text);
		putchar('\n');
		fflush(stdout);
		return;
	}
	if (m->mine && (sending || !raw || !live))	/* raw also shows what our other computers sent */
		return;
	if (raw) {
		printf("%s\t%s\t", m->mine ? "mine" : live ? "msg" : "hist", where(c, w, sizeof w));
		field(m->nick);
		printf("\t%s\t%s\t%s\t", trustWord(m->trust), m->mid, m->ref);
		field(m->text);
	} else {
		char ts[16];
		strftime(ts, sizeof ts, "%H:%M", localtime(&m->ts));
		printf("%s %s %s%s: ", ts, where(c, w, sizeof w), m->nick, m->trust ? " [unverified]" : "");
		field(m->text);
	}
	putchar('\n');
	fflush(stdout);
	seenCount++;
	if (wantCount && seenCount >= wantCount)
		stop = 1;
}

/* changes (edits, deletions, reactions): print the new state of each message that changed */
static struct { char mid[24]; char state[400]; } snap[512];
static int nsnap;

static void stateOf(Msg *m, char *out, size_t n)
{
	if (m->deleted == 2)
		snprintf(out, n, "removed:%s", m->deletedBy);
	else if (m->deleted)
		snprintf(out, n, "deleted");
	else {
		snprintf(out, n, "%s%s", m->edited ? "edited:" : "text:", m->text);
		if (m->nvotes) {
			strncat(out, " votes:", n - strlen(out) - 1);
			for (int i = 0; i < m->nvotes; i++)
				snprintf(out + strlen(out), n - strlen(out), "%s%d=%s", i ? "," : "", m->votes[i].choice, m->votes[i].nick);
		}
		if (m->nreact) {
			strncat(out, " react:", n - strlen(out) - 1);
			for (int i = 0; i < m->nreact; i++)
				snprintf(out + strlen(out), n - strlen(out), "%s%s=%s", i ? "," : "", m->react[i].what, m->react[i].nick);
		}
	}
}

static void hookChanged(Conv *c)
{
	char w[80], st[400];
	if (!listening)
		return;
	for (int i = 0; i < c->n; i++) {
		Msg *m = &c->m[i];
		if (m->sys || !*m->mid || (!m->edited && !m->deleted && !m->nreact && !m->nvotes))
			continue;
		stateOf(m, st, sizeof st);
		int k;
		for (k = 0; k < nsnap && strcmp(snap[k].mid, m->mid); k++) ;
		if (k < nsnap && !strcmp(snap[k].state, st))
			continue;
		if (k == nsnap && nsnap < 512)
			scopy(snap[nsnap++].mid, sizeof snap[0].mid, m->mid);
		if (k < 512)
			scopy(snap[k].state, sizeof snap[k].state, st);
		if (raw)
			printf("change\t%s\t%s\t%s\t", where(c, w, sizeof w), m->nick, m->mid);
		else
			printf("   %s %s's message %s: ", where(c, w, sizeof w), m->nick, m->mid);
		field(st);
		putchar('\n');
		fflush(stdout);
	}
}

int main(int argc, char **argv)
{
	const char *host = "localhost", *user = NULL, *cafile = NULL, *space = "lobby", *nick = NULL, *keyfile = NULL;
	const char *to = NULL, *file = NULL, *dir = NULL, *signupUser = NULL, *acctOp = NULL;
	const char *op = NULL, *opRef = NULL, *opText = NULL, *replyTo = NULL, *topic = NULL, *pin = NULL;
	const char *rooms[16], *cmds[16], *exportTo = NULL, *importFrom = NULL;
	int ncmds = 0, protect = 0, unprotect = 0, claim = 0;
	int nrooms = 0, port = 1883, tls = 0, asMe = 0, history = 0, burn = 0, who = 0;
	double forSecs = 0;
	int i;
	for (i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
#define TAKE(dst) do { if (!v) usage(); dst = v; i++; } while (0)
		if (!strcmp(a, "-h")) TAKE(host);
		else if (!strcmp(a, "-p") && v) { port = atoi(v); i++; }
		else if (!strcmp(a, "-u")) TAKE(user);
		else if (!strcmp(a, "-s")) TAKE(space);
		else if (!strcmp(a, "-n")) TAKE(nick);
		else if (!strcmp(a, "-k")) TAKE(keyfile);
		else if (!strcmp(a, "--dir")) TAKE(dir);
		else if (!strcmp(a, "--cafile")) { TAKE(cafile); tls = 1; }
		else if (!strcmp(a, "--tls")) tls = 1;
		else if (!strcmp(a, "--as-me")) asMe = 1;
		else if (!strcmp(a, "-r") && v && nrooms < 16) { rooms[nrooms++] = v; i++; }
		else if (!strcmp(a, "-t")) TAKE(to);
		else if (!strcmp(a, "--file")) TAKE(file);
		else if (!strcmp(a, "--burn") && v) { burn = atoi(v); i++; }
		else if (!strcmp(a, "--reply")) TAKE(replyTo);
		else if (!strcmp(a, "--topic")) TAKE(topic);
		else if (!strcmp(a, "--pin")) TAKE(pin);
		else if (!strcmp(a, "--edit") || !strcmp(a, "--react")) {
			if (i + 2 >= argc) usage();
			op = a + 2; opRef = argv[i + 1]; opText = argv[i + 2]; i += 2;
		} else if (!strcmp(a, "--delete") || !strcmp(a, "--remove")) {
			op = a + 2; TAKE(opRef); opText = "";
		} else if (!strcmp(a, "--listen")) listening = 1;
		else if (!strcmp(a, "--history")) history = 1;
		else if (!strcmp(a, "--raw")) raw = 1;
		else if (!strcmp(a, "--for") && v) { forSecs = atof(v); i++; }
		else if (!strcmp(a, "--count") && v) { wantCount = atol(v); i++; }
		else if (!strcmp(a, "--who")) who = 1;
		else if (!strcmp(a, "--signup")) TAKE(signupUser);
		else if (!strcmp(a, "--change-password")) acctOp = "password";
		else if (!strcmp(a, "--delete-account")) acctOp = "delete";
		else if (!strcmp(a, "--version")) {
			printf("wmqtt-say %s\n", WQ_VERSION);
			return 0;
		}
		else if (!strcmp(a, "--cmd") && v && ncmds < 16) { cmds[ncmds++] = v; i++; }
		else if (!strcmp(a, "--export-identity")) TAKE(exportTo);
		else if (!strcmp(a, "--import-identity")) TAKE(importFrom);
		else if (!strcmp(a, "--protect")) protect = 1;
		else if (!strcmp(a, "--claim-name")) claim = 1;
		else if (!strcmp(a, "--unprotect")) unprotect = 1;
		else if (!strcmp(a, "--help") || (a[0] == '-' && a[1])) usage();
		else break;
	}
	signal(SIGINT, onSignal);
	signal(SIGTERM, onSignal);
	signal(SIGPIPE, SIG_IGN);
	mosquitto_lib_init();

	if (acctOp) {	/* the account in -u, its password in WMQTT_PASSWORD */
		char out[220];
		const char *pw = getenv("WMQTT_PASSWORD"), *np = getenv("WMQTT_NEW_PASSWORD");
		if (!user || !pw || (!strcmp(acctOp, "password") && !np)) {
			fprintf(stderr, "wmqtt-say: give the account with -u, its password in WMQTT_PASSWORD%s\n",
				!strcmp(acctOp, "password") ? " and the new one in WMQTT_NEW_PASSWORD" : "");
			return 2;
		}
		int ok = wq_account(acctOp, host, port, tls, cafile, user, pw, np, NULL, out, sizeof out);
		printf("%s\n", ok ? (!strcmp(acctOp, "password") ? "password changed" : "account deleted") : out);
		return ok ? 0 : 1;
	}
	if (signupUser) {
		char out[220];
		const char *pw = getenv("WMQTT_PASSWORD");
		if (!pw) {
			fprintf(stderr, "wmqtt-say: put the new account's password in WMQTT_PASSWORD\n");
			return 2;
		}
		int ok = wq_signup(host, port, tls, cafile, signupUser, pw, getenv("WMQTT_INVITE"), out, sizeof out);
		printf("%s\n", ok ? "account created" : out);
		return ok ? 0 : 1;
	}

	/* a bot keeps its identity, nickname book and history apart from yours */
	if (!asMe) {
		char d[600];
		if (dir)
			scopy(d, sizeof d, dir);
		else
			snprintf(d, sizeof d, "%s/.wmqtt-say", getenv("HOME") ? getenv("HOME") : ".");
		setenv("GNUSTEP_USER_ROOT", d, 1);
	} else {
		wq_keep_history = 0;	/* your chat client already keeps your history */
		scopy(wq_device_tag, sizeof wq_device_tag, "say");	/* a computer of its own next to your chat client */
	}
	if (nick)
		scopy(myNick, sizeof myNick, nick);
	else if (!asMe)
		scopy(myNick, sizeof myNick, "bot");
	if (wq_storage_locked()) {
		const char *lp = getenv("WMQTT_LOCAL_PHRASE");
		char pass[200];
		scopy(pass, sizeof pass, lp ? lp : "");
		if (!lp) {
			char *gp = getpass("Local passphrase: ");
			scopy(pass, sizeof pass, gp ? gp : "");
		}
		int ok = wq_storage_unlock(pass);
		memset(pass, 0, sizeof pass);
		if (!ok) {
			fprintf(stderr, "wmqtt-say: wrong local passphrase\n");
			return 1;
		}
	}
	if (!wq_init(keyfile)) {
		fprintf(stderr, "wmqtt-say: cannot read the identity in %s\n", dir ? dir : "~/.wmqtt-say");
		return 1;
	}
	if (protect || unprotect) {
		char pass[200] = "", err[300];
		if (protect) {
			const char *np = getenv("WMQTT_NEW_LOCAL_PHRASE");
			if (np)
				scopy(pass, sizeof pass, np);
			else {
				char *gp = getpass("New local passphrase: ");
				scopy(pass, sizeof pass, gp ? gp : "");
				gp = getpass("Again: ");
				if (!gp || strcmp(gp, pass)) {
					fprintf(stderr, "wmqtt-say: the two did not match\n");
					return 1;
				}
			}
		}
		int ok = wq_storage_set(protect ? pass : NULL, err, sizeof err);
		memset(pass, 0, sizeof pass);
		if (!ok) {
			fprintf(stderr, "wmqtt-say: %s\n", err);
			return 1;
		}
		printf("%s\n", protect ? "keys and history are now protected by the passphrase" : "local passphrase removed");
		return 0;
	}
	if (exportTo || importFrom) {
		char err[300], pass[200];
		const char *env = getenv("WMQTT_ID_PHRASE");
		if (env)
			scopy(pass, sizeof pass, env);
		else {
			char *gp = getpass("Passphrase for the identity copy: ");
			scopy(pass, sizeof pass, gp ? gp : "");
		}
		int ok = exportTo ? wq_export_identity(exportTo, pass, err, sizeof err) : wq_import_identity(importFrom, pass, err, sizeof err);
		memset(pass, 0, sizeof pass);
		if (!ok) {
			fprintf(stderr, "wmqtt-say: %s\n", err);
			return 1;
		}
		if (exportTo)
			printf("identity %s written to %s; keep it secret and use --import-identity on the other computer\n", myUid, exportTo);
		else {
			if (!wq_init(keyfile)) {
				fprintf(stderr, "wmqtt-say: cannot read the imported identity\n");
				return 1;
			}
			printf("this computer now uses identity %s\n", myUid);
		}
		return 0;
	}
	wq_set_space(space, getenv("WMQTT_PHRASE"));
	wq_want_history = history;
	wq_quiet = !listening;	/* a one-shot sender does not come and go in everyone's people list */
	wq_claim_name = asMe || claim;	/* a bot identity must not take over its account's name by accident */
	wq_hooks.msg = hookMsg;
	wq_hooks.changed = hookChanged;

	for (int r = 0; r < nrooms; r++)
		wq_room(rooms[r])->joined = 1;
	if (wq_start(host, port, tls, cafile, user, getenv("WMQTT_PASSWORD"), listening) != MOSQ_ERR_SUCCESS && connState != 1) {
		fprintf(stderr, "wmqtt-say: cannot reach %s:%d\n", host, port);
	}
	run(10, isConnected);
	if (connState != 2) {
		fprintf(stderr, "wmqtt-say: not connected: %s\n", statusExtra);
		return 1;
	}
	run(0.5, NULL);	/* retained presence: who is there, and their keys */

	Conv *c = NULL;
	if (to) {
		for (int w = 0; w < 100 && !wq_peer_nick(to) && !stop; w++)
			run(0.05, NULL);
		Peer *p = wq_peer_nick(to);
		if (!p) {
			fprintf(stderr, "wmqtt-say: nobody called %s has been seen in space %s\n", to, cfgSpace);
			wq_stop(0);
			return 1;
		}
		c = wq_dm(p->uid, p->nick);
	} else if (nrooms)
		c = wq_room(rooms[0]);

	if (who) {
		for (int k = 0; k < npeers; k++)
			if (peers[k].status != ST_OFF)
				printf("%s%s%s%s%s%s%s%s%s\n", peers[k].nick, peers[k].status == ST_AWAY ? " (away)" : "", peers[k].clash ? " (other key)" : "",
				       peers[k].verified ? " (verified)" : "", *peers[k].account ? " [" : "", peers[k].account,
				       *peers[k].account ? "]" : "", *peers[k].note ? " - " : "", peers[k].note);
	}

	int rc = 0;
	int sendSomething = file || op || topic || pin || i < argc || (!listening && !who && !ncmds);
	if (sendSomething && !c) {
		fprintf(stderr, "wmqtt-say: say where: -r room or -t nick\n");
		wq_stop(0);
		return 2;
	}
	run(0.3, NULL);	/* subscription answers: private rooms */
	if (wq_no_access()) {
		fprintf(stderr, "wmqtt-say: %s\n", user ? "this account may log in but is not allowed to chat in this space (it needs the wmqtt-chat role)"
			: "this broker needs an account: use --signup, or -u with WMQTT_PASSWORD");
		wq_stop(0);
		return 3;
	}
	if (c && c->denied) {
		fprintf(stderr, "wmqtt-say: #%s is private and this account is not a member\n", c->name);
		wq_stop(0);
		return 3;
	}
	pendingConv = c;
	showSys = ncmds > 0;
	if (ncmds && history)
		run(1.5, NULL);	/* let the archive's replay arrive first */
	for (int k = 0; k < ncmds; k++) {
		sending = 1;
		wq_command(c, cmds[k]);
		sending = 0;
		run(0.3, NULL);
	}
	if (topic)
		wq_set_topic(c, topic);
	if (pin)
		wq_set_pin(c, pin);
	if (op) {
		int asMod = !strcmp(op, "remove");
		sending = 1;
		wq_send(c, asMod ? "delete" : op, opRef, opText, (int)strlen(opText), NULL, 0, NULL, asMod);
		sending = 0;
	}
	if (file) {
		int before = c->n;
		sending = 1;
		wq_send_file(c, file);
		sending = 0;
		Msg *m = c->n > before ? &c->m[c->n - 1] : NULL;
		setPending(m && m->mine ? m : NULL);
		run(1200, isAcked);
		m = pendingMsg();
		if (!m || m->acked < 0)
			rc = 3;
	}
	if (i < argc) {	/* the rest of the arguments are one message */
		char text[4096] = "";
		for (int k = i; k < argc; k++)
			snprintf(text + strlen(text), sizeof text - strlen(text), "%s%s", k > i ? " " : "", argv[k]);
		sending = 1;
		setPending(wq_send(c, NULL, replyTo, text, (int)strlen(text), NULL, burn, text, 0));
		sending = 0;
		if (wq_waiting())	/* the connection dropped: it waits, give it a minute */
			run(60, outboxEmpty);
		run(10, isAcked);
		Msg *m = pendingMsg();
		if (m && m->acked < 0) {
			fprintf(stderr, "wmqtt-say: the broker refused it (%s)\n", mosquitto_reason_string(m->refusedWhy));
			rc = 3;
		} else if (m && !m->acked) {
			fprintf(stderr, "wmqtt-say: not delivered: %s\n", connState == 2 ? "no answer from the broker" : "could not connect to the broker");
			rc = 3;
		}
		if (!m)
			rc = 1;
	} else if (sendSomething && !file && !op && !topic && !pin) {	/* lines from stdin */
		char line[4096];
		while (!stop && fgets(line, sizeof line, stdin)) {
			line[strcspn(line, "\n")] = 0;
			if (!*line)
				continue;
			for (int wait; (wait = wq_rate_wait()) > 0; )	/* two lines a second: the pace everyone's client accepts */
				run(wait / 1000.0 + 0.02, NULL);
			run(0.05, NULL);	/* notice a connection that dropped while we waited for this line */
			sending = 1;
			setPending(wq_send(c, NULL, replyTo, line, (int)strlen(line), NULL, burn, line, 0));
			sending = 0;
			Msg *m = pendingMsg();
			if (m && m->waiting)	/* the connection is down: it goes out when it is back */
				continue;
			run(10, isAcked);
			m = pendingMsg();
			if (m && !m->acked && connState != 2) {	/* sent just as the line went down: it is resent on reconnect */
				run(60, answered);
				m = pendingMsg();
			}
			if (!m || m->acked <= 0)
				rc = 3;
		}
		if (wq_waiting()) {	/* lines typed during an outage: give the connection a minute */
			run(60, outboxEmpty);
			run(2, NULL);
			if (wq_waiting()) {
				fprintf(stderr, "wmqtt-say: %d lines are still waiting for a connection\n", wq_waiting());
				rc = 3;
			}
		}
		if (rc == 3)
			fprintf(stderr, "wmqtt-say: some lines were not delivered\n");
	}
	run(0.4, NULL);	/* let QoS 1 and 2 exchanges finish */

	if (listening)
		run(forSecs, NULL);
	wq_stop(0);
	return rc;
}
