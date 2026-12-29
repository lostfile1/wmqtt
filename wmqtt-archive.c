/*
 * wmqtt-archive - room history service for WMQtt.
 *
 * MQTT keeps no history, so this small headless program does: it records every
 * room message of one space and replays what a client missed when asked.
 *
 * It needs no keys.  Messages are stored exactly as they travelled (sealed
 * payload, sender key, signature), so clients verify and decrypt replays the
 * same way as live messages, and the archive cannot read or forge anything.
 *
 * Requests arrive on a SHARED SUBSCRIPTION ($share/wmqtt-archive/...).  Run
 * two or three archivers for redundancy: each records everything through its
 * own ordinary subscription, and the broker hands each request to exactly one
 * of them.
 *
 *   wmqtt-archive -s space [-h host] [-p port] [-u user] [-d dir]
 *                 [-n name] [--tls] [--cafile file] [--max-file MB]
 *   The broker password is read from the environment: WMQTT_PASSWORD.
 */
#include "wmqtt-version.h"
#include <mosquitto.h>
#ifndef MQTT_PROTOCOL_H		/* Mosquitto 2.0; from 2.1 mosquitto.h includes it */
#include <mqtt_protocol.h>
#endif
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>

#define SESSION_EXPIRY (7 * 24 * 3600)
#define REPLAY_MAX 1000		/* lines replayed per request; a part of a big file is one line */

static char base[96], dir[400] = ".";
static char seen[256][24];	/* recent message ids: QoS 1 may deliver twice */
static int seenAt;

static void level(char *dst, size_t n, const char *src)
{
	size_t j = 0;
	for (; src && *src && j + 1 < n; src++)
		if (isalnum((unsigned char)*src) || *src == '-' || *src == '_')
			dst[j++] = (char)tolower((unsigned char)*src);
	dst[j] = 0;
}

/* one tab-separated field: no tabs or newlines inside */
static void clean(char *dst, size_t n, const char *src) __attribute__((unused));
static void clean(char *dst, size_t n, const char *src)
{
	size_t j = 0;
	for (; src && *src && j + 1 < n; src++)
		dst[j++] = *src == '\t' || *src == '\n' || *src == '\r' ? ' ' : *src;
	dst[j] = 0;
}

/* ---- every user property of a message is kept, percent-encoded, so a replay
 * carries exactly what was signed */

static void enc(char *dst, size_t n, const char *src)
{
	size_t j = 0;
	for (; *src && j + 4 < n; src++) {
		unsigned char c = (unsigned char)*src;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == ':')
			dst[j++] = (char)c;
		else
			j += (size_t)snprintf(dst + j, n - j, "%%%02X", c);
	}
	dst[j] = 0;
}

static void dec(char *s)
{
	char *o = s;
	for (; *s; s++) {
		unsigned v;
		if (*s == '%' && isxdigit((unsigned char)s[1]) && isxdigit((unsigned char)s[2]) && sscanf(s + 1, "%2x", &v) == 1) {
			*o++ = (char)v;
			s += 2;
		} else
			*o++ = *s;
	}
	*o = 0;
}

typedef struct {
	char props[6000];	/* k=v&k=v, encoded */
	char mid[24], ts[24], since[24], until[24];
	int skip;		/* burning messages are not archived */
	int isFile;
	long size;		/* a big file's whole size */
} Hdr;

static long maxFile = 25L * 1024 * 1024;	/* bigger files are not kept; 0: no files */
static long keepDays, keepBytes;		/* retention: 0 keeps everything */

/* retention: drop lines older than keepDays, then the oldest until the file is under keepBytes */
static void pruneFile(const char *path)
{
	struct stat st;
	if (stat(path, &st) || (!keepDays && (!keepBytes || st.st_size <= keepBytes)))
		return;
	FILE *f = fopen(path, "r");
	if (!f)
		return;
	char tmp[700];
	snprintf(tmp, sizeof tmp, "%s.prune", path);
	FILE *o = fopen(tmp, "w");
	if (!o) {
		fclose(f);
		return;
	}
	long cutoff = keepDays ? (long)time(NULL) - keepDays * 86400 : 0;
	long skip = keepBytes && st.st_size > keepBytes ? st.st_size - keepBytes : 0, done = 0, dropped = 0;
	char *line = NULL;
	size_t cap = 0;
	ssize_t got;
	while ((got = getline(&line, &cap, f)) > 0) {
		done += got;
		long ts = !strncmp(line, "v2\t", 3) ? atol(line + 3) : 0;
		if ((cutoff && ts && ts < cutoff) || done <= skip) {
			dropped++;
			continue;
		}
		fwrite(line, 1, (size_t)got, o);
	}
	free(line);
	fclose(f);
	if (fclose(o) || !dropped) {
		unlink(tmp);
		return;
	}
	rename(tmp, path);
	printf("pruned %ld old lines from %s\n", dropped, path);
	fflush(stdout);
}

static void pruneAll(void)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	char path[900];
	while (d && (e = readdir(d))) {
		size_t l = strlen(e->d_name);
		if (l > 4 && !strcmp(e->d_name + l - 4, ".log")) {
			snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
			pruneFile(path);
		}
	}
	if (d)
		closedir(d);
}

static void readHdr(const mosquitto_property *props, Hdr *h)
{
	const mosquitto_property *it = props;
	char *k, *v;
	memset(h, 0, sizeof *h);
	for (int first = 1; (it = mosquitto_property_read_string_pair(it, MQTT_PROP_USER_PROPERTY, &k, &v, !first)); first = 0) {
		char ek[100], ev[1500];
		if (!strcmp(k, "mid"))
			level(h->mid, sizeof h->mid, v);
		else if (!strcmp(k, "ts"))
			level(h->ts, sizeof h->ts, v);
		else if (!strcmp(k, "since"))
			level(h->since, sizeof h->since, v);
		else if (!strcmp(k, "until"))	/* a client browsing one day */
			level(h->until, sizeof h->until, v);
		else if (!strcmp(k, "burn"))
			h->skip = 1;
		else if (!strcmp(k, "file"))
			h->isFile = 1;
		else if (!strcmp(k, "size"))
			h->size = atol(v);
		if (strcmp(k, "room")) {	/* "room" is added on replay */
			enc(ek, sizeof ek, k);
			enc(ev, sizeof ev, v);
			if (strlen(h->props) + strlen(ek) + strlen(ev) + 3 < sizeof h->props)
				snprintf(h->props + strlen(h->props), sizeof h->props - strlen(h->props), "%s%s=%s", *h->props ? "&" : "", ek, ev);
		}
		free(k);
		free(v);
	}
}

/* file format, one message per line:  v2  sort-time  content-type  properties  payload-hex */
static void record(const char *room, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	Hdr h;
	char path[520], *ct = NULL, ctype[100] = "text/plain";
	readHdr(props, &h);
	if (h.skip || !*h.mid)
		return;
	if (h.isFile && ((h.size > msg->payloadlen ? h.size : msg->payloadlen) > maxFile))
		return;
	for (int i = 0; i < 256; i++)
		if (!strcmp(seen[i], h.mid))
			return;
	snprintf(seen[seenAt++ % 256], sizeof seen[0], "%s", h.mid);
	if (mosquitto_property_read_string(props, MQTT_PROP_CONTENT_TYPE, &ct, false) && ct) {
		enc(ctype, sizeof ctype, ct);
		free(ct);
	}
	snprintf(path, sizeof path, "%s/%s.log", dir, room);
	FILE *f = fopen(path, "a");
	if (!f) {
		perror(path);
		return;
	}
	/* sort by the sender's time when it is plausible (catching up after downtime), else by now */
	long now = (long)time(NULL), ts = atol(h.ts);
	if (ts > now + 600 || ts < now - SESSION_EXPIRY)
		ts = now;
	fprintf(f, "v2\t%ld\t%s\t%s\t", ts, ctype, h.props);
	static const char hx[] = "0123456789abcdef";
	char *out = malloc((size_t)msg->payloadlen * 2 + 2);
	for (int i = 0; out && i < msg->payloadlen; i++) {
		unsigned char b = ((unsigned char *)msg->payload)[i];
		out[i * 2] = hx[b >> 4];
		out[i * 2 + 1] = hx[b & 15];
	}
	if (out) {
		out[msg->payloadlen * 2] = '\n';
		fwrite(out, 1, (size_t)msg->payloadlen * 2 + 1, f);
		free(out);
	}
	fclose(f);
}

static int nib(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 0;
}

static void replay(struct mosquitto *m, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	Hdr h;
	char room[40], raw[48], path[520], pre[128], *rt = NULL;
	void *corr = NULL;
	uint16_t clen = 0;
	readHdr(props, &h);
	snprintf(raw, sizeof raw, "%.*s", msg->payloadlen < 40 ? msg->payloadlen : 40, (char *)msg->payload);
	level(room, sizeof room, raw);
	mosquitto_property_read_string(props, MQTT_PROP_RESPONSE_TOPIC, &rt, false);
	mosquitto_property_read_binary(props, MQTT_PROP_CORRELATION_DATA, &corr, &clen, false);
	/* reply only into this space's user tree */
	snprintf(pre, sizeof pre, "%s/user/", base);
	size_t rl = rt ? strlen(rt) : 0;
	if (!*room || !rt || strncmp(rt, pre, strlen(pre)) || rl < 5 || strcmp(rt + rl - 5, "/hist") || strpbrk(rt, "+#")) {
		free(rt);
		free(corr);
		return;
	}
	long since = atol(h.since), until = atol(h.until);
	snprintf(path, sizeof path, "%s/%s.log", dir, room);
	FILE *f = fopen(path, "r");
	/* first pass: where the newest lines start (files make lines big, so they are not kept in memory) */
	static long ring[REPLAY_MAX];
	int n = 0;
	char *line = NULL;
	size_t cap = 0;
	long at = 0;
	ssize_t got;
	while (f && (got = getline(&line, &cap, f)) > 0) {
		if (!strncmp(line, "v2\t", 3) && atol(line + 3) > since && (!until || atol(line + 3) <= until))	/* older versions' lines are not replayed */
			ring[n++ % REPLAY_MAX] = at;
		at += got;
	}
	int sent = 0;
	for (int i = n > REPLAY_MAX ? n - REPLAY_MAX : 0; f && i < n; i++) {
		if (fseek(f, ring[i % REPLAY_MAX], SEEK_SET) || getline(&line, &cap, f) <= 0)
			continue;
		char *fld[5], *s = line;
		int k = 0;
		for (; k < 5 && s; k++) {
			fld[k] = s;
			s = strchr(s, '\t');
			if (s)
				*s++ = 0;
		}
		if (k < 5)
			continue;
		fld[4][strcspn(fld[4], "\n")] = 0;
		size_t plen = strlen(fld[4]) / 2;
		unsigned char *payload = malloc(plen + 1);
		for (size_t j = 0; j < plen; j++)
			payload[j] = (unsigned char)(nib(fld[4][j * 2]) << 4 | nib(fld[4][j * 2 + 1]));
		mosquitto_property *p = NULL;
		char *save = NULL;
		for (char *kv = strtok_r(fld[3], "&", &save); kv; kv = strtok_r(NULL, "&", &save)) {
			char *eq = strchr(kv, '=');
			if (!eq)
				continue;
			*eq = 0;
			dec(kv);
			dec(eq + 1);
			mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, kv, eq + 1);
		}
		mosquitto_property_add_string_pair(&p, MQTT_PROP_USER_PROPERTY, "room", room);
		dec(fld[2]);
		mosquitto_property_add_string(&p, MQTT_PROP_CONTENT_TYPE, fld[2]);
		if (corr)
			mosquitto_property_add_binary(&p, MQTT_PROP_CORRELATION_DATA, corr, clen);
		mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 300);
		int prc = mosquitto_publish_v5(m, NULL, rt, (int)plen, payload, 1, false, p);
		if (prc)
			fprintf(stderr, "replay publish failed: %s\n", mosquitto_strerror(prc));
		mosquitto_property_free_all(&p);
		free(payload);
		sent++;
	}
	if (f)
		fclose(f);
	free(line);
	printf("replayed %d lines of #%s to %s\n", sent, room, rt);
	fflush(stdout);
	free(rt);
	free(corr);
}

static void on_message(struct mosquitto *m, void *o, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	(void)o;
	size_t bl = strlen(base);
	if (strncmp(msg->topic, base, bl) || msg->topic[bl] != '/')
		return;
	const char *rest = msg->topic + bl + 1;
	if (!strcmp(rest, "svc/history")) {
		replay(m, msg, props);
	} else if (!strncmp(rest, "room/", 5)) {
		char room[40], raw[64];
		const char *end = strchr(rest + 5, '/');
		if (!end || strcmp(end, "/msg"))
			return;
		snprintf(raw, sizeof raw, "%.*s", (int)(end - rest - 5), rest + 5);
		level(room, sizeof room, raw);
		if (*room)
			record(room, msg, props);
	}
}

static void on_connect(struct mosquitto *m, void *o, int rc, int flags, const mosquitto_property *props)
{
	(void)o; (void)props;
	char t[200];
	if (rc) {
		fprintf(stderr, "connect refused: %s\n", mosquitto_reason_string(rc));
		return;
	}
	/* everything said in every room: an ordinary subscription, each archiver gets its own copy */
	snprintf(t, sizeof t, "%s/room/+/msg", base);
	mosquitto_subscribe_v5(m, NULL, t, 1, 0, NULL);
	/* history requests: a shared subscription, the broker picks one archiver per request */
	snprintf(t, sizeof t, "$share/wmqtt-archive/%s/svc/history", base);
	mosquitto_subscribe_v5(m, NULL, t, 1, 0, NULL);
	printf("connected, session %s\n", flags & 1 ? "resumed (catching up on what was missed)" : "new");
	fflush(stdout);
}

int main(int argc, char **argv)
{
	const char *host = "localhost", *user = NULL, *cafile = NULL, *space = NULL;
	char name[64], cid[160];
	int port = 1883, tls = 0;
	gethostname(name, sizeof name);
	name[sizeof name - 1] = 0;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (!strcmp(a, "--tls"))
			tls = 1;
		else if (!strcmp(a, "--cafile") && v)
			cafile = v, tls = 1, i++;
		else if (!strcmp(a, "-h") && v)
			host = v, i++;
		else if (!strcmp(a, "-p") && v)
			port = atoi(v), i++;
		else if (!strcmp(a, "-u") && v)
			user = v, i++;
		else if (!strcmp(a, "-s") && v)
			space = v, i++;
		else if (!strcmp(a, "-d") && v)
			snprintf(dir, sizeof dir, "%s", v), i++;
		else if (!strcmp(a, "-n") && v)
			snprintf(name, sizeof name, "%s", v), i++;
		else if (!strcmp(a, "--max-file") && v)
			maxFile = (long)(atof(v) * 1024 * 1024), i++;
		else if (!strcmp(a, "--keep-days") && v)
			keepDays = atol(v), i++;
		else if (!strcmp(a, "--keep-size") && v)
			keepBytes = (long)(atof(v) * 1024 * 1024), i++;
		else if (!strcmp(a, "--version")) {
			printf("wmqtt-archive " WQ_VERSION "\n");
			return 0;
		}
		else {
			fprintf(stderr, "usage: wmqtt-archive -s space [-h host] [-p port] [-u user] [-d dir] [-n name] [--tls] [--cafile file]\n"
				"                     [--max-file MB]   files up to this size are kept (default 25, 0: none)\n"
				"                     [--keep-days N] [--keep-size MB]   forget lines older than N days, keep each room under MB\n"
				"       broker password: environment variable WMQTT_PASSWORD\n");
			return 2;
		}
	}
	char sp[40], nm[40];
	level(sp, sizeof sp, space);
	level(nm, sizeof nm, name);
	if (!*sp) {
		fprintf(stderr, "wmqtt-archive: -s space is required\n");
		return 2;
	}
	mkdir(dir, 0700);
	snprintf(base, sizeof base, "wmqtt/%s", sp);
	snprintf(cid, sizeof cid, "wmqtt-archive-%s-%s", sp, nm);

	mosquitto_lib_init();
	/* clean start off: after a restart the broker hands over what was said meanwhile */
	struct mosquitto *m = mosquitto_new(cid, false, NULL);
	mosquitto_int_option(m, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (cafile)
		mosquitto_tls_set(m, cafile, NULL, NULL, NULL, NULL);
	else if (tls)
		mosquitto_int_option(m, MOSQ_OPT_TLS_USE_OS_CERTS, 1);
	if (user)
		mosquitto_username_pw_set(m, user, getenv("WMQTT_PASSWORD"));
	mosquitto_connect_v5_callback_set(m, on_connect);
	mosquitto_message_v5_callback_set(m, on_message);
	mosquitto_property *cp = NULL;
	mosquitto_property_add_int32(&cp, MQTT_PROP_SESSION_EXPIRY_INTERVAL, SESSION_EXPIRY);
	while (mosquitto_connect_bind_v5(m, host, port, 30, NULL, cp)) {
		fprintf(stderr, "cannot reach %s:%d, retrying\n", host, port);
		sleep(5);
	}
	mosquitto_property_free_all(&cp);
	printf("wmqtt-archive %s: space %s on %s:%d, storing in %s\n", nm, sp, host, port, dir);
	fflush(stdout);
	pruneAll();
	time_t lastPrune = time(NULL);
	for (;;) {
		int rc = mosquitto_loop(m, 1000, 1);
		if (rc == MOSQ_ERR_NO_CONN || rc == MOSQ_ERR_CONN_LOST) {
			sleep(5);
			mosquitto_reconnect(m);
		}
		if (time(NULL) - lastPrune >= 3600) {	/* retention, once an hour */
			lastPrune = time(NULL);
			pruneAll();
		}
	}
	return 0;
}
