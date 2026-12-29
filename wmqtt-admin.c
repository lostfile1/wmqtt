/*
 * wmqtt-admin - room permissions for WMQtt on a Mosquitto broker.
 *
 * Uses the Dynamic Security plugin, as set up by "wmqtt-signup --setup".
 * The broker enforces every rule here; clients cannot get around them.
 *
 *   private  SPACE ROOM          only members may read or write the room
 *   public   SPACE ROOM          undo private
 *   announce SPACE ROOM          read-only: only moderators post, set the topic or pin
 *   open     SPACE ROOM          undo announce
 *   member   SPACE ROOM USER     let USER into a private room      (unmember to undo)
 *   mod      SPACE ROOM USER     make USER a moderator of the room (unmod to undo)
 *   rooms                        list rooms that have rules
 *   ban USER [TIME] [reason]     lock an account out (TIME like 30m, 12h, 7d; none: until unban)
 *   unban USER                   let it back in
 *   bans                         list banned accounts
 *   unban-expired                end bans whose time is up (wmqtt-signup does this every minute)
 *   moderator USER               moderator of the whole server: reads reports, removes messages
 *                                in every room (unmoderator to undo)
 *
 *   options: -h host  -p port  -u admin  --tls  --cafile file
 *   the admin password is read from WMQTT_ADMIN_PASSWORD
 */
#include <mosquitto.h>
#ifndef MQTT_PROTOCOL_H		/* Mosquitto 2.0; from 2.1 mosquitto.h includes it */
#include <mqtt_protocol.h>
#endif
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CONTROL "$CONTROL/dynamic-security/v1"
#define ROLE_CHAT "wmqtt-chat"
#define RULE_PRIORITY 10	/* above wmqtt-chat's general "wmqtt/#" allow */
#define ROLE_PRIORITY 10	/* member and moderator roles outrank wmqtt-chat */

static int answered, failed, listing;	/* listing: 1 rooms, 2 bans, 3 expired bans */
static char followUp[8192];			/* unban-expired: the second request */
static char request[8192];

static void level(char *dst, size_t n, const char *src)
{
	size_t j = 0;
	for (; src && *src && j + 1 < n; src++)
		if (isalnum((unsigned char)*src) || *src == '-' || *src == '_')
			dst[j++] = (char)tolower((unsigned char)*src);
	dst[j] = 0;
}

/* user names keep their case: Mosquitto user names are case sensitive */
static int userOk(const char *u)
{
	if (!*u || strlen(u) > 64)
		return 0;
	for (; *u; u++)
		if (!isalnum((unsigned char)*u) && *u != '-' && *u != '_' && *u != '.')
			return 0;
	return 1;
}

static void add(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void add(const char *fmt, ...)
{
	va_list ap;
	size_t n = strlen(request);
	if (n == 0)
		strcpy(request, "{\"commands\":[");
	else
		strcat(request, ",");
	n = strlen(request);
	va_start(ap, fmt);
	vsnprintf(request + n, sizeof request - n, fmt, ap);
	va_end(ap);
}

static void acl(const char *cmd, const char *role, const char *type, const char *topic, int allow)
{
	if (!strcmp(cmd, "addRoleACL"))
		add("{\"command\":\"addRoleACL\",\"rolename\":\"%s\",\"acltype\":\"%s\",\"topic\":\"%s\",\"allow\":%s,\"priority\":%d}",
		    role, type, topic, allow ? "true" : "false", RULE_PRIORITY);
	else
		add("{\"command\":\"removeRoleACL\",\"rolename\":\"%s\",\"acltype\":\"%s\",\"topic\":\"%s\"}", role, type, topic);
}

static void on_message(struct mosquitto *m, void *o, const struct mosquitto_message *msg)
{
	(void)m; (void)o;
	char *json = malloc((size_t)msg->payloadlen + 1);
	if (!json)
		return;
	if (msg->payloadlen)
		memcpy(json, msg->payload, (size_t)msg->payloadlen);
	json[msg->payloadlen] = 0;
	/* one response per command, in order */
	for (char *p = strstr(json, "\"command\""); p; p = strstr(p + 1, "\"command\"")) {
		char *next = strstr(p + 1, "\"command\"");
		char *e = strstr(p, "\"error\":\"");
		if (e && (!next || e < next)) {
			char why[200];
			snprintf(why, sizeof why, "%.*s", (int)strcspn(e + 9, "\""), e + 9);
			if (!strstr(why, "already") && !strstr(why, "not found") && !strstr(why, "Internal error")) {
				fprintf(stderr, "wmqtt-admin: %s\n", why);
				failed = 1;
			}
		}
	}
	if (listing == 2 || listing == 3) {	/* clients, with their descriptions */
		time_t now = time(NULL);
		int any = 0;
		for (char *u = strstr(json, "\"username\":\""); u; ) {
			char *next = strstr(u + 12, "\"username\":\"");
			char user[64];
			snprintf(user, sizeof user, "%.*s", (int)strcspn(u + 12, "\""), u + 12);
			static const char mark[] = "\"textdescription\":\"wmqtt-ban until=";
			char *d = strstr(u, mark);
			if (d && (!next || d < next) && userOk(user)) {
				long until = atol(d + strlen(mark));
				char *r = strstr(d, "reason=");
				char why[120] = "";
				if (r && (!next || r < next))
					snprintf(why, sizeof why, "%.*s", (int)strcspn(r + 7, "\""), r + 7);
				if (listing == 2) {
					char when[40] = "until unbanned";
					if (until) {
						struct tm tm;
						time_t t = until;
						localtime_r(&t, &tm);
						strftime(when, sizeof when, "until %Y-%m-%d %H:%M", &tm);
					}
					printf("%-20s %s%s%s\n", user, when, *why ? "  " : "", why);
					any = 1;
				} else if (until > 0 && until <= now) {
					size_t l = strlen(followUp);
					snprintf(followUp + l, sizeof followUp - l, "%s{\"command\":\"enableClient\",\"username\":\"%s\"},"
						 "{\"command\":\"modifyClient\",\"username\":\"%s\",\"textdescription\":\"\"}",
						 l ? "," : "", user, user);
					printf("ban ended for %s\n", user);
					any = 1;
				}
			}
			u = next;
		}
		if (!any)
			printf(listing == 2 ? "nobody is banned\n" : "no ban has run out\n");
		free(json);
		answered = 1;
		return;
	}
	if (listing) {
		char *r = strstr(json, "\"rolenames\":[");
		if (!r)
			r = strstr(json, "\"roles\":[");
		int any = 0;
		for (char *q = r ? strchr(r, '[') : NULL; q && *q && *q != ']'; q++) {
			if (*q != '"')
				continue;
			char name[200];
			size_t n = strcspn(q + 1, "\"");
			snprintf(name, sizeof name, "%.*s", (int)n, q + 1);
			q += n + 1;
			if (!strncmp(name, "wmqtt-room-", 11)) {
				printf("private room   %s\n", name + 11);
				any = 1;
			} else if (!strncmp(name, "wmqtt-mod-", 10)) {
				printf("moderated room %s\n", name + 10);
				any = 1;
			}
		}
		if (!any)
			printf("no room has rules yet\n");
	}
	free(json);
	answered = 1;
}

static void on_connect(struct mosquitto *m, void *o, int rc, int flags, const mosquitto_property *props)
{
	(void)o; (void)flags; (void)props;
	if (rc) {
		fprintf(stderr, "wmqtt-admin: connect refused: %s\n", mosquitto_reason_string(rc));
		exit(1);
	}
	mosquitto_subscribe(m, NULL, CONTROL "/response", 1);
}

static void on_subscribe(struct mosquitto *m, void *o, int mid, int n, const int *granted)
{
	(void)o; (void)mid;
	if (n < 1 || granted[0] >= 128) {
		fprintf(stderr, "wmqtt-admin: this account may not manage the broker (is it the Dynamic Security admin?)\n");
		exit(1);
	}
	strcat(request, "]}");
	mosquitto_publish(m, NULL, CONTROL, (int)strlen(request), request, 1, false);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: wmqtt-admin [-h host] [-p port] [-u admin] [--tls] [--cafile file] COMMAND\n"
		"  private SPACE ROOM | public SPACE ROOM\n"
		"  announce SPACE ROOM | open SPACE ROOM\n"
		"  member SPACE ROOM USER | unmember SPACE ROOM USER\n"
		"  mod SPACE ROOM USER | unmod SPACE ROOM USER\n"
		"  rooms\n"
		"  ban USER [30m|12h|7d] [reason] | unban USER | bans | unban-expired\n"
		"  moderator USER | unmoderator USER   (the whole server: reports, removals)\n"
		"  admin password: WMQTT_ADMIN_PASSWORD\n");
	exit(2);
}

#include "wmqtt-version.h"
#define WMQTT_ADMIN_VERSION WQ_VERSION

int main(int argc, char **argv)
{
	const char *host = "localhost", *admin = "admin", *cafile = NULL;
	int port = 1883, tls = 0, i;
	for (i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (!strcmp(a, "-h") && v) host = v, i++;
		else if (!strcmp(a, "-p") && v) port = atoi(v), i++;
		else if (!strcmp(a, "-u") && v) admin = v, i++;
		else if (!strcmp(a, "--tls")) tls = 1;
		else if (!strcmp(a, "--cafile") && v) cafile = v, tls = 1, i++;
		else if (!strcmp(a, "--version")) return printf("wmqtt-admin " WMQTT_ADMIN_VERSION "\n"), 0;
		else if (a[0] == '-') usage();
		else break;
	}
	if (i >= argc)
		usage();
	const char *cmd = argv[i];
	char space[40] = "", room[40] = "", role[120], topic[200], sub[200];
	const char *user = i + 3 < argc ? argv[i + 3] : "";
	if (i + 2 < argc) {
		level(space, sizeof space, argv[i + 1]);
		level(room, sizeof room, argv[i + 2]);
	}
	snprintf(topic, sizeof topic, "wmqtt/%s/room/%s/#", space, room);
	if (!strcmp(cmd, "rooms")) {
		listing = 1;
		add("{\"command\":\"listRoles\"}");
	} else if (!strcmp(cmd, "bans") || !strcmp(cmd, "unban-expired")) {
		listing = !strcmp(cmd, "bans") ? 2 : 3;
		add("{\"command\":\"listClients\",\"verbose\":true}");
	} else if (!strcmp(cmd, "ban") || !strcmp(cmd, "unban")) {
		const char *who = i + 1 < argc ? argv[i + 1] : "";
		if (!userOk(who))
			usage();
		if (!strcmp(cmd, "unban"))
			add("{\"command\":\"enableClient\",\"username\":\"%s\"},"
			    "{\"command\":\"modifyClient\",\"username\":\"%s\",\"textdescription\":\"\"}", who, who);
		else {
			long secs = 0;
			int at = i + 2;
			if (at < argc && isdigit((unsigned char)argv[at][0])) {	/* 30m, 12h, 7d */
				char *end;
				long n = strtol(argv[at], &end, 10);
				int mult = !*end ? 1 : !strcmp(end, "s") ? 1 : !strcmp(end, "m") ? 60 : !strcmp(end, "h") ? 3600 : !strcmp(end, "d") ? 86400 : 0;
				if (!mult || n <= 0 || n > 3650L * 86400 / mult) {
					fprintf(stderr, "wmqtt-admin: a ban lasts N, Ns, Nm, Nh or Nd (like 30m or 7d), not \"%s\"\n", argv[at]);
					return 2;
				}
				secs = n * mult;
				at++;
			}
			char why[120] = "";
			for (; at < argc; at++) {	/* the reason: plain words only, it goes into JSON */
				if (*why && strlen(why) + 2 < sizeof why)
					strcat(why, " ");
				for (const char *c = argv[at]; *c && strlen(why) + 2 < sizeof why; c++)
					if (isalnum((unsigned char)*c) || strchr(" .,-_!?", *c)) {
						size_t l = strlen(why);
						why[l] = *c;
						why[l + 1] = 0;
					}
			}
			add("{\"command\":\"disableClient\",\"username\":\"%s\"},"
			    "{\"command\":\"modifyClient\",\"username\":\"%s\",\"textdescription\":\"wmqtt-ban until=%ld reason=%s\"}",
			    who, who, secs ? (long)time(NULL) + secs : 0L, why);
		}
	} else if (!strcmp(cmd, "moderator") || !strcmp(cmd, "unmoderator")) {
		const char *who = i + 1 < argc ? argv[i + 1] : "";
		if (!userOk(who))
			usage();
		if (!strcmp(cmd, "moderator")) {
			add("{\"command\":\"createRole\",\"rolename\":\"wmqtt-moderators\",\"acls\":["
			    "{\"acltype\":\"subscribePattern\",\"topic\":\"wmqtt/+/report\",\"allow\":true,\"priority\":%d},"
			    "{\"acltype\":\"publishClientReceive\",\"topic\":\"wmqtt/+/report\",\"allow\":true,\"priority\":%d},"
			    "{\"acltype\":\"publishClientSend\",\"topic\":\"wmqtt/+/room/+/mod\",\"allow\":true,\"priority\":%d}]}",
			    RULE_PRIORITY, RULE_PRIORITY, RULE_PRIORITY);
			add("{\"command\":\"addClientRole\",\"username\":\"%s\",\"rolename\":\"wmqtt-moderators\",\"priority\":%d}",
			    who, ROLE_PRIORITY);
		} else
			add("{\"command\":\"removeClientRole\",\"username\":\"%s\",\"rolename\":\"wmqtt-moderators\"}", who);
	} else if (!*space || !*room)
		usage();
	else if (!strcmp(cmd, "private") || !strcmp(cmd, "public")) {
		int on = !strcmp(cmd, "private");
		const char *op = on ? "addRoleACL" : "removeRoleACL";
		snprintf(role, sizeof role, "wmqtt-room-%s-%s", space, room);
		/* everyone else: no posting, no subscribing, and nothing delivered through wildcards */
		acl(op, ROLE_CHAT, "publishClientSend", topic, 0);
		acl(op, ROLE_CHAT, "subscribePattern", topic, 0);
		acl(op, ROLE_CHAT, "publishClientReceive", topic, 0);
		if (on)
			add("{\"command\":\"createRole\",\"rolename\":\"%s\",\"acls\":["
			    "{\"acltype\":\"publishClientSend\",\"topic\":\"%s\",\"allow\":true,\"priority\":%d},"
			    "{\"acltype\":\"subscribePattern\",\"topic\":\"%s\",\"allow\":true,\"priority\":%d},"
			    "{\"acltype\":\"publishClientReceive\",\"topic\":\"%s\",\"allow\":true,\"priority\":%d}]}",
			    role, topic, RULE_PRIORITY, topic, RULE_PRIORITY, topic, RULE_PRIORITY);
		else
			add("{\"command\":\"deleteRole\",\"rolename\":\"%s\"}", role);
	} else if (!strcmp(cmd, "announce") || !strcmp(cmd, "open")) {
		int on = !strcmp(cmd, "announce");
		const char *op = on ? "addRoleACL" : "removeRoleACL";
		const char *leaf[] = { "msg", "meta", "pin", "lock", "sticker/#" };
		for (int k = 0; k < 5; k++) {
			snprintf(sub, sizeof sub, "wmqtt/%s/room/%s/%s", space, room, leaf[k]);
			acl(op, ROLE_CHAT, "publishClientSend", sub, 0);
		}
		snprintf(role, sizeof role, "wmqtt-mod-%s-%s", space, room);
		if (on)	/* moderators post anywhere in the room, the moderator topic included */
			add("{\"command\":\"createRole\",\"rolename\":\"%s\",\"acls\":["
			    "{\"acltype\":\"publishClientSend\",\"topic\":\"%s\",\"allow\":true,\"priority\":%d}]}",
			    role, topic, RULE_PRIORITY);
	} else if (!strcmp(cmd, "member") || !strcmp(cmd, "unmember") || !strcmp(cmd, "mod") || !strcmp(cmd, "unmod")) {
		if (!userOk(user))
			usage();
		int isMod = !strcmp(cmd, "mod") || !strcmp(cmd, "unmod");
		int on = !strcmp(cmd, "member") || !strcmp(cmd, "mod");
		snprintf(role, sizeof role, "wmqtt-%s-%s-%s", isMod ? "mod" : "room", space, room);
		if (isMod && on)	/* make sure the moderator role exists, also for rooms that are not read-only */
			add("{\"command\":\"createRole\",\"rolename\":\"%s\",\"acls\":["
			    "{\"acltype\":\"publishClientSend\",\"topic\":\"%s\",\"allow\":true,\"priority\":%d}]}",
			    role, topic, RULE_PRIORITY);
		if (on)
			add("{\"command\":\"addClientRole\",\"username\":\"%s\",\"rolename\":\"%s\",\"priority\":%d}", user, role, ROLE_PRIORITY);
		else
			add("{\"command\":\"removeClientRole\",\"username\":\"%s\",\"rolename\":\"%s\"}", user, role);
	} else
		usage();

	if (!getenv("WMQTT_ADMIN_PASSWORD")) {
		fprintf(stderr, "wmqtt-admin: set WMQTT_ADMIN_PASSWORD to the Dynamic Security admin password\n");
		return 2;
	}
	mosquitto_lib_init();
	struct mosquitto *m = mosquitto_new(NULL, true, NULL);
	mosquitto_int_option(m, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (cafile)
		mosquitto_tls_set(m, cafile, NULL, NULL, NULL, NULL);
	else if (tls)
		mosquitto_int_option(m, MOSQ_OPT_TLS_USE_OS_CERTS, 1);
	mosquitto_username_pw_set(m, admin, getenv("WMQTT_ADMIN_PASSWORD"));
	mosquitto_connect_v5_callback_set(m, on_connect);
	mosquitto_message_callback_set(m, on_message);
	mosquitto_subscribe_callback_set(m, on_subscribe);
	if (mosquitto_connect(m, host, port, 30)) {
		fprintf(stderr, "wmqtt-admin: cannot reach %s:%d\n", host, port);
		return 1;
	}
	for (int k = 0; k < 100 && !answered; k++)
		mosquitto_loop(m, 100, 1);
	if (answered && listing == 3 && *followUp) {	/* now end the bans that ran out */
		char req[8300];
		snprintf(req, sizeof req, "{\"commands\":[%s]}", followUp);
		answered = 0;
		listing = 0;
		mosquitto_publish(m, NULL, CONTROL, (int)strlen(req), req, 1, false);
		for (int k = 0; k < 100 && !answered; k++)
			mosquitto_loop(m, 100, 1);
	}
	mosquitto_disconnect(m);
	mosquitto_destroy(m);
	if (!answered) {
		fprintf(stderr, "wmqtt-admin: no answer from the Dynamic Security plugin\n");
		return 1;
	}
	if (!failed && !listing)
		printf("done\n");
	return failed;
}
