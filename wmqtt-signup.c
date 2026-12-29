/*
 * wmqtt-signup - self-service account registration for a Mosquitto broker.
 *
 * Runs next to Mosquitto 2.x with the Dynamic Security plugin.  People who
 * have no account yet connect anonymously; anonymous clients may do exactly
 * one thing: publish a sign-up request.  This service receives it, checks
 * the name (and the invite code, if you set one) and creates the broker
 * account through the plugin's control topic.
 *
 *   request   wmqtt-signup/request          payload = the chosen password
 *             user properties: user=<name>  invite=<code>
 *             response topic:  wmqtt-signup/reply/<random>
 *   reply     "ok"  or  "error: <reason>"
 *
 * One-time setup (creates the roles and the anonymous sign-up permission):
 *   WMQTT_ADMIN_PASSWORD=... wmqtt-signup --setup [-h host] [-p port] [-u admin]
 * Then run it as a service:
 *   WMQTT_ADMIN_PASSWORD=... WMQTT_INVITE=code wmqtt-signup [-h host] [-p port] [-u admin]
 *                            [--tls] [--cafile file] [--rate N]
 * Leave WMQTT_INVITE unset for open registration.
 */
#include "wmqtt-core.h"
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

#define CONTROL "$CONTROL/dynamic-security/v1"
#define REQ_TOPIC "wmqtt-signup/request"
#define REPLY_PREFIX "wmqtt-signup/reply/"
#define ROLE_CHAT "wmqtt-chat"		/* registered people: everything under wmqtt/ */
#define ROLE_GUEST "wmqtt-guest"	/* anonymous: may only ask for an account */
#define ROLE_SERVICE "wmqtt-signup-service"
#define GROUP_GUEST "wmqtt-guests"

static const char *admin = "admin", *invite;
static int ratePerMin = 10, setupMode, setupLeft = -1;

typedef struct {
	char id[20], user[40], reply[96], what[32];
	void *corr;
	uint16_t clen;
	time_t at;
} Pending;
static Pending pend[32];
static time_t stamps[64];	/* recent sign-ups and account changes, for the rate limit */
static const char *gHost = "localhost", *gCafile;
static int gPort = 1883, gTls;
static int guard = 1, guardLimit = 40, guardMinutes = 10;	/* flood guard: messages per 10 s, then a timed ban */
static int stampAt;

static void control(struct mosquitto *m, const char *json)
{
	mosquitto_publish_v5(m, NULL, CONTROL, (int)strlen(json), json, 1, false, NULL);
}

static void answer(struct mosquitto *m, const char *topic, void *corr, uint16_t clen, const char *text)
{
	mosquitto_property *p = NULL;
	if (corr)
		mosquitto_property_add_binary(&p, MQTT_PROP_CORRELATION_DATA, corr, clen);
	mosquitto_property_add_int32(&p, MQTT_PROP_MESSAGE_EXPIRY_INTERVAL, 60);
	mosquitto_publish_v5(m, NULL, topic, (int)strlen(text), text, 1, false, p);
	mosquitto_property_free_all(&p);
}

/* JSON string escaping; bytes above 0x7f pass through as UTF-8 */
static void jsonEscape(char *dst, size_t n, const char *src, size_t len)
{
	size_t j = 0;
	for (size_t i = 0; i < len && j + 8 < n; i++) {
		unsigned char c = (unsigned char)src[i];
		if (c == '"' || c == '\\') {
			dst[j++] = '\\';
			dst[j++] = (char)c;
		} else if (c < 0x20)
			j += (size_t)sprintf(dst + j, "\\u%04x", c);
		else
			dst[j++] = (char)c;
	}
	dst[j] = 0;
}

/* each account may publish its own name binding, wmqtt/<space>/name/<user name>, and no
 * other (Mosquitto 2.0's plugin has no %u substitution, so this is one small role per account) */
static void nameRole(struct mosquitto *m, const char *user, int give)
{
	char json[800];
	int n = snprintf(json, sizeof json, "{\"commands\":[{\"command\":\"createRole\",\"rolename\":\"wmqtt-name-%s\",\"acls\":["
			 "{\"acltype\":\"publishClientSend\",\"topic\":\"wmqtt/+/name/%s\",\"allow\":true,\"priority\":6}]}", user, user);
	if (give)	/* an account made before 0.7 */
		n += snprintf(json + n, sizeof json - (size_t)n, ",{\"command\":\"addClientRole\",\"username\":\"%s\",\"rolename\":\"wmqtt-name-%s\",\"priority\":10}",
			      user, user);
	snprintf(json + n, sizeof json - (size_t)n, "]}");
	control(m, json);
}

static void vConnect(struct mosquitto *m, void *o, int rc, int flags, const mosquitto_property *props)
{
	(void)m; (void)flags; (void)props;
	*(int *)o = rc == 0 ? 1 : 2;
}

/* 1 if user and password log in to the broker, 0 if refused, -1 if it cannot be reached */
static int verifyLogin(const char *user, const char *pass)
{
	int res = 0;
	struct mosquitto *v = mosquitto_new(NULL, true, &res);
	mosquitto_int_option(v, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (gCafile)
		mosquitto_tls_set(v, gCafile, NULL, NULL, NULL, NULL);
	else if (gTls)
		mosquitto_int_option(v, MOSQ_OPT_TLS_USE_OS_CERTS, 1);
	mosquitto_username_pw_set(v, user, pass);
	mosquitto_connect_v5_callback_set(v, vConnect);
	if (mosquitto_connect_bind_v5(v, gHost, gPort, 10, NULL, NULL)) {
		mosquitto_destroy(v);
		return -1;
	}
	for (int i = 0; i < 50 && !res; i++)
		if (mosquitto_loop(v, 100, 1))
			break;
	mosquitto_disconnect(v);
	mosquitto_destroy(v);
	return res == 1 ? 1 : res == 2 ? 0 : -1;
}

static int nameOk(const char *u)
{
	size_t n = strlen(u);
	if (n < 2 || n > 32 || !strcmp(u, admin) || !strcmp(u, "admin") || !strncmp(u, "wmqtt-", 6))
		return 0;
	for (; *u; u++)
		if (!islower((unsigned char)*u) && !isdigit((unsigned char)*u) && *u != '-' && *u != '_')
			return 0;
	return 1;
}

static void signup(struct mosquitto *m, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	char user[40] = "", code[80] = "", op[16] = "", newpw[140] = "", *rt = NULL, *k, *v;
	void *corr = NULL;
	uint16_t clen = 0;
	const mosquitto_property *it = props;
	for (int first = 1; (it = mosquitto_property_read_string_pair(it, MQTT_PROP_USER_PROPERTY, &k, &v, !first)); first = 0) {
		if (!strcmp(k, "user"))
			snprintf(user, sizeof user, "%s", v);
		else if (!strcmp(k, "invite"))
			snprintf(code, sizeof code, "%s", v);
		else if (!strcmp(k, "op"))
			snprintf(op, sizeof op, "%s", v);
		else if (!strcmp(k, "new"))
			snprintf(newpw, sizeof newpw, "%s", v);
		free(k);
		free(v);
	}
	mosquitto_property_read_string(props, MQTT_PROP_RESPONSE_TOPIC, &rt, false);
	mosquitto_property_read_binary(props, MQTT_PROP_CORRELATION_DATA, &corr, &clen, false);
	/* reply only inside the sign-up tree, and never to a wildcard */
	if (!rt || strncmp(rt, REPLY_PREFIX, strlen(REPLY_PREFIX)) || strpbrk(rt, "+#") || strlen(rt) >= sizeof pend[0].reply) {
		free(rt);
		free(corr);
		return;
	}
	time_t now = time(NULL);
	int recent = 0, slot = -1;
	for (int i = 0; i < 64; i++)
		recent += stamps[i] > now - 60;
	for (int i = 0; i < 32; i++)
		if (pend[i].at < now - 15) {	/* free or timed out */
			free(pend[i].corr);
			pend[i].corr = NULL;
			pend[i].at = 0;
			slot = i;
		}
	const char *err = NULL;
	int change = !strcmp(op, "password"), del = !strcmp(op, "delete");
	if (*op && !change && !del && strcmp(op, "create"))
		err = "error: unknown request";
	else if ((change || del) && !nameOk(user))
		err = "error: no such account";
	else if ((change || del) && (msg->payloadlen < 1 || msg->payloadlen > 128))
		err = "error: give the account's current password";
	else if (change && (strlen(newpw) < 8 || strlen(newpw) > 128))
		err = "error: passwords are 8 to 128 characters";
	else if ((change || del) && (recent >= ratePerMin || slot < 0))
		err = "error: too many requests right now, try again in a minute";
	if (!err && (change || del)) {
		char cur[140];
		snprintf(cur, sizeof cur, "%.*s", msg->payloadlen, (char *)msg->payload);
		stamps[stampAt++ % 64] = now;	/* wrong guesses count against the rate too */
		int ok = verifyLogin(user, cur);
		memset(cur, 0, sizeof cur);
		if (ok != 1)
			err = ok == 0 ? "error: wrong user name or password" : "error: the sign-up service cannot reach the broker";
	}
	if (err || change || del)
		goto decided;
	if (invite && strcmp(invite, code))
		err = "error: wrong or missing invite code";
	else if (!nameOk(user))
		err = "error: user names are 2 to 32 characters: a-z, 0-9, - and _";
	else if (msg->payloadlen < 8 || msg->payloadlen > 128)
		err = "error: passwords are 8 to 128 characters";
	else if (recent >= ratePerMin || slot < 0)
		err = "error: too many sign-ups right now, try again in a minute";
decided:
	if (err) {
		answer(m, rt, corr, clen, err);
		printf("refused %s: %s\n", *user ? user : "(no name)", err + 7);
		fflush(stdout);
		free(rt);
		free(corr);
		return;
	}
	if (!change && !del)
		stamps[stampAt++ % 64] = now;
	Pending *p = &pend[slot];
	snprintf(p->what, sizeof p->what, "%s", change ? "changed the password of" : del ? "deleted" : "created");
	snprintf(p->id, sizeof p->id, "%lx%x", (long)now, (unsigned)rand());
	snprintf(p->user, sizeof p->user, "%s", user);
	snprintf(p->reply, sizeof p->reply, "%s", rt);
	p->corr = corr;
	p->clen = clen;
	p->at = now;
	free(rt);
	char pw[700], json[1200];
	if (change || del) {
		if (change) {
			jsonEscape(pw, sizeof pw, newpw, strlen(newpw));
			snprintf(json, sizeof json, "{\"commands\":[{\"command\":\"setClientPassword\",\"username\":\"%s\","
				 "\"password\":\"%s\",\"correlationData\":\"%s\"}]}", user, pw, p->id);
		} else	/* the account first, then its name role: Mosquitto 2.0 crashes deleting a role still in use */
			snprintf(json, sizeof json, "{\"commands\":[{\"command\":\"deleteClient\",\"username\":\"%s\","
				 "\"correlationData\":\"%s\"},{\"command\":\"deleteRole\",\"rolename\":\"wmqtt-name-%s\"}]}",
				 user, p->id, user);
		memset(newpw, 0, sizeof newpw);
		control(m, json);
		return;
	}
	nameRole(m, user, 0);	/* its own name, before the account exists */
	jsonEscape(pw, sizeof pw, msg->payload, (size_t)msg->payloadlen);
	snprintf(json, sizeof json,
		 "{\"commands\":[{\"command\":\"createClient\",\"username\":\"%s\",\"password\":\"%s\","
		 "\"roles\":[{\"rolename\":\"" ROLE_CHAT "\"},{\"rolename\":\"wmqtt-name-%s\",\"priority\":10}],\"correlationData\":\"%s\"}]}",
		 user, pw, user, p->id);
	control(m, json);
	memset(pw, 0, sizeof pw);
	memset(json, 0, sizeof json);
}

static void setupRest(struct mosquitto *m, const char *listing);
static void unbanExpired(struct mosquitto *m, const char *json);

/* ---- timed bans: the client's text description says "wmqtt-ban until=<time> reason=..." */

static void ban(struct mosquitto *m, const char *user, long seconds, const char *reason)
{
	char json[700];
	snprintf(json, sizeof json, "{\"commands\":[{\"command\":\"disableClient\",\"username\":\"%s\"},"
		 "{\"command\":\"modifyClient\",\"username\":\"%s\",\"textdescription\":\"wmqtt-ban until=%ld reason=%s\"}]}",
		 user, user, seconds ? (long)time(NULL) + seconds : 0L, reason);
	control(m, json);
	printf("banned %s for %ld minutes: %s\n", user, seconds / 60, reason);
	fflush(stdout);
}

static void unbanExpired(struct mosquitto *m, const char *json)
{
	time_t now = time(NULL);
	for (const char *u = strstr(json, "\"username\":\""); u; ) {
		const char *next = strstr(u + 12, "\"username\":\"");
		char user[40];
		snprintf(user, sizeof user, "%.*s", (int)strcspn(u + 12, "\""), u + 12);
		static const char mark[] = "\"textdescription\":\"wmqtt-ban until=";
		const char *d = strstr(u, mark);
		if (d && (!next || d < next) && nameOk(user)) {
			long until = atol(d + strlen(mark));
			if (until > 0 && until <= now) {
				char cmd[400];
				snprintf(cmd, sizeof cmd, "{\"commands\":[{\"command\":\"enableClient\",\"username\":\"%s\"},"
					 "{\"command\":\"modifyClient\",\"username\":\"%s\",\"textdescription\":\"\"}]}", user, user);
				control(m, cmd);
				printf("ban ended for %s\n", user);
				fflush(stdout);
			}
		}
		u = next;
	}
}

/* ---- flood guard: an identity sending more than guardLimit room messages in 10 seconds
 * gets its account banned for guardMinutes, if the broker knows which account it is
 * (the name binding, wmqtt/<space>/name/<account>) */

static struct { char key[64]; char account[40]; } binds[1024];	/* "space/uid" -> account */
static int nbinds;
#define GUARD_MIDS 64
static struct { char key[64]; time_t start; int count, nmid; char mids[GUARD_MIDS][24]; } rates[256];

static void guardName(const char *topic, const struct mosquitto_message *msg)
{
	char space[40], account[40], uid[20];
	if (sscanf(topic, "wmqtt/%39[^/]/name/%39s", space, account) != 2 || !nameOk(account))
		return;
	snprintf(uid, sizeof uid, "%.*s", msg->payloadlen < 17 ? msg->payloadlen : 16, (char *)msg->payload);
	char key[64];
	snprintf(key, sizeof key, "%s/%s", space, uid);
	int k;
	for (k = 0; k < nbinds && strcmp(binds[k].key, key); k++) ;
	if (k == nbinds && nbinds < 1024)
		nbinds++;
	if (k < 1024) {
		snprintf(binds[k].key, sizeof binds[0].key, "%s", key);
		snprintf(binds[k].account, sizeof binds[0].account, "%s", account);
	}
}

static void guardMessage(struct mosquitto *m, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	char space[40], room[40], uid[20] = "", key[64], mid[24];
	int chunk;
	long ts;
	if (sscanf(msg->topic, "wmqtt/%39[^/]/room/%39[^/]/msg", space, room) != 2)
		return;
	/* only a message its key really signed counts: a claimed uid alone would let
	 * anyone get someone else banned.  Pieces of a file are not chat lines. */
	if (!wq_room_sender(msg, props, room, uid, &chunk, mid, &ts) || chunk || !*mid)
		return;
	/* nor does a replay of their old messages: only ones signed about now */
	if (ts < (long)time(NULL) - 60 || ts > (long)time(NULL) + 60)
		return;
	snprintf(key, sizeof key, "%s/%s", space, uid);
	time_t now = time(NULL);
	int i, old = 0;
	for (i = 0; i < 256 && strcmp(rates[i].key, key); i++)
		if (rates[i].start < rates[old].start)
			old = i;
	if (i == 256) {
		i = old;
		snprintf(rates[i].key, sizeof rates[0].key, "%s", key);
		rates[i].start = now;
		rates[i].count = 0;
		rates[i].nmid = 0;
	}
	for (int j = 0; j < GUARD_MIDS && j < rates[i].nmid; j++)
		if (!strcmp(rates[i].mids[j], mid))
			return;	/* the same message again: QoS 1 redelivery or a replay */
	snprintf(rates[i].mids[rates[i].nmid++ % GUARD_MIDS], 24, "%s", mid);
	if (now - rates[i].start >= 10) {
		rates[i].start = now;
		rates[i].count = 0;
	}
	if (++rates[i].count != guardLimit + 1)
		return;
	for (int b = 0; b < nbinds; b++)
		if (!strcmp(binds[b].key, key)) {
			ban(m, binds[b].account, guardMinutes * 60L, "flooding");
			return;
		}
	printf("flooding from %s in space %s, but no account is bound to that key\n", uid, space);
	fflush(stdout);
}


/* the plugin answers every command; ours carry a correlation id */
static void controlReply(struct mosquitto *m, const char *json)
{
	const char *e = strstr(json, "\"error\":\"");
	char why[160] = "";
	if (e)
		snprintf(why, sizeof why, "%.*s", (int)strcspn(e + 9, "\""), e + 9);
	if (setupMode) {
		/* "already exists" means an earlier setup did it; the plugin reports a role
		 * the admin already holds as "Internal error" */
		if (e && !strstr(why, "already") && !strstr(json, "addClientRole"))
			fprintf(stderr, "setup: %s\n", why);
		if (strstr(json, "\"listClients\""))
			setupRest(m, json);
		setupLeft--;
		return;
	}
	if (strstr(json, "\"listClients\"")) {	/* the minute check for bans that have run out */
		unbanExpired(m, json);
		return;
	}
	for (int i = 0; i < 32; i++) {
		Pending *p = &pend[i];
		if (!p->at || !strstr(json, p->id))
			continue;
		char text[220];
		if (e)
			snprintf(text, sizeof text, "error: %s", strstr(why, "already") ? "that user name is taken" : why);
		else
			snprintf(text, sizeof text, "ok");
		answer(m, p->reply, p->corr, p->clen, text);
		printf("%s%s %s%s%s\n", e ? "failed: " : "", p->what, p->user, e ? ": " : "", why);
		fflush(stdout);
		free(p->corr);
		p->corr = NULL;
		p->at = 0;
	}
}

static void on_message(struct mosquitto *m, void *o, const struct mosquitto_message *msg, const mosquitto_property *props)
{
	(void)o;
	if (!strcmp(msg->topic, REQ_TOPIC))
		signup(m, msg, props);
	else if (!strncmp(msg->topic, "wmqtt/", 6) && strstr(msg->topic, "/name/"))
		guardName(msg->topic, msg);
	else if (!strncmp(msg->topic, "wmqtt/", 6))
		guardMessage(m, msg, props);
	else if (!strcmp(msg->topic, CONTROL "/response")) {
		char *json = malloc((size_t)msg->payloadlen + 1);
		if (!json)
			return;
		if (msg->payloadlen)
			memcpy(json, msg->payload, (size_t)msg->payloadlen);
		json[msg->payloadlen] = 0;
		controlReply(m, json);
		free(json);
	}
}

/* the plugin drops a client whose roles change: giving the admin its new role
 * can end the setup connection before the last answer arrives */
static void on_disconnect(struct mosquitto *m, void *o, int rc, const mosquitto_property *props)
{
	(void)m; (void)o; (void)rc; (void)props;
	if (setupMode && setupLeft == 1)
		setupLeft = 0;
}

static void on_connect(struct mosquitto *m, void *o, int rc, int flags, const mosquitto_property *props)
{
	(void)o; (void)flags; (void)props;
	if (rc) {
		fprintf(stderr, "connect refused: %s (is %s the Dynamic Security admin, and is WMQTT_ADMIN_PASSWORD set?)\n",
			mosquitto_reason_string(rc), admin);
		if (setupMode)
			exit(1);
		return;
	}
	mosquitto_subscribe_v5(m, NULL, CONTROL "/response", 1, 0, NULL);
	if (!setupMode) {
		mosquitto_subscribe_v5(m, NULL, REQ_TOPIC, 1, 0, NULL);
		if (guard) {
			mosquitto_subscribe_v5(m, NULL, "wmqtt/+/room/+/msg", 0, 0, NULL);
			mosquitto_subscribe_v5(m, NULL, "wmqtt/+/name/+", 0, MQTT_SUB_OPT_SEND_RETAIN_ALWAYS, NULL);
		}
		printf("wmqtt-signup ready: %s registration, at most %d accounts a minute\n",
		       invite ? "invite-only" : "open", ratePerMin);
		fflush(stdout);
		return;
	}
	/* one-time setup; "already exists" answers are fine, so it can be run again.
	 * First the existing accounts, so each can get its name role; the rest follows the answer. */
	setupLeft = 1;
	control(m, "{\"commands\":[{\"command\":\"listClients\"}]}");
}

static void setupRest(struct mosquitto *m, const char *listing)
{
	char json[900];
	const char *cl = strstr(listing, "\"clients\":[");
	for (const char *q = cl ? cl + 11 : NULL; q && *q && *q != ']'; ) {	/* ["alice","bob",...] */
		const char *a = strchr(q, '"');
		if (!a || a > strchr(q, ']'))
			break;
		const char *b = strchr(a + 1, '"');
		if (!b)
			break;
		char user[40];
		snprintf(user, sizeof user, "%.*s", (int)(b - a - 1), a + 1);
		if (nameOk(user)) {
			nameRole(m, user, 1);
			setupLeft++;
		}
		q = b + 1;
	}
	setupLeft += 11;
	control(m, "{\"commands\":[{\"command\":\"createRole\",\"rolename\":\"" ROLE_CHAT "\",\"acls\":["
		"{\"acltype\":\"publishClientSend\",\"topic\":\"wmqtt/#\",\"allow\":true},"
		"{\"acltype\":\"subscribePattern\",\"topic\":\"wmqtt/#\",\"allow\":true}]}]}");
	/* shared subscriptions (the archive's history requests) are checked in their $share/ form */
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"subscribePattern\","
		"\"topic\":\"$share/+/wmqtt/#\",\"allow\":true}]}");
	/* a room's moderator topic is for moderators only (wmqtt-admin mod gives that right);
	 * added separately so running --setup again also upgrades an older setup */
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"publishClientSend\","
		"\"topic\":\"wmqtt/+/room/+/mod\",\"allow\":false,\"priority\":5}]}");
	/* names: nobody publishes under wmqtt/<space>/name/, except each account its own name
	 * (one role per account, below; on Mosquitto 2.1 the %u rule does the same) */
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"publishClientSend\","
		"\"topic\":\"wmqtt/+/name/#\",\"allow\":false,\"priority\":5}]}");
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"publishClientSend\","
		"\"topic\":\"wmqtt/+/name/%u\",\"allow\":true,\"priority\":6}]}");
	/* reports: only moderators (wmqtt-admin moderator) read them, also not through wildcards */
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"subscribePattern\","
		"\"topic\":\"wmqtt/+/report\",\"allow\":false,\"priority\":5},"
		"{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"publishClientReceive\","
		"\"topic\":\"wmqtt/+/report\",\"allow\":false,\"priority\":5}]}");
	control(m, "{\"commands\":[{\"command\":\"createRole\",\"rolename\":\"" ROLE_GUEST "\",\"acls\":["
		"{\"acltype\":\"publishClientSend\",\"topic\":\"" REQ_TOPIC "\",\"allow\":true},"
		"{\"acltype\":\"subscribePattern\",\"topic\":\"" REPLY_PREFIX "+\",\"allow\":true}]}]}");
	control(m, "{\"commands\":[{\"command\":\"createRole\",\"rolename\":\"" ROLE_SERVICE "\",\"acls\":["
		"{\"acltype\":\"subscribePattern\",\"topic\":\"" REQ_TOPIC "\",\"allow\":true},"
		"{\"acltype\":\"publishClientSend\",\"topic\":\"" REPLY_PREFIX "#\",\"allow\":true}]}]}");
	/* the flood guard watches room messages and name bindings (the service role exists by now) */
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_SERVICE "\",\"acltype\":\"subscribePattern\","
		"\"topic\":\"wmqtt/+/room/+/msg\",\"allow\":true,\"priority\":6},"
		"{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_SERVICE "\",\"acltype\":\"subscribePattern\","
		"\"topic\":\"wmqtt/+/name/+\",\"allow\":true,\"priority\":6}]}");
	control(m, "{\"commands\":[{\"command\":\"createGroup\",\"groupname\":\"" GROUP_GUEST "\",\"roles\":[{\"rolename\":\"" ROLE_GUEST "\"}]},"
		"{\"command\":\"setAnonymousGroup\",\"groupname\":\"" GROUP_GUEST "\"}]}");
	snprintf(json, sizeof json, "{\"commands\":[{\"command\":\"addClientRole\",\"username\":\"%s\",\"rolename\":\"" ROLE_SERVICE "\"}]}", admin);
	control(m, json);
}

int main(int argc, char **argv)
{
	const char *host = "localhost", *cafile = NULL;
	int port = 1883, tls = 0;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (!strcmp(a, "--setup"))
			setupMode = 1;
		else if (!strcmp(a, "--tls"))
			tls = 1;
		else if (!strcmp(a, "--cafile") && v)
			cafile = v, tls = 1, i++;
		else if (!strcmp(a, "--rate") && v)
			ratePerMin = atoi(v), i++;
		else if (!strcmp(a, "-h") && v)
			host = v, i++;
		else if (!strcmp(a, "-p") && v)
			port = atoi(v), i++;
		else if (!strcmp(a, "-u") && v)
			admin = v, i++;
		else if (!strcmp(a, "--no-guard"))
			guard = 0;
		else if (!strcmp(a, "--guard-limit") && v)
			guardLimit = atoi(v), i++;
		else if (!strcmp(a, "--guard-minutes") && v)
			guardMinutes = atoi(v), i++;
		else if (!strcmp(a, "--version")) {
			printf("wmqtt-signup " WQ_VERSION "\n");
			return 0;
		} else {
			fprintf(stderr, "usage: wmqtt-signup [--setup] [-h host] [-p port] [-u admin] [--tls] [--cafile file] [--rate N]\n"
				"                    [--no-guard] [--guard-limit N (per 10 s, default 40)] [--guard-minutes M (default 10)]\n"
				"       environment: WMQTT_ADMIN_PASSWORD (required), WMQTT_INVITE (optional invite code)\n");
			return 2;
		}
	}
	gHost = host;
	gPort = port;
	gTls = tls;
	gCafile = cafile;
	invite = getenv("WMQTT_INVITE");
	if (invite && !*invite)
		invite = NULL;
	if (!getenv("WMQTT_ADMIN_PASSWORD")) {
		fprintf(stderr, "wmqtt-signup: set WMQTT_ADMIN_PASSWORD to the Dynamic Security admin password\n");
		return 2;
	}
	srand((unsigned)(time(NULL) ^ getpid()));
	mosquitto_lib_init();
	struct mosquitto *m = mosquitto_new(setupMode ? "wmqtt-signup-setup" : "wmqtt-signup", true, NULL);
	mosquitto_int_option(m, MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V5);
	if (cafile)
		mosquitto_tls_set(m, cafile, NULL, NULL, NULL, NULL);
	else if (tls)
		mosquitto_int_option(m, MOSQ_OPT_TLS_USE_OS_CERTS, 1);
	mosquitto_username_pw_set(m, admin, getenv("WMQTT_ADMIN_PASSWORD"));
	mosquitto_connect_v5_callback_set(m, on_connect);
	mosquitto_message_v5_callback_set(m, on_message);
	mosquitto_disconnect_v5_callback_set(m, on_disconnect);
	while (mosquitto_connect_bind_v5(m, host, port, 30, NULL, NULL)) {
		fprintf(stderr, "cannot reach %s:%d, retrying\n", host, port);
		sleep(5);
	}
	if (!setupMode) {
		time_t lastCheck = 0;
		for (;;) {
			int rc = mosquitto_loop(m, 1000, 1);
			if (rc == MOSQ_ERR_NO_CONN || rc == MOSQ_ERR_CONN_LOST) {
				sleep(5);
				mosquitto_reconnect(m);
				continue;
			}
			if (time(NULL) - lastCheck >= 60) {	/* bans that have run out */
				lastCheck = time(NULL);
				control(m, "{\"commands\":[{\"command\":\"listClients\",\"verbose\":true}]}");
			}
		}
	}
	for (int i = 0; i < 100 && setupLeft != 0; i++)
		if (mosquitto_loop(m, 100, 1) && setupLeft == 1)
			setupLeft = 0;
	mosquitto_disconnect(m);
	mosquitto_destroy(m);
	mosquitto_lib_cleanup();
	if (setupLeft) {
		fprintf(stderr, "setup: no answer from the Dynamic Security plugin. Is it loaded in mosquitto.conf?\n");
		return 1;
	}
	printf("setup done: roles " ROLE_CHAT ", " ROLE_GUEST ", " ROLE_SERVICE " and anonymous group " GROUP_GUEST "\n");
	return 0;
}
