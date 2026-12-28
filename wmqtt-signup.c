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
	char id[20], user[40], reply[96];
	void *corr;
	uint16_t clen;
	time_t at;
} Pending;
static Pending pend[32];
static time_t stamps[64];	/* recent sign-ups, for the rate limit */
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
	char user[40] = "", code[80] = "", *rt = NULL, *k, *v;
	void *corr = NULL;
	uint16_t clen = 0;
	const mosquitto_property *it = props;
	for (int first = 1; (it = mosquitto_property_read_string_pair(it, MQTT_PROP_USER_PROPERTY, &k, &v, !first)); first = 0) {
		if (!strcmp(k, "user"))
			snprintf(user, sizeof user, "%s", v);
		else if (!strcmp(k, "invite"))
			snprintf(code, sizeof code, "%s", v);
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
	if (invite && strcmp(invite, code))
		err = "error: wrong or missing invite code";
	else if (!nameOk(user))
		err = "error: user names are 2 to 32 characters: a-z, 0-9, - and _";
	else if (msg->payloadlen < 8 || msg->payloadlen > 128)
		err = "error: passwords are 8 to 128 characters";
	else if (recent >= ratePerMin || slot < 0)
		err = "error: too many sign-ups right now, try again in a minute";
	if (err) {
		answer(m, rt, corr, clen, err);
		printf("refused %s: %s\n", *user ? user : "(no name)", err + 7);
		fflush(stdout);
		free(rt);
		free(corr);
		return;
	}
	stamps[stampAt++ % 64] = now;
	Pending *p = &pend[slot];
	snprintf(p->id, sizeof p->id, "%lx%x", (long)now, (unsigned)rand());
	snprintf(p->user, sizeof p->user, "%s", user);
	snprintf(p->reply, sizeof p->reply, "%s", rt);
	p->corr = corr;
	p->clen = clen;
	p->at = now;
	free(rt);
	char pw[700], json[1200];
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
		printf("%s %s%s%s\n", e ? "failed " : "created", p->user, e ? ": " : "", why);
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
	else if (!strcmp(msg->topic, CONTROL "/response")) {
		char *json = malloc((size_t)msg->payloadlen + 1);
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
		/* tells clients that this broker lets each account publish only its own name */
		mosquitto_publish_v5(m, NULL, "wmqtt/_broker/names", 8, "enforced", 1, true, NULL);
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
	setupLeft += 10;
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
	/* names: each account may publish only wmqtt/<space>/name/<its own user name>, and only
	 * this service may say so on wmqtt/_broker/ (%u is the logged-in user name) */
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"publishClientSend\","
		"\"topic\":\"wmqtt/+/name/#\",\"allow\":false,\"priority\":5},"
		"{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"publishClientSend\","
		"\"topic\":\"wmqtt/_broker/#\",\"allow\":false,\"priority\":5}]}");
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_CHAT "\",\"acltype\":\"publishClientSend\","
		"\"topic\":\"wmqtt/+/name/%u\",\"allow\":true,\"priority\":6}]}");
	control(m, "{\"commands\":[{\"command\":\"createRole\",\"rolename\":\"" ROLE_GUEST "\",\"acls\":["
		"{\"acltype\":\"publishClientSend\",\"topic\":\"" REQ_TOPIC "\",\"allow\":true},"
		"{\"acltype\":\"subscribePattern\",\"topic\":\"" REPLY_PREFIX "+\",\"allow\":true}]}]}");
	control(m, "{\"commands\":[{\"command\":\"createRole\",\"rolename\":\"" ROLE_SERVICE "\",\"acls\":["
		"{\"acltype\":\"subscribePattern\",\"topic\":\"" REQ_TOPIC "\",\"allow\":true},"
		"{\"acltype\":\"publishClientSend\",\"topic\":\"" REPLY_PREFIX "#\",\"allow\":true}]}]}");
	control(m, "{\"commands\":[{\"command\":\"addRoleACL\",\"rolename\":\"" ROLE_SERVICE "\",\"acltype\":\"publishClientSend\","
		"\"topic\":\"wmqtt/_broker/#\",\"allow\":true,\"priority\":6}]}");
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
		else {
			fprintf(stderr, "usage: wmqtt-signup [--setup] [-h host] [-p port] [-u admin] [--tls] [--cafile file] [--rate N]\n"
				"       environment: WMQTT_ADMIN_PASSWORD (required), WMQTT_INVITE (optional invite code)\n");
			return 2;
		}
	}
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
		mosquitto_loop_forever(m, -1, 1);
		return 0;
	}
	for (int i = 0; i < 100 && setupLeft != 0; i++)
		if (mosquitto_loop(m, 100, 1) && setupLeft == 1)
			setupLeft = 0;
	mosquitto_disconnect(m);
	if (setupLeft) {
		fprintf(stderr, "setup: no answer from the Dynamic Security plugin. Is it loaded in mosquitto.conf?\n");
		return 1;
	}
	printf("setup done: roles " ROLE_CHAT ", " ROLE_GUEST ", " ROLE_SERVICE " and anonymous group " GROUP_GUEST "\n");
	return 0;
}
