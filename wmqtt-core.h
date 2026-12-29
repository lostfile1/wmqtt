/*
 * wmqtt-core: the WMQtt protocol, crypto and message model, shared by the
 * Window Maker client (wmqtt), the terminal client (wmqtt-term) and the
 * command line tool (wmqtt-say).  No X11 or toolkit code in here.
 *
 * One identity and one space per process.  The client supplies hooks to be
 * told what changed and draws it however it likes.
 */
#ifndef WMQTT_CORE_H
#define WMQTT_CORE_H

#include <mosquitto.h>
#ifndef MQTT_PROTOCOL_H		/* Mosquitto 2.0; from 2.1 mosquitto.h includes it */
#include <mqtt_protocol.h>
#endif
#include <stddef.h>
#include <time.h>

#include "wmqtt-version.h"
#define WQ_APPNAME "WMQtt"
#define SESSION_EXPIRY (7 * 24 * 3600)	/* broker keeps a session a week */
#define MSG_EXPIRY (24 * 3600)		/* queued chat lines older than a day are dropped */
#define WILL_DELAY 10			/* seconds of grace before "offline" is announced */
#define HISTORY_LOAD 200
#define CLOCK_SLACK 600			/* clocks may be ten minutes apart */
#define PREKEY_ROTATE (24 * 3600)	/* a new direct-message prekey every day */
#define PREKEY_KEEP (8 * 24 * 3600)	/* old prekeys are destroyed after eight days */
#define FILE_MAX (100 * 1024 * 1024)	/* biggest file, sent in chunks */
#define CHUNK (256 * 1024)		/* one MQTT message per chunk */
#define CT_SPACE "application/vnd.wmqtt.aesgcm"	/* sealed with the space passphrase key */
#define CT_ROOM "application/vnd.wmqtt.roomkey"	/* sealed with a locked room's own key */
#define CT_DM "application/vnd.wmqtt.fs2"	/* sealed for each of the recipient's computers */

enum { ST_OFF, ST_ON, ST_AWAY };
/* why a message is marked: 0 verified, 1 not signed or bad signature,
 * 2 the nickname belongs to another key, 3 sent with a clock far ahead */
enum { TRUST_OK, TRUST_UNSIGNED, TRUST_CLASH, TRUST_CLOCK };

typedef struct {
	char what[24];
	char uid[20];
	char nick[40];
} Reaction;

typedef struct {
	char mid[24];		/* message id, travels as a user property */
	char uid[20];
	char nick[40];
	char ref[24];		/* the message this one replies to */
	char *text;
	time_t ts;
	int mine, sys;
	int pubmid;		/* MQTT packet id while unacknowledged */
	int acked;		/* 1 = broker took it, -1 = broker refused */
	int refusedWhy;		/* MQTT reason code when refused */
	int nrecv;		/* delivery receipts received */
	time_t burnAt;		/* 0 = keep */
	int trust;
	int edited;
	int deleted;		/* 1 by the author, 2 by a moderator */
	char deletedBy[40];
	Reaction react[12];
	int nreact;
	char *file;		/* a file's saved path (for showing images) */
	int partsGot, parts;	/* a file still arriving in chunks */
	int poll;		/* a poll with this many options: text is "question | option | option..." */
	struct Vote { char uid[20]; char nick[40]; int choice; } *votes;
	int nvotes;
	int waiting;		/* typed while the connection was down: goes out on reconnect */
} Msg;

typedef struct {
	char key[80];		/* "#room" or "@uid" */
	char name[64];
	int isRoom, joined;
	int denied;		/* the broker refused our subscription: a private room */
	int lockEpoch;		/* announced key generation of a locked room (0: not locked) */
	time_t readTs;		/* read up to here (shared between our computers) */
	int keyEpoch;		/* newest generation of its key we hold (0: none) */
	char topic[256];
	char pin[400];
	Msg *m;
	int n, cap;
	int unread;
	char typing[40];
	time_t typingUntil;
	void *ui;		/* free for the client, e.g. a window of its own */
	struct SeenMark { char uid[20], nick[40]; time_t ts; } seenBy[48];	/* how far others in a room have read */
	int nseenBy;
	time_t seenSent;	/* the last seen mark we published here */
	time_t histFrom;	/* the history file goes back further than this: older replays are not written again */
} Conv;

/* one computer of a person: each has its own presence and prekey */
typedef struct {
	char dev[12];
	char pre[65], preid[20];	/* its current direct-message prekey */
	long conn, seq;		/* presence order: connection time, then sequence */
	int status;
} Device;

typedef struct {
	char uid[20];
	char nick[40];
	int status;		/* the best status over their computers */
	char pk[65], xk[65];	/* signing and key-agreement public keys, hex */
	Device dev[8];
	int ndev;
	int clash;		/* nickname already belongs to a different key */
	int verified;		/* safety code compared and confirmed */
	char note[100];		/* status text: "at lunch" */
	char rooms[400];	/* public rooms they are in, comma separated (if they share it) */
	char account[64];	/* broker account bound to this key, where the broker enforces names */
	int ignored;		/* we hide everything from them */
	int flooding;		/* hidden for now: too many messages too fast */
} Peer;

/* told to the client; any may be NULL */
typedef struct {
	void (*msg)(Conv *c, Msg *m, int live);	/* a message was added (live = just arrived) */
	void (*changed)(Conv *c);	/* messages changed: ack, receipt, edit, delete, reaction */
	void (*lists)(void);		/* rooms, people, topics or pins changed */
	void (*status)(void);		/* connection state or status text changed */
	void (*connected)(int resumed, const char *caps);
	void (*typing)(Conv *c);
	void (*joined)(Peer *p);	/* someone came online (live, not at subscribe) */
	void (*left)(Peer *p);		/* someone went offline (live) */
	void (*event)(Conv *c, const char *what);	/* "file" arrived, "warning" (a key changed), "key" (got a room key),
						 * "report" (moderators: someone reported a message), "sticker", "avatar" */
} WqHooks;

extern WqHooks wq_hooks;
extern void (*wq_log)(struct mosquitto *, void *, int, const char *);	/* raw MQTT log, set before wq_start */

/* state the clients read (and set where noted) */
extern char myNick[40], myUid[20], myPk[65], base[96], cfgSpace[40], cfgPhrase[128];
extern int myStatus, haveSpaceKey, connState, wantConn;
int wq_no_access(void);	/* 1 when the broker refuses this account the whole space */	/* connState: 0 offline, 1 connecting, 2 connected */
extern char statusExtra[96];
extern int wq_keep_history;	/* write and read local history files (default 1) */
extern int wq_want_history;	/* ask archive services for missed room history (default 1) */
extern int wq_quiet;		/* publish no presence and no Last Will: a one-shot sender (default 0) */
extern char myDevice[12];	/* this computer's id, kept beside the identity */
extern char wq_device_tag[8];
extern char myNote[100];		/* our status text */
extern int wq_share_rooms;		/* tell others which public rooms we are in (default 1) */
extern int wq_share_seen;		/* tell a room how far we have read in it (default 1) */
extern int wq_claim_name;		/* bind our broker account name to our key (default 1) */
extern int wq_names_enforced;		/* this broker enforces account names (wmqtt-signup --setup) */	/* added to the device id, e.g. for wmqtt-say --as-me next to the GUI */
extern struct mosquitto *mosq;
extern Peer peers[256];
extern int npeers;
extern Conv *convs[128];
extern int nconvs;
extern Conv *cur;		/* the conversation in front of the user; clients set it */

/* helpers */
void scopy(char *dst, size_t n, const char *src);
void level(char *dst, size_t n, const char *src, int lower);
void randhex(char *dst, int bytes);
void appDir(char *dir, size_t n);
void safeName(char *dst, size_t n, const char *src);
void sizeText(char *dst, size_t n, int bytes);
void wq_sys(Conv *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
int totalUnread(void);

/* setup: identity (NULL = ~/GNUstep/Library/WMQtt/identity.key), then a space */
int wq_init(const char *keyfile);	/* 0: storage is locked (wq_storage_unlock first) or the identity is unreadable */

/* local passphrase: protects identity, keys, name book and history on disk */
int wq_storage_protected(void);
int wq_storage_locked(void);
int wq_storage_unlock(const char *passphrase);
int wq_storage_set(const char *passphrase, char *err, size_t n);	/* NULL or "": remove protection */
void wq_set_space(const char *space, const char *phrase);
void wq_set_nick(const char *nick);

/* connection */
int wq_start(const char *host, int port, int tls, const char *cafile, const char *user, const char *pass, int persistent);
void wq_stop(int endSession);
void wq_loop(void);		/* call often (every few tens of ms): network, reconnects, prekey rotation */
void wq_presence(int status);

/* conversations */
Conv *wq_find(const char *key);
Conv *wq_room(const char *name);
Conv *wq_dm(const char *uid, const char *nick);
void wq_join(const char *name);	/* join and make current */
void wq_leave(Conv *c);
void wq_open_dm(const char *nick);	/* make a direct chat current */
Peer *wq_peer(const char *uid);
Peer *wq_peer_nick(const char *nick);
void wq_seen(Conv *c);		/* the user has read it */

/* sending */
Msg *wq_send(Conv *c, const char *op, const char *ref, const void *data, int len, const char *file, int burn, const char *shown, int asMod);
Msg *wq_say(Conv *c, const char *text, int burn);
void wq_send_file(Conv *c, const char *path);
void wq_set_topic(Conv *c, const char *text);
void wq_set_pin(Conv *c, const char *text);
void wq_typing(Conv *c);
Msg *wq_last(Conv *c, const char *uid, const char *nick);	/* newest real message, optionally by one person */
Msg *wq_msg(Conv *c, const char *mid);

/* commands typed in an input line ("/join x" and so on); returns 0 if it was not a command */
int wq_command(Conv *c, const char *line);

/* several computers, one identity: a passphrase-protected copy of identity.key */
int wq_export_identity(const char *path, const char *passphrase, char *err, size_t n);
int wq_import_identity(const char *path, const char *passphrase, char *err, size_t n);

/* status text, shown next to our name ("" clears it) */
void wq_set_note(const char *text);

/* polls: options are given separately; votes come in as changes */
Msg *wq_send_poll(Conv *c, const char *question, const char **options, int n);
int wq_vote(Conv *c, Msg *poll, int choice);

/* threads: 1 if m answers root, directly or through other replies */
int wq_in_thread(Conv *c, const Msg *m, const char *root);
int wq_replies(Conv *c, const char *root);

/* the room directory: every room seen, with how many people are in it now */
typedef struct {
	char room[40];
	char topic[200];
	int here;		/* online people who share that they are in it (and us) */
	int joined, locked, private_;
} WqRoomInfo;
int wq_directory(WqRoomInfo *out, int max);

/* the account a nickname is registered to (where names are enforced), or NULL */
const char *wq_name_owner(const char *nick);

/* safety code to compare with someone in person; NULL if their key is unknown */
const char *wq_safety_code(Peer *p);

/* ignoring people: everything from them is hidden, here and on our other computers' lists */
int wq_ignore(const char *nick, int on);

/* reporting someone to the space's moderators (only they can read reports) */
int wq_report(Conv *c, const char *nick, const char *reason);
extern int wq_is_moderator;	/* the broker lets us read reports */

/* :wave: and friends become emoji; out gets the converted text */
void wq_emojify(const char *in, char *out, size_t n);
const char *wq_emoji_list(void);

/* stickers of a room (":name:" in a message) and profile pictures, as files on disk */
const char *wq_sticker_path(const char *room, const char *name);	/* NULL if none */
int wq_set_sticker(Conv *c, const char *name, const char *path);	/* NULL path removes it */
const char *wq_avatar_path(const char *uid);				/* NULL if none */
int wq_set_avatar(const char *path);					/* NULL removes ours; 48 KB at most */

/* sending pace: milliseconds until the next message may go (wmqtt-say waits this long) */
int wq_rate_wait(void);
/* messages typed while disconnected, waiting to go out (they show with waiting=1) */
int wq_waiting(void);
/* "alice, bob" who have read up to m in its room; returns how many */
int wq_seen_by(Conv *c, const Msg *m, char *out, size_t n);
/* a conversation to a file: format "txt", "html" or "json"; 1 when written */
int wq_export(Conv *c, const char *path, const char *format);
/* the history of key changes ("" for everyone), one line each, newest last */
int wq_key_history(const char *nick, char *out, size_t n);
/* ask the server's archive for what a room said between two times (one day, say) */
int wq_request_range(Conv *c, time_t since, time_t until);
/* services: the verified sender of a room message (1), whether it is a file piece,
 * its message id (24 bytes) and when it says it was signed */
int wq_room_sender(const struct mosquitto_message *msg, const mosquitto_property *props, const char *room, char *uid, int *chunk,
		   char *mid, long *ts);

/* account self-service through wmqtt-signup: op "create", "password" or "delete" */
int wq_account(const char *op, const char *host, int port, int tls, const char *cafile, const char *user, const char *pass,
	       const char *newpass, const char *invite, char *out, size_t n);

/* asks a broker's wmqtt-signup service for an account; text answer in out */
int wq_signup(const char *host, int port, int tls, const char *cafile, const char *user, const char *pass,
	      const char *invite, char *out, size_t n);

#endif
