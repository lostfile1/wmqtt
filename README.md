# WMQtt

An MQTT 5 chat system for the Window Maker desktop, written in C with WINGs
(Window Maker's own toolkit), libmosquitto and OpenSSL.

Messages are signed and timestamped, nicknames are verified, direct messages
are end-to-end encrypted with forward secrecy, and rooms can be encrypted with
a shared passphrase. People can edit, delete, reply to and react to messages,
and rooms can be private, read-only or moderated.

| Program | What it is |
|---|---|
| `wmqtt` | the Window Maker client |
| `wmqtt-term` | the same chat in a terminal, for servers and machines without X |
| `wmqtt-say` | post from scripts, cron jobs and bots, or listen and print |
| `wmqtt-archive` | service: gives rooms a history |
| `wmqtt-signup` | service: lets people register their own broker account |
| `wmqtt-admin` | tool: private rooms, read-only rooms, members and moderators |

Tested with Window Maker 0.96 and Mosquitto 2.0.18 over plain TCP and TLS,
with and without broker accounts, and across two bridged brokers.
`make test` runs 39 end-to-end checks.

**0.5 does not talk to 0.4.** The signature format changed (it now covers a
timestamp and the operation) and direct messages use the new forward-secret
scheme, so everyone in a space needs to upgrade together. 0.4 messages show
as `[sent by a different WMQtt version]`, and archive history from 0.4 is not
replayed. Your identity, nicknames book and local history carry over.

## Build

Debian / Ubuntu:

    sudo apt install build-essential pkg-config libwings-dev libwraster-dev \
                     libwmaker-dev libmosquitto-dev libx11-dev libssl-dev libncurses-dev
    make
    ./wmqtt            # or: sudo make install

Without X: `make wmqtt-term wmqtt-say` needs only libmosquitto, OpenSSL and
ncurses. The services (`make wmqtt-archive wmqtt-signup wmqtt-admin`) need
only libmosquitto.

You need an MQTT 5 broker: Mosquitto 2 is what this is tested with. For a
quick local one: `sudo apt install mosquitto` and connect to `localhost:1883`.
For other machines to reach it, and for sessions and retained state to
survive a broker restart, put this in `/etc/mosquitto/conf.d/chat.conf`:

    listener 1883
    allow_anonymous true      # or accounts: see wmqtt-signup below
    persistence true

## Using it

Type in the bottom line and press Return. Double-click a person to open a
direct chat. Double-click a room marked "not joined" to join it. The same
commands work in `wmqtt` and `wmqtt-term`:

    /join room           join or create a room          /leave
    /msg nick [text]     direct message
    /reply [nick] text   answer the last message (or that person's last one)
    /react what [nick]   react to the last message: +1, ok, an emoji... (again to take it back)
    /edit text           change your last message       /delete   take it back
    /remove nick         remove someone's last message (moderators)
    /topic text          set the room topic             /pin text   /unpin
    /send path           send a file (up to 2 MB)
    /search words        look through all your history
    /nick name           change your nickname
    /who                 who is online                  /away   /back
    /ping nick           round trip through the broker
    /trust nick          accept a nickname's new key

In the window client the Message menu has Reply, React, Edit, Delete and
Remove, and Find in history is in the app menu.

Files arrive in `~/GNUstep/Library/WMQtt/<space>/files/`. They are signed and
encrypted like messages, are never opened automatically, and a file from an
unsigned message is not saved.

## Window Maker integration

- **Native look**: every widget is WINGs, so it follows your WINGs fonts and
  settings (`~/GNUstep/Defaults/WMGLOBAL`).
- **Application menu**: a real Window Maker app menu (Info, Preferences,
  Connection, Room, Message, Find in history, Status, Wire inspector, Hide,
  Quit). Tear off the submenus like any other.
- **Live app icon**: a 64x64 icon window, dockapp style: a connection light
  (green, amber while reconnecting or away, red when off), the number of
  people online, and the unread count in amber. While something is unread,
  the newest line crawls along its bottom. Drag it into the Dock or the Clip.
  Clicks pass through to Window Maker, so double-click still unhides and the
  right button still opens the icon menu.
- **Close hides, it does not quit**: the session stays connected and the icon
  keeps counting. Quit from the app menu or the icon menu.
- **Start hidden**: with this preference on, WMQtt starts as just its app
  icon. With Dock autolaunch it behaves like a dockapp.
- **Rooms in their own windows**: Room > "Open in own window" tears the
  current room or direct chat off into a window with its own input line.
- **Drag and drop**: drop a file from a file manager onto a chat to send it.
  Room > "Send file..." opens the WINGs file browser instead.
- **Urgency hint**: a message arriving while the window is unfocused sets it,
  so the icon bounces if `BounceAppIconsWhenUrgent` is on. A preference limits
  this to direct messages and lines with your name.
- **Spoken lines**: a preference speaks direct messages, lines with your name
  and arrivals through [Zack](https://github.com/lostfile1/zack), the
  SAM-style speech synthesizer (`zack --voice robot` by default; any program
  that takes the text as its last argument works). The text is passed as one
  argument, never through a shell.
- **GNUstep defaults and library**: settings in `~/GNUstep/Defaults/WMQtt`
  (passwords are never written), history and keys in `~/GNUstep/Library/WMQtt`.
- **Window class** `wmqtt.WMQtt`, so Attributes, workspace rules and Dock
  autolaunch work as usual.
- **Root menu**: `make install` puts `wmqtt.desktop` and `wmqtt.xpm` in
  place for menu generators. By hand: add `("WMQtt", EXEC, "wmqtt")` to
  `~/GNUstep/Defaults/WMRootMenu`.

## wmqtt-term

The chat in a terminal. It reads the same `~/GNUstep/Defaults/WMQtt` for the
broker, nickname, space and rooms, and uses the same identity and history, so
you can switch between the two. Run one client per identity at a time: a
second one takes the session over from the first.

    wmqtt-term                      # settings from ~/GNUstep/Defaults/WMQtt
    wmqtt-term -h broker.example -u alice -s lobby

It asks for the broker password and the space passphrase, or reads them from
`WMQTT_PASSWORD` and `WMQTT_PHRASE`. Tab or Ctrl-N switches conversations,
Ctrl-P goes back, PgUp/PgDn scroll, `/go name` jumps to one, `/quit` leaves.

## wmqtt-say: bots and scripts

Anything that can run a command can post. Messages are signed (and encrypted)
exactly like the clients' messages.

    wmqtt-say -r alerts "disk almost full on $(hostname)"
    df -h | wmqtt-say -r alerts                    # every line from stdin
    wmqtt-say -t alice "build finished"            # a direct message
    wmqtt-say -r general --file report.pdf
    wmqtt-say -r general --listen                  # print what arrives
    wmqtt-say -r general --listen --raw            # tab-separated, for scripts

Connection options are the same as everywhere: `-h -p -u --tls --cafile -s
-n`, with the broker password in `WMQTT_PASSWORD` and the space passphrase in
`WMQTT_PHRASE`.

By default it is a bot with an identity of its own, kept in `~/.wmqtt-say`
(`--dir` picks another folder, so several bots can live on one machine).
`--as-me` posts with your own WMQtt identity instead. A one-shot post does
not appear and disappear in everyone's people list; `--listen` does show the
bot as online.

`--listen --raw` prints one line per event: `msg`, `hist` (from the archive),
`change` (an edit, deletion or reaction, with the message's new state) and
`sys`. `--edit MID text`, `--delete MID`, `--react MID what`, `--reply MID`
and `--remove MID` act on a message by its id, so a bot can answer. Exit code
3 means the broker refused (a private or read-only room).

## How it uses MQTT

`B` is `wmqtt/<space>`. A space is a topic prefix, so several groups can share
one broker.

| Topic | QoS | Retained | Used for |
|---|---|---|---|
| `B/presence/<uid>` | 1 | yes | online / away / offline, and the current prekey |
| `B/room/<room>/meta` | 1 | yes | room topic line, and room discovery through `B/room/+/meta` |
| `B/room/<room>/pin` | 1 | yes | pinned message (an empty payload removes it) |
| `B/room/<room>/msg` | 1 | no | messages, edits, deletions, reactions |
| `B/room/<room>/mod` | 1 | no | removals by moderators (only they may publish here) |
| `B/room/<room>/typing/<uid>` | 0 | no | typing notices |
| `B/user/<uid>/dm` | 2 | no | direct messages and their edits and reactions |
| `B/user/<uid>/ack` | 1 | no | delivery receipts |
| `B/user/<uid>/rpc`, `/reply` | 0 | no | ping request and response |
| `B/user/<uid>/hist` | 1 | no | history replayed by an archive |
| `B/svc/history` | 1 | no | history requests, answered by one archive |

| Protocol feature | What it does here |
|---|---|
| Last Will, with Will Delay Interval | The broker publishes `offline` for you if you vanish. The 10 s delay means a short network drop does not flap your status. A fresh will is set for every connection. |
| Retained messages | Presence, prekeys, room topics and pins arrive the moment you subscribe. |
| Persistent session (Clean Start off, Session Expiry 7 days) | Close the app, come back later: room messages and DMs sent meanwhile are waiting. |
| Session Expiry 0 on DISCONNECT | "Sign out, end session" tells the broker to drop your subscriptions and queue. |
| QoS 0 / 1 / 2 | Typing is fire-and-forget, rooms are at-least-once (duplicates filtered by message id), DMs are exactly-once. |
| PUBACK / PUBCOMP and reason codes | Your lines go from "sending" to "sent"; a refusal shows why ("not allowed here" in a read-only room). A refused subscription marks a room as private. |
| Response Topic + Correlation Data | Receipts ("delivered to 3"), `/ping`, history requests, account sign-up. |
| User Properties | Sender, nickname, message id, timestamp, operation, keys and signature travel as properties. Payloads stay plain text or sealed bytes. |
| Message Expiry Interval | Typing notices die after 5 s, normal lines after a day in offline queues, "Burn in ..." lines when their time is up. |
| Payload Format Indicator, Content Type | Plain text, sealed room text and sealed direct messages are told apart by content type. |
| Subscription options | No Local on rooms, Retain Handling per subscription. |
| Subscription Identifiers | Incoming messages are routed by the subscription that matched. |
| Topic Aliases | Typing notices use a two byte alias after first use. |
| Shared subscriptions | Archives take history requests as `$share/wmqtt-archive/...`, so with several running, each request is answered once. |
| Receive Maximum | At most 20 unacknowledged deliveries at once. |
| CONNACK properties | The client adapts to the broker's limits; the wire inspector lists them. |
| Bridging | Two brokers can share a space (see below). |
| TLS | Tick TLS in the connect panel, or `--tls` / `--cafile` on the command line. |

The **wire inspector** (app menu, or the Wire button) shows every packet in
and out.

## Security

Each installation creates its keys on first start, in
`~/GNUstep/Library/WMQtt/identity.key` (keep it private; copy it to keep your
identity on another machine).

- **Identity**: your uid is a hash of your Ed25519 public key, so nobody can
  claim it without the key. Messages, presence, edits, reactions and room
  topics and pins are signed. Unsigned presence is ignored; other unsigned
  items are marked `[not signed]`, and only verified senders can edit, delete
  or react.
- **Signed timestamps**: a signature covers the message id, where it was sent
  (room or recipient), a timestamp, the operation and the payload as it
  travels. A message can't be moved to another room or turned into an edit.
  One signed more than a day ago (longer than any queue keeps it) is dropped
  as a replay, and one signed far in the future is marked `[clock far ahead]`.
  Presence updates carry their connection time and a sequence number, so an
  old "offline" can't be replayed over a newer "online".
- **Verified nicknames**: the first key seen with a nickname keeps it (trust
  on first use, like SSH host keys). Another key with that name gets marked
  `[name belongs to another key]` and you get a warning; `/trust nick`
  accepts a genuine new key.
- **Forward-secret direct messages**: every client publishes a prekey with its
  presence, makes a new one every day and destroys each after eight days.
  Each direct message is sealed with a fresh X25519 key against the
  recipient's current prekey (AES-256-GCM). Once that prekey is destroyed, the
  message can't be opened any more, even with the identity key. Your own
  local history is plain text, though, so protect your home folder.
- **Rooms** are encrypted when the space has a passphrase (PBKDF2-SHA256,
  AES-256-GCM): messages, edits, reactions, topic lines and pins. Everyone in
  the space needs the same passphrase; a wrong one shows `[encrypted with a
  different passphrase]`. It is kept in memory only.
- **TLS**: for a broker with a private certificate, set the CA file in
  Preferences (or `CAFile` in the defaults file).

What the broker, and anyone who may subscribe, can still see: who is in the
space, nicknames, presence, who talks in which room and when, message sizes,
typing notices and receipts. Not message contents.

## Room history: wmqtt-archive

MQTT itself keeps nothing. Run the archive next to your broker and clients get
what they missed when they join a room or reconnect:

    WMQTT_PASSWORD=secret wmqtt-archive -s lobby -h broker.example -u archive -d /var/lib/wmqtt

It stores each message exactly as it travelled, every property included, so
it needs no passphrase and can't read encrypted rooms or forge anything:
clients check replayed lines like live ones, and replayed edits and deletions
are applied. Burning messages, files, direct messages and private rooms never
reach it.

Run two or three for redundancy. Each records everything through its own
subscription, and they share one subscription for requests. An archive keeps
a persistent session, so after a restart it catches up.

## Accounts: wmqtt-signup

Mosquitto has no self-registration, so `wmqtt-signup` adds it, using
Mosquitto's own Dynamic Security plugin (part of Mosquitto 2.x) to hold the
accounts. People without an account connect anonymously, and anonymous
clients may do exactly one thing: send a sign-up request.

One-time setup on the broker machine:

    # 1. create the account database and its admin
    sudo mosquitto_ctrl dynsec init /var/lib/mosquitto/dynamic-security.json admin
    sudo chown mosquitto: /var/lib/mosquitto/dynamic-security.json

    # 2. /etc/mosquitto/conf.d/chat.conf
    listener 1883
    per_listener_settings false
    allow_anonymous true
    plugin /usr/lib/x86_64-linux-gnu/mosquitto_dynamic_security.so
    plugin_opt_config_file /var/lib/mosquitto/dynamic-security.json

    # 3. restart, then create the roles (safe to run again, and run it
    #    again after upgrading from 0.4: it adds two rules)
    sudo systemctl restart mosquitto
    WMQTT_ADMIN_PASSWORD=... wmqtt-signup --setup

Remove any `password_file` line: the plugin replaces it. The plugin path is
the Debian/Ubuntu one; `dpkg -L mosquitto | grep dynamic` finds it. Then keep
the service running:

    WMQTT_ADMIN_PASSWORD=... WMQTT_INVITE=some-code wmqtt-signup

Leave `WMQTT_INVITE` unset for open registration. `--rate N` limits sign-ups
per minute (default 10). In WMQtt, people fill in the broker, a user name and
a password, press **Create account...**, enter the invite code, then press
Connect. From a shell: `WMQTT_PASSWORD=... WMQTT_INVITE=... wmqtt-say --signup name`.

The archive and any bridge need accounts too; sign them up the same way. To
remove someone: `mosquitto_ctrl -u admin dynsec deleteClient name`.

## Room permissions: wmqtt-admin

With accounts set up as above, the broker can enforce who may do what in each
room. Clients can't get around it.

    export WMQTT_ADMIN_PASSWORD=...
    wmqtt-admin private  lobby secret          # only members read or write #secret
    wmqtt-admin member   lobby secret alice    # let alice in    (unmember to undo)
    wmqtt-admin announce lobby news            # read-only: only moderators post
    wmqtt-admin mod      lobby news carol      # carol may post in #news (unmod to undo)
    wmqtt-admin mod      lobby general carol   # carol may remove messages in #general
    wmqtt-admin public   lobby secret          # undo private   (open undoes announce)
    wmqtt-admin rooms                          # list rooms that have rules

Non-members don't even see a private room's topic, and the archive never
stores it. In a read-only room, ordinary members see "not allowed here" when
they try to post. Moderators remove a message with `/remove nick` (or Message
> Remove), which goes through the room's moderator topic: only moderators may
publish there, and clients show the message as "removed by moderator".

## Two brokers: bridging

Two households, or a laptop and a server, can each run a broker and share a
space. On the second broker add (with an account from `wmqtt-signup` on the
first):

    connection to-main
    address main.example:1883
    bridge_protocol_version mqttv50
    remote_username bridge
    remote_password ...
    remote_clientid wmqtt-bridge-home
    topic wmqtt/lobby/# both 1

Everything above keeps working across the bridge: signatures, encryption,
edits, presence. (Room permissions are enforced by the broker people connect
to, so keep the rules on both, or bridge only spaces without rules.)

## Testing

    make test

starts its own Mosquitto (with TLS and the Dynamic Security plugin), the
sign-up service, an archive and a bridged second broker in a temporary
folder, and checks accounts, encryption, signatures, replays, forward
secrecy, edits and reactions, history, permissions, presence and bridging.

## Limits

- Trust on first use protects a nickname from the moment you first see it,
  not before. Compare uids (shown by `/trust` and the wire inspector) out of
  band if it matters.
- Replay protection is a one-day window plus duplicate detection. Within
  that day, a recorded message that is no longer in a client's recent memory
  could be shown again.
- Room encryption has one shared key. Someone who leaves still knows it;
  change the passphrase to lock them out. Rooms don't have forward secrecy.
- Forward secrecy covers messages on the network and at the broker, not your
  local history file.
- Moderator removals aren't archived. Someone offline for more than a day
  who catches up from the archive may still see a removed message.
- Edits and reactions only apply to messages in a client's recent history.
- A file is one MQTT message, so the limit is 2 MB.
- Speech needs Zack (or another speaking program) installed and an audio
  device; it was tested here with a stand-in program, not with sound.
- Tested against Mosquitto only.

## License

MIT. See [LICENSE](LICENSE).
