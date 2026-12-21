# WMQtt

An MQTT 5 chat client for the Window Maker desktop. Written in C with WINGs
(Window Maker's own toolkit) and libmosquitto. One source file, no threads.
Messages are signed, nicknames are verified, direct messages are end-to-end
encrypted, and rooms can be encrypted with a shared passphrase.

Two small companion services run next to the broker: `wmqtt-archive` gives
rooms a history, and `wmqtt-signup` lets people register their own broker
account from the connect panel.

Tested with Window Maker 0.96 and Mosquitto 2.0.18, over plain TCP and TLS,
with and without broker accounts.

## Build

Debian / Ubuntu:

    sudo apt install build-essential pkg-config libwings-dev libwraster-dev \
                     libwmaker-dev libmosquitto-dev libx11-dev libssl-dev
    make
    ./wmqtt            # or: sudo make install

On a server that only runs the services, `make wmqtt-archive wmqtt-signup`
needs just `libmosquitto-dev`.

You need an MQTT 5 broker: Mosquitto 2, EMQX, HiveMQ, NanoMQ. For a quick local
one: `sudo apt install mosquitto` and connect to `localhost:1883`.

For other machines to reach a Mosquitto broker, and for sessions and retained
state to survive a broker restart, put this in `/etc/mosquitto/conf.d/chat.conf`:

    listener 1883
    allow_anonymous true      # or set up password_file and use Username/Password
    persistence true

## Window Maker integration

- **Native look**: every widget is WINGs, so it follows your WINGs fonts and
  settings (`~/GNUstep/Defaults/WMGLOBAL`).
- **Application menu**: a real Window Maker app menu (Info, Connection, Room,
  Status, Wire inspector, Hide, Quit) with `h` and `q` shortcuts. Tear off the
  submenus like any other.
- **Live app icon**: the app icon is a 64x64 icon window, dockapp style. It
  shows a connection light (green, amber while reconnecting or away, red when
  off), the number of people online, and the unread count in amber. Drag it
  into the Dock or the Clip. Clicks pass through to Window Maker, so
  double-click still unhides and the right button still opens the icon menu.
- **Close hides, it does not quit**: the session stays connected and the icon
  keeps counting. Quit from the app menu or the icon menu.
- **Urgency hint**: a message arriving while the window is unfocused sets the
  urgency hint, so the icon bounces if you have `BounceAppIconsWhenUrgent` on.
- **GNUstep defaults**: settings live in `~/GNUstep/Defaults/WMQtt` (a normal
  property list; edit it by hand if you like). The password is never written.
- **GNUstep library folder**: chat history is plain text under
  `~/GNUstep/Library/WMQtt/<space>/`.
- **Window class** `wmqtt.WMQtt`, so Attributes, workspace rules and Dock
  autolaunch work as usual. The relaunch command the Dock stores is the full
  path of the binary.
- **Rooms in their own windows**: Room > "Open in own window" tears the
  current room or direct chat off into a separate window with its own input
  line. Open as many as you like, on any workspace; they share the app menu.
- **Icon ticker**: while something is unread, the newest line crawls through
  the bottom of the app icon, so you can read it without opening anything.
- **Start hidden**: with this preference on, WMQtt starts as just its app
  icon. Combined with Dock autolaunch it behaves like a dockapp: counts and
  ticker in the Dock, double-click to bring the windows up.
- **Drag and drop**: drop a file from a file manager onto a chat (main window
  or a room window) to send it. Room > "Send file..." opens the WINGs file
  browser instead, and `/send path` does the same from the keyboard.
- **Preferences panel** (app menu): start hidden, live or plain icon, ticker,
  whether every message or only direct messages and your name raise the
  urgency hint, and the CA file.
- **Root menu and Dock entry**: `make install` puts `wmqtt.desktop` and
  `wmqtt.xpm` in place, which `wmmenugen` and menu generators pick up. For a
  hand-written root menu, add `("WMQtt", EXEC, "wmqtt")` to
  `~/GNUstep/Defaults/WMRootMenu`.

To start it with the session, dock the icon and tick "Start when Window Maker
is started" in the Dock icon's settings.

## How it uses MQTT

`B` is `wmqtt/<space>`. A space is just a topic prefix, so several groups can
share one broker.

| Topic | QoS | Retained | Used for |
|---|---|---|---|
| `B/presence/<uid>` | 1 | yes | online / away / offline |
| `B/room/<room>/meta` | 1 | yes | room topic line, and room discovery through `B/room/+/meta` |
| `B/room/<room>/pin` | 1 | yes | pinned message (an empty payload removes it) |
| `B/room/<room>/msg` | 1 | no | room messages |
| `B/room/<room>/typing/<uid>` | 0 | no | typing notices |
| `B/user/<uid>/dm` | 2 | no | direct messages |
| `B/user/<uid>/ack` | 1 | no | delivery receipts |
| `B/user/<uid>/rpc`, `/reply` | 0 | no | ping request and response |
| `B/user/<uid>/hist` | 1 | no | history replayed by an archive |
| `B/svc/history` | 1 | no | history requests, answered by one archive |

| Protocol feature | What it does here |
|---|---|
| Last Will, with Will Delay Interval | The broker publishes `offline` for you if you vanish. The 10 s delay means a short network drop does not flap your status. |
| Retained messages | Presence, room topics and pins arrive the moment you subscribe. No "who is here" round trip. |
| Persistent session (Clean Start off, Session Expiry 7 days) | Close the app, come back later: room messages and DMs sent meanwhile are waiting. The status bar says whether the session was resumed. |
| Session Expiry 0 on DISCONNECT | "Sign out, end session" tells the broker to drop your subscriptions and queue. |
| QoS 0 / 1 / 2 | Typing is fire-and-forget, rooms are at-least-once (duplicates are filtered by message id), DMs are exactly-once. |
| PUBACK / PUBCOMP | Your own lines go from "sending" to "sent" when the broker confirms. Refusals show the reason. |
| Response Topic + Correlation Data | Receipts ("delivered to 3") and `/ping nick` round-trip timing. |
| User Properties | Sender id, nickname and message id travel as properties. Payloads are plain UTF-8 text, no JSON envelope. |
| Message Expiry Interval | Typing notices die after 5 s. Normal lines are dropped from offline queues after a day. "Burn in ..." lines expire at the broker and are removed from every screen when the time is up; the broker forwards the remaining lifetime. |
| Payload Format Indicator, Content Type | Messages are marked as UTF-8 `text/plain`. |
| Subscription options | No Local on rooms (your own lines are not echoed back), Retain Handling per subscription. |
| Subscription Identifiers | Incoming messages are routed by the id of the subscription that matched. |
| Topic Aliases | Typing notices send a two byte alias instead of the full topic after first use, within the broker's alias limit. |
| Wildcards | `+` for discovery and presence, `#` for the personal inbox. |
| Shared subscriptions | Archive services subscribe to history requests as `$share/wmqtt-archive/...`, so with several archives running the broker gives each request to exactly one. |
| Receive Maximum | Flow control: at most 20 unacknowledged deliveries at once. |
| CONNACK properties | The client adapts to the broker's max QoS, retain support, alias limit and subscription id support. The wire inspector lists them. |
| Reason codes | Session takeover stops the reconnect loop. Connect refusals show the broker's reason. |
| TLS | Tick TLS in the connect panel (system CA certificates). |

The **wire inspector** (app menu, or the Wire button) shows every packet in
and out, so you can watch all of the above happen.

Not used: Retain As Published, enhanced authentication, WebSocket transport.

## Security

Each installation creates its own keys on first start, in
`~/GNUstep/Library/WMQtt/identity.key` (keep it private; copy it to keep your
identity on another machine).

- **Identity**: your uid is a hash of your Ed25519 public key, so nobody can
  claim it without the key. Every chat message and every presence update is
  signed. Unsigned or badly signed presence is ignored; unsigned messages are
  shown marked `[not signed]`.
- **Verified nicknames**: the first key seen using a nickname keeps it (trust
  on first use, like SSH host keys; the book is
  `~/GNUstep/Library/WMQtt/<space>/known-nicks`). If another key shows up with
  that name, its lines are marked `[name belongs to another key]`, the people
  list says `[other key]`, and you get a warning. If the person really did get
  a new key, `/trust nick` accepts it.
- **Direct messages** are always end-to-end encrypted: X25519 key agreement
  between the two people, AES-256-GCM. Nobody else in the space, and not the
  broker, can read them.
- **Rooms** are encrypted when you give the space a passphrase in the connect
  panel (PBKDF2-SHA256, AES-256-GCM). Messages, topic lines and pins are
  sealed. Everyone in the space needs the same passphrase; a wrong one shows
  `[encrypted with a different passphrase]`. The passphrase is kept in memory
  only, so the panel asks for it at each start.
- **TLS**: tick TLS in the connect panel. For a broker with a private
  certificate, add `CAFile = "/path/ca.crt";` to `~/GNUstep/Defaults/WMQtt`.

What is still visible to the broker and to anyone who can subscribe: who is in
the space, nicknames, presence, who talks in which room and when, typing
notices and receipts. Message contents are not.

## Room history: wmqtt-archive

MQTT itself keeps nothing. Run the archive next to your broker and clients get
what they missed when they join a room or reconnect:

    WMQTT_PASSWORD=secret wmqtt-archive -s lobby -h broker.example -u archive -d /var/lib/wmqtt

It stores messages exactly as they travelled, so it needs no passphrase and
cannot read encrypted rooms or forge anything: clients check the signature of
a replayed line the same way as a live one. Burning messages are never stored,
and direct messages never reach it.

Run two or three for redundancy. Each records everything through its own
subscription, and they share one subscription for requests, so a request is
answered once. An archive uses a persistent session too: after a restart it
catches up on what was said while it was down.

## Letting people sign up: wmqtt-signup

Mosquitto has no self-registration, so `wmqtt-signup` adds it, using
Mosquitto's own Dynamic Security plugin (part of Mosquitto 2.x) to hold the
accounts. People without an account connect anonymously, and anonymous
clients are allowed exactly one thing: sending a sign-up request.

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

    # 3. restart, then create the roles (safe to run again)
    sudo systemctl restart mosquitto
    WMQTT_ADMIN_PASSWORD=... wmqtt-signup --setup

(Remove any `password_file` line: the plugin replaces it. The plugin path is
the Debian/Ubuntu one; `dpkg -L mosquitto | grep dynamic` finds it.)

Then keep the service running:

    WMQTT_ADMIN_PASSWORD=... WMQTT_INVITE=some-code wmqtt-signup

Leave `WMQTT_INVITE` unset for open registration. `--rate N` limits sign-ups
per minute (default 10).

In WMQtt, people fill in the broker, a user name and a password, press
**Create account...**, enter the invite code if there is one, then press
Connect. User names are 2 to 32 characters (a-z, 0-9, - and _), passwords 8
to 128.

What the setup gives each kind of client:

| Who | May do |
|---|---|
| anonymous | send a sign-up request, read the answer |
| registered (`wmqtt-chat` role) | everything under `wmqtt/` |
| admin | manage accounts; receive sign-up requests |

Registered users cannot read sign-up requests. The archive needs an account
too: sign it up like anyone, or
`mosquitto_ctrl -u admin dynsec createClient archive` and
`mosquitto_ctrl -u admin dynsec addClientRole archive wmqtt-chat`.
To remove someone: `mosquitto_ctrl -u admin dynsec deleteClient name`.

The chosen password travels to the broker like any MQTT login. Use TLS if the
network between people and broker is not yours.

## Using it

Type in the bottom line and press Return. Double-click a person to open a
direct chat. Double-click a room marked "not joined" to join it.

    /join room        join or create a room
    /leave            leave the current room
    /topic text       set the room topic
    /pin text         pin a line     /unpin
    /msg nick text    direct message
    /ping nick        round trip through the broker
    /away  /back      status
    /trust nick       accept a nickname's new key
    /send path        send a file (up to 2 MB)

Files arrive in `~/GNUstep/Library/WMQtt/<space>/files/`. They are signed and
encrypted like messages, are never opened automatically, and a file from an
unsigned message is not saved.

## Limits

- Trust on first use protects a nickname from the moment you first see it,
  not before. Compare uids out of band if it matters.
- A signed presence or message can be replayed later by someone who recorded
  it. Replayed messages are dropped as duplicates while they are still in the
  window; a replayed "offline" could briefly show someone as gone.
- Room encryption has one shared key. Someone who leaves still knows it;
  change the passphrase to lock them out.
- Without an archive you only see what arrived while your broker session
  existed, plus your local log.
- A file is one MQTT message, so the limit is 2 MB, and files are not kept by
  the archive: people who are offline longer than a day will not get them.
- The first connect blocks the window for the length of the TCP handshake.
- Tested against Mosquitto only.

## License

MIT. See [LICENSE](LICENSE).
