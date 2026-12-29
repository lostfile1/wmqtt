# WMQtt

An MQTT 5 chat system for the Window Maker desktop, written in C with WINGs
(Window Maker's own toolkit), libmosquitto and OpenSSL.

Messages are signed and timestamped, nicknames are verified (and can be
checked in person with safety codes), direct messages are end-to-end encrypted
with forward secrecy, and rooms can be encrypted with a shared passphrase or
locked with a key of their own that changes when someone is left out. One
identity can be used on several computers at once. People can edit, delete,
reply to and react to messages, send files up to 100 MB, see pictures right in
the conversation, and rooms can be private, read-only or moderated. The window
client has sound effects and desktop notifications.

0.9 adds a first-run guide, spell checking (with hunspell), saving a
conversation as text, HTML or JSON, lines you type while the connection is
down that wait and go out once it is back, "seen by" in rooms, a history of
key changes, an archive browser that goes back day by day, and unit tests for
the core.

0.8 was about running a server for other people: ignore and report, timed
bans and server-wide moderators, flood protection on both ends, password
change and account deletion, emoji shortcodes, room stickers, profile
pictures, unread counts that follow you between computers, a status page,
retention and backups, a Let's Encrypt helper, a welcome bot, server presets
(the WMQtt demo server is built in), `wmqtt-dock`, man pages, and a Spanish
translation of the window client.

0.7 added a local passphrase for everything kept on disk, text formatting and
clickable links, status texts, voice notes, polls, threads, a room directory,
names the broker vouches for, locked-room keys that move forward every day,
and `wmqtt-bot`, a chat bot made of small scripts (one of them answers in the
Zack voice).

| Program | What it is |
|---|---|
| `wmqtt` | the Window Maker client |
| `wmqtt-dock` | a 64x64 dockapp: unread counts per room, double-click opens `wmqtt` |
| `wmqtt-term` | the same chat in a terminal, for servers and machines without X |
| `wmqtt-say` | post from scripts and cron jobs, or listen and print |
| `wmqtt-bot` | a bot: `!command` runs a script from a folder, timers run on their own |
| `wmqtt-archive` | service: gives rooms a history |
| `wmqtt-signup` | service: lets people register their own broker account |
| `wmqtt-admin` | tool: private rooms, read-only rooms, members, moderators and bans |
| `wmqtt-status` | service: an HTML status page for a space |

Each has a man page (`man wmqtt-signup`) and answers `--version`. On the
first start, the window client opens a short guide: pick a server (the demo
server is first), a nickname and whether to make an account, and you are in.

Tested with Window Maker 0.96 and Mosquitto 2.0.18 over plain TCP and TLS,
with and without broker accounts, and across two bridged brokers.
`make test` runs 51 unit tests of the core and 136 end-to-end checks, and GitHub Actions runs them on every push.

**0.8 talks to 0.7.** 0.7 clients don't show stickers, pictures or read
marks, and can't receive reports. On a server with accounts, run
`wmqtt-signup --setup` again after upgrading: it adds the report topic, the
flood guard's rights and the moderators role.

**0.7 talks to 0.6**, with two exceptions: locked rooms (0.7 keys move forward
every day, so lock rooms again once everyone has 0.7), and polls, which 0.6
shows as an ordinary line of text. On a server with accounts, run
`wmqtt-signup --setup` again after upgrading: it adds the rules for names.

**0.6 does not talk to 0.5.** Presence moved to one topic per computer
(`B/presence/<uid>/<computer>`) and direct messages are now sealed for each
of the recipient's computers, so everyone in a space needs to upgrade
together. 0.5 direct messages show as `[sent by a different WMQtt version]`.
Room messages, your identity, nickname book, local history and the archive's
history carry over.

## Build

Debian / Ubuntu:

    sudo apt install build-essential pkg-config libwings-dev libwraster-dev \
                     libwmaker-dev libmosquitto-dev libx11-dev libssl-dev libncurses-dev gettext
    make
    ./wmqtt            # or: sudo make install

Without X: `make wmqtt-term wmqtt-say` needs only libmosquitto, OpenSSL and
ncurses. The services (`make wmqtt-archive wmqtt-signup wmqtt-admin`) need
only libmosquitto.

Packages:

- **Debian / Ubuntu**: `dpkg-buildpackage -us -uc -b` makes `wmqtt` (the
  clients) and `wmqtt-server` (archive, sign-up, admin and their systemd
  units). GitHub Actions builds them too: see the run's artifacts.
- **Arch**: `packaging/arch/PKGBUILD` builds the same two packages from the
  `v0.9.1` tag (`makepkg -si` in that folder).
- **systemd** without a package: `sudo make install install-services
  PREFIX=/usr` installs `wmqtt-signup.service`, `wmqtt-archive@.service`,
  `wmqtt-status@.service` and `wmqtt-backup.timer` (see "Running the
  services" below).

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
    /send path           send a file (up to 100 MB)
    /search words        look through all your history
    /nick name           change your nickname
    /who                 who is online                  /away   /back
    /rooms               rooms you know, joined or not
    /ping nick           round trip through the broker
    /trust nick          accept a nickname's new key
    /verify nick [yes]   show the safety code for you and nick; "yes" marks them verified
    /unverify nick
    /lock                lock this room with a key of its own
    /invite nick         give someone the room's key
    /rekey [nick...]     make a new key, leaving those people out
    /holders             who has the room's key
    /devices             your computers that are online
    /status [text]       your status text ("at lunch"); empty clears it
    /whois nick          key, account, computers, status and rooms of someone
    /rooms               the room directory: every room seen, busiest first
    /poll question | option | option ...   ask (2 to 10 options)
    /vote n [nick]       vote in the last poll (or nick's); again to change your vote
    /thread [nick]       the last message's thread, from its start
    /ignore nick         hide everything from someone (/unignore, /ignored)
    /report nick why     send someone's recent lines to the server's moderators
    /read  /unread       mark this conversation read; list what is unread everywhere
    /emoji               the :shortcodes: you can type
    /sticker add name file   a room sticker, shown for :name:   (/sticker remove name, /stickers)
    /avatar file         your picture next to your name (/avatar with nothing removes it)

Formatting works in every message: `*bold*`, `_italic_`, `` `code` ``, and
links (`http://`, `https://`) are underlined. Double-click a link in the window
client to open it in your browser (it uses `xdg-open`), or use Message > Open
last link.

In the window client the Message menu has Reply, React, Edit, Delete, Remove,
Show thread, Vote, Open last link and the voice note items; the Room menu has
Lock, Invite, Change key, Key holders, Room directory and New poll; People has
Verify someone; Status has Set status text; and Identity copies your identity
to another computer, sets the local passphrase and your picture. Connection
changes your account password or deletes the account; People also ignores and
reports; Room adds stickers. Find in history is in the app menu.

### The demo server and other presets

The Connect window starts with a list of servers. The WMQtt demo server
(`whitenode45.ddns.net`, port 1883, space `lobby`) is built in; picking one
fills in the fields, then Create account... and Connect work as usual. More
presets come from `/usr/share/wmqtt/servers` and
`~/GNUstep/Library/WMQtt/servers`, one per line:

    My club|chat.example.org|8883|1|club        name|host|port|tls|space

### Ignoring, reporting and floods

`/ignore nick` (People > Ignore someone) hides that identity's messages,
files and pictures everywhere, kept across restarts; the people list marks
them "(ignored)". It goes by key, so a new nickname doesn't get around it.

`/report nick why` sends the reason and that person's last lines in the
conversation (up to three), signed and sealed with the space key, to the server's
moderators (see `wmqtt-admin moderator`). Moderators see "REPORT:" lines and
hear the warning sound. Only moderators can read reports: the broker
enforces it.

Every client sends at most two messages a second (bursts of eight), and hides
anyone sending more than 30 messages in 10 seconds ("hidden: flooding").
With accounts, `wmqtt-signup` also bans an account that floods anyway, for
10 minutes by default. It only counts messages their sender's key really
signed, each one once and only when freshly signed, so a forged or replayed
flood can't get someone else banned. Pieces of a file don't count.

### Your account

Connection > Change password... and Delete my account... (or
`wmqtt-say -u name --change-password` and `--delete-account`) work on brokers
running `wmqtt-signup`. Both ask for the current password. Deleting removes
the broker account; your identity and history on your computers stay.

### Emoji, stickers and pictures

`:smile:`, `:+1:`, `:fire:` and about 70 more become emoji when you send;
`/emoji` lists them. Anyone in a room can add a sticker (Room > Add a
sticker...); then `:name:` in a message shows it as a picture. Identity > Set
my picture... puts your picture next to your name. Pictures and stickers are
small (scaled to 64 and 96 pixels, 48 KB at most), signed, and retained on the
broker, so newcomers get them. Removing one is signed too, so nobody can
take your picture away on other people's screens.

### Unread counts that follow you

Reading a conversation on one computer sends a read mark (retained, sealed
so only your identity can read it); your other computers, `wmqtt-term` and
`wmqtt-dock` lower their counts to match.

### "Seen by"

In a room, the newest line shows who has read that far ("seen by alice,
bob"); `/seen` says the same. Each mark is signed and retained on
`room/<r>/seen/<uid>`. Preferences > "Let rooms see how far I have read"
(or `/seenmarks off`) keeps yours to yourself.

### When the connection drops

Lines you type while WMQtt is reconnecting are shown as "waiting" and go out,
in order and at the usual pace, once the connection is back (up to 100 of
them). `wmqtt-say` waits for them too, up to a minute.

### Saving a conversation

Room > Save conversation... (or `/export [txt|html|json] [file]`) writes what
is loaded of a conversation to a file: plain text to read, HTML to share, JSON
for other programs.

### Key changes

When a name you know turns up with another key, WMQtt warns you and keeps a
note of it: when, which keys, and what you did about it (accepted it,
verified it, or the broker's account for the name says so). People > Key
changes, or `/keys [nick]`, shows the history.

### The archive, day by day

Room > Browse the archive... shows one day of a room at a time, asked from
the server's `wmqtt-archive` (archives from 0.9 on answer a single day; older
ones send their newest lines). Use < and > or type a date.

### Spelling

With hunspell installed (`libhunspell-1.7-0` and a dictionary such as
`hunspell-en-us`), misspelled words show above the input with a suggestion as
you type; Message > Fix spelling... picks a correction for each, or adds the
word to your own list (`~/GNUstep/Library/WMQtt/words`). WMQtt loads hunspell
when it starts, so it works without it too. The dictionary follows your
language; it can be turned off in Preferences.

### Translations

The window client uses gettext; Spanish is included. Run it with
`LANG=es_ES.UTF-8 wmqtt`. To add a language: `msginit -i po/wmqtt.pot -l fr
-o po/fr.po`, translate, add `fr` to `po/LINGUAS`, `make install`. After
changing strings, `make update-po`.

Files arrive in `~/GNUstep/Library/WMQtt/<space>/files/`. They are signed and
encrypted like messages, are never opened automatically, and a file from an
unsigned message is not saved. Files over 256 KB travel in 256 KB parts, a few
in flight at a time; each part is signed and sealed on its own, the parts are
written into place as they come (so a reconnect resumes rather than restarts)
and the whole file is checked against its SHA-256 before it is kept.

### Locked rooms

`/lock` gives a room a random key of its own. New messages in it are sealed
with that key instead of the space passphrase, and only people you `/invite`
get it, inside a forward-secret direct message. Anyone with the key can invite
others. `/rekey alice` makes a new key and gives it to everyone except Alice:
from then on she can't read the room, even if she still has the old key and is
still subscribed. Your other computers get every key you hold. Keys are kept in
`roomkeys` (mode 0600) in the space folder. Locking is a client feature: for
the broker itself to keep people out, combine it with `wmqtt-admin private`.

### Several computers, one identity

Identity > Copy for another computer (or `wmqtt-say --as-me --export-identity
file`) writes your keys sealed with a passphrase you choose. On the other
computer, Identity > Use a copy (or `--import-identity file`), then start
WMQtt again. Both computers are then the same person, online at the same
time: each has its own presence, its own connection and its own daily prekeys.
Direct messages to you are sealed for each of your computers, and what you
send from one shows on the others. `/devices` lists the ones online.

### Voice notes

Message > Record voice note (or `/record` in `wmqtt-term`) records from your
microphone with `parecord`, `pw-record` or `arecord`; Stop and send (`/stop`)
sends it, Cancel recording (`/cancel`) throws it away. It stops by itself after
two minutes. With `opusenc` (opus-tools) or `ffmpeg` installed, it is
compressed to Opus, about 3 KB a second; without, it goes as WAV. A voice note
shows as "▶ voice note"; Message > Play last voice note (`/play`) plays it with
`pw-play`, `paplay`, `mpv` or `ffplay`. It travels like any other file: signed,
sealed, and kept by the archive.

### Polls and threads

`/poll Lunch where? | pizza | tacos | noodles` (or Room > New poll) asks the
room. Everyone gets one vote and can change it (`/vote 2`, or Message > Vote);
the window client shows a bar and the names under each option. Votes travel as
signed changes, like reactions, so the archive replays them too.

Replies already point at what they answer. A message that has replies shows
"[3 replies]", and Message > Show thread opens the whole thread, from its first
message, in a window of its own; what you type there answers the thread.
`/thread` prints it in either client.

### Status text and the room directory

`/status at lunch` (Status > Set status text) shows next to your name in the
people list, in direct chats and in `--who`, until you clear it. Clients also
tell each other which public rooms they are in (never private or locked ones),
so Room > Room directory (`/rooms`) lists every room seen in the space with how
many people are in it now. Double-click one to join.

### Safety codes

Trust on first use protects a name from the moment you first see it. To be
sure there was nobody in between from the start, `/verify alice` (or People >
Verify someone) shows a 30-digit code made from both your keys. Alice sees the
same code for you. Compare them in person or on a call; if they match, mark her
verified. Verified people get a check mark in the people list, and if anyone
ever shows up with her name and a different key, you get a loud warning.

### A local passphrase for what is on disk

Your keys, room keys, name book and history are files in
`~/GNUstep/Library/WMQtt`. Identity > Local passphrase (or `wmqtt-say --as-me
--protect`) seals all of them with a random key, and seals that key with a
passphrase you choose (PBKDF2-SHA256, AES-256-GCM). WMQtt then asks for it when
it starts (`wmqtt-term` and `wmqtt-say` ask too, or read `WMQTT_LOCAL_PHRASE`).
History lines are sealed one by one, so new lines are still just added at the
end. Received files are not included: they stay ordinary files. There is no
way back if you forget it. Remove it the same way (`--unprotect`).

### Names the broker vouches for

On a server set up with `wmqtt-signup --setup`, each account may publish one
thing no other account can: its own name, `B/name/<account>`, saying which key
it uses. Clients publish it when they log in. Whether a broker really enforces
this, each client finds out for itself: it tries to publish to a name no
account can have, and only if the broker refuses does it believe name
bindings. On a broker without such rules they are ignored, so nobody can fake
them there. From then on a name that belongs
to an account belongs to that account's key for everyone, also for people who
never saw it before: someone else using that name is shown as "[name registered
to someone else]", even to newcomers. People whose name the broker vouches for
get a ® in the people list, and `/whois` shows their account. Without accounts
(or on other brokers) names work as before, by trust on first use. A bot
logging in with someone's account does not take over their name unless it is
given `--claim-name`.

## Window Maker integration

- **Native look**: every widget is WINGs, so it follows your WINGs fonts and
  settings (`~/GNUstep/Defaults/WMGLOBAL`).
- **Application menu**: a real Window Maker app menu (Info, Preferences,
  Connection, Room, People, Identity, Message, Find in history, Status, Wire
  inspector, Hide, Quit). Tear off the submenus like any other.
- **Live app icon**: a 64x64 icon window, dockapp style: a connection light
  (green, amber while reconnecting or away, red when off), the number of
  people online, and the unread count in amber. While something is unread,
  the newest line crawls along its bottom. Drag it into the Dock or the Clip.
  Clicks pass through to Window Maker, so double-click still unhides and the
  right button still opens the icon menu.
- **wmqtt-dock**: a separate dockapp for the Dock or Clip. It shows the
  rooms and direct chats with something unread, busiest first, with a
  connection light; double-click starts `wmqtt` (`-e` for another command),
  right-click shows every joined room. It uses the window client's settings
  and identity as a quiet computer of its own, so nobody sees it online.
- **Close hides, it does not quit**: the session stays connected and the icon
  keeps counting. Quit from the app menu or the icon menu. Under another
  window manager there is no app icon to come back from, so the close button
  quits; Preferences > "The close button quits" makes it quit everywhere.
- **Start hidden**: with this preference on, WMQtt starts as just its app
  icon. With Dock autolaunch it behaves like a dockapp.
- **Rooms in their own windows**: Room > "Open in own window" tears the
  current room or direct chat off into a window with its own input line.
- **Drag and drop**: drop a file from a file manager onto a chat to send it.
  Room > "Send file..." opens the WINGs file browser instead.
- **Urgency hint**: a message arriving while the window is unfocused sets it,
  so the icon bounces if `BounceAppIconsWhenUrgent` is on. A preference limits
  this to direct messages and lines with your name.
- **Pictures in the conversation**: a picture someone sends (PNG, JPEG, GIF,
  XPM, TIFF, PPM, WebP, whatever wraster reads) is shown inline, scaled to fit.
  Big files show "receiving 37%" while their parts arrive.
- **Sound effects**: short 8-bit bleeps for direct messages, your name,
  files, and (if you want) every room message, people coming and going and
  your own lines leaving, plus a warning buzz when a known name shows up with
  another key. They play with `paplay`, `pw-play` or `aplay`, whichever is
  installed, or any player you set. The sounds are made by
  `tools/make-sounds.py`; put your own `message.wav`, `direct.wav`,
  `mention.wav`, `online.wav`, `offline.wav`, `file.wav`, `sent.wav` or
  `warning.wav` in `~/GNUstep/Library/WMQtt/sounds/` to replace any of them.
- **Desktop notifications**: with the preference on, direct messages, lines
  with your name and files you have not seen yet pop up through `notify-send`
  (the "only my name" preference applies here too).
- **Rooms you left**: stay in the list as "(not joined)", or, with that
  preference off, disappear from it (`/rooms` still lists them).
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
`WMQTT_PASSWORD` and `WMQTT_PHRASE` (and the local passphrase, if you set one,
from `WMQTT_LOCAL_PHRASE`). Tab or Ctrl-N switches conversations, Ctrl-P goes
back, PgUp/PgDn scroll, `/go name` jumps to one, `/quit` leaves. Formatting
shows as bold, italic and underlined links; polls show their options and
counts; `/record`, `/stop`, `/cancel` and `/play` handle voice notes.

## wmqtt-bot: a bot made of scripts

    wmqtt-bot -r general -r ops -u botty     # broker password in WMQTT_PASSWORD

Someone types `!roll 2d6` in a room the bot is in, or in a direct message to
it, and the bot runs the program `roll` from its scripts folder with `2d6` as
its argument. Each line the program prints is posted back as it comes, so a
script can take its time (`!remind 10m tea` sleeps, then answers). Programs run
directly, never through a shell; only programs in the folder can run, and
only signed messages from people whose name checks out start anything.
`--only alice,bob` limits who may use it, and one person can have at most three
things running at once.

Lines that start with `@reply` answer the message that asked, `@file path` and
`@voice path` send a file or voice note, `@status text` sets the bot's status
and `@poll question | a | b` asks a poll. Scripts named `every-10m-name` or
`every-2h-name` run on their own, into the first room. Every script gets
`WMQTT_ROOM`, `WMQTT_NICK`, `WMQTT_UID`, `WMQTT_VERIFIED`, `WMQTT_TEXT` and a
folder of its own in `WMQTT_BOT_STATE`. `!help` lists the commands.

The scripts folder is `--bots dir`, else `~/.wmqtt-bot/bots`, else the
examples installed in `/usr/share/wmqtt/bots`:

| Script | What it does |
|---|---|
| `roll` | `!roll 3d6` |
| `remind` | `!remind 10m tea is ready` (s, m or h, up to a day) |
| `say` | `!say hello` answers with a voice note in the [Zack](https://github.com/lostfile1/zack) voice (`VOICE=elf` and so on) |
| `time`, `uptime` | the bot machine's time, uptime and load |
| `rss` | `!rss add URL` (verified people only), `!rss list`, `!rss`; `every-30m-rss` posts new items |
| `every-10m-disk` | warns once when a disk is over 90% full (`DISK_LIMIT`), and when it is back |

Copy the folder to `~/.wmqtt-bot/bots` to change or add scripts; any language
works, as long as the file is executable.

## wmqtt-say: scripts and cron jobs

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

`--claim-name` publishes the account's name for this identity (see "Names
the broker vouches for"); `--protect` and `--unprotect` set and remove a local
passphrase. `--cmd "/command"` runs any chat command, as often as you like:
`wmqtt-say -r vault --cmd /lock --cmd "/invite alice"`, or `--cmd "/verify
bob"` to print a safety code. `--export-identity file` and `--import-identity
file` copy an identity (passphrase in `WMQTT_ID_PHRASE`, or asked for). With
`--as-me` the tool counts as a computer of its own next to your chat client,
so both can be connected at once.

`--listen --raw` prints one line per event: `msg`, `hist` (from the archive),
`mine` (something you sent from another of your computers), `change` (an edit,
deletion or reaction, with the message's new state) and `sys`. `--edit MID text`, `--delete MID`, `--react MID what`, `--reply MID`
and `--remove MID` act on a message by its id, so a bot can answer. Exit code
3 means the broker refused (a private or read-only room).

## How it uses MQTT

`B` is `wmqtt/<space>`. A space is a topic prefix, so several groups can share
one broker.

| Topic | QoS | Retained | Used for |
|---|---|---|---|
| `B/presence/<uid>/<computer>` | 1 | yes | online / away / offline of one computer, and its current prekey |
| `B/room/<room>/meta` | 1 | yes | room topic line, and room discovery through `B/room/+/meta` |
| `B/room/<room>/pin` | 1 | yes | pinned message (an empty payload removes it) |
| `B/room/<room>/msg` | 1 | no | messages, edits, deletions, reactions |
| `B/room/<room>/mod` | 1 | no | removals by moderators (only they may publish here) |
| `B/room/<room>/lock` | 1 | yes | the generation of a locked room's key |
| `B/profile/<uid>` | 1 | yes | status text and the public rooms someone is in, signed |
| `B/name/<account>` | 1 | yes | the key an account uses; only that account may publish it |
| `B/room/<room>/typing/<uid>` | 0 | no | typing notices |
| `B/user/<uid>/dm` | 2 | no | direct messages, their edits and reactions, room keys, and copies of what you sent from another computer |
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
`~/GNUstep/Library/WMQtt/identity.key` (keep it private; Identity > Copy for
another computer makes a passphrase-protected copy).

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
- **Forward-secret direct messages**: every computer publishes a prekey with
  its presence, makes a new one every day and destroys each after eight days.
  Each direct message is sealed (AES-256-GCM) with a fresh random key, and
  that key is sealed for each of the recipient's computers with a fresh X25519
  key against that computer's current prekey. Once that prekey is destroyed, the
  message can't be opened any more, even with the identity key. Your own
  local history is plain text, though, so protect your home folder.
- **Rooms** are encrypted when the space has a passphrase (PBKDF2-SHA256,
  AES-256-GCM): messages, edits, reactions, topic lines and pins. Everyone in
  the space needs the same passphrase; a wrong one shows `[encrypted with a
  different passphrase]`. It is kept in memory only.
- **Locked rooms** have a random key per generation, handed out inside
  forward-secret direct messages. Once you hold a room's key, a newer one is
  accepted only from someone who holds the current one, so a person who was
  left out (or never in) can't slip you a key of their own. A new generation leaves out whoever you
  name, so they can't read what follows. Within a generation the key moves
  forward every day (each day's key is a hash of the day before, and messages
  are sealed with a key made from it), and days older than eight are
  forgotten, so a stolen key opens at most the last eight days. Someone
  invited today gets today's key, not the earlier ones.
- **On disk**: with a local passphrase, everything WMQtt keeps except
  received files is sealed (see above).
- **Names**: where `wmqtt-signup` runs, the broker itself lets only an account
  publish its own name, so a name can't be taken over even by someone a
  client meets first.
- **Safety codes**: SHA-256 over both signing keys, shown as six groups of
  five digits, the same on both sides.
- **Big files**: each part is signed and sealed separately; the file's size
  and SHA-256 are covered by every part's signature and checked at the end.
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
it needs no passphrase and can't read encrypted or locked rooms or forge
anything: clients check replayed lines like live ones, and replayed edits and
deletions are applied. Files are kept too, up to `--max-file` MB each (25 by
default, 0 for none), so people who were away get them. Burning messages,
direct messages and private rooms never reach it. Each request replays the
newest 1000 lines (a part of a big file counts as one).

Run two or three for redundancy. Each records everything through its own
subscription, and they share one subscription for requests. An archive keeps
a persistent session, so after a restart it catches up.

For a long-running server, `--keep-days N` forgets lines older than N days
and `--keep-size MB` keeps each room under a size; the archive prunes every
hour.

## Status page: wmqtt-status

    WMQTT_PASSWORD=... wmqtt-status -s lobby -u status -o /var/www/html/wmqtt.html --title "My server"

rewrites a small HTML page every minute: connected or not, rooms, how busy
they were today, how many people are online (`--names` lists them), and with
`--archive DIR` the archive's size. It connects quietly and never shows up
in anyone's people list.

## Running the services

The packages (or `make install-services`) install the systemd units, not
enabled. Settings go in files only root can read:

    sudo mkdir -p /etc/wmqtt
    sudo install -m600 packaging/systemd/signup.env.example  /etc/wmqtt/signup.env
    sudo install -m600 packaging/systemd/archive.env.example /etc/wmqtt/archive.env
    sudo $EDITOR /etc/wmqtt/*.env                 # passwords and options
    sudo systemctl enable --now wmqtt-signup
    sudo systemctl enable --now wmqtt-archive@lobby   # one per space
    sudo systemctl enable --now wmqtt-status@lobby    # settings in /etc/wmqtt/status.env
    sudo systemctl enable --now wmqtt-backup.timer    # nightly, see below

The units run with a throwaway user (`DynamicUser`) and a read-only system;
the archive keeps its history in `/var/lib/wmqtt-archive/<space>`. For one
space's own settings use `/etc/wmqtt/archive-<space>.env`.

### Backups

`wmqtt-backup.timer` runs `tools/wmqtt-backup.sh` every night: the accounts
file (accounts, roles, bans), the archives, `/etc/wmqtt` and Mosquitto's
settings go into `/var/backups/wmqtt/wmqtt-backup-<date>.tar.gz`, readable by
root only, and backups older than 14 days are deleted
(`WMQTT_BACKUP_DIR` and `WMQTT_BACKUP_KEEP` in `/etc/wmqtt/backup.env`).
To restore, stop Mosquitto and the services, `tar -xzf FILE -C /`, start them.

### TLS with Let's Encrypt

    sudo /usr/share/wmqtt/tools/wmqtt-letsencrypt.sh chat.example.org you@example.org

gets a certificate with certbot (port 80 must be reachable for a minute; add
`--webroot DIR` if a web server already runs there), copies it where
Mosquitto can read it, adds a TLS listener on 8883 and a renewal hook that
reloads Mosquitto. Dynamic DNS names work. Clients then tick TLS and need no
CA file.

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

People change their own password and delete their own account through the
same service. It also watches for floods: an account sending more than
`--guard-limit` messages in 10 seconds (40) is banned for `--guard-minutes`
(10), and it lifts timed bans when they run out. `--no-guard` turns that off.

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
    wmqtt-admin ban      dave 12h spamming     # 30m, 12h, 7d; no time: until unbanned
    wmqtt-admin bans                           # who is banned, until when, why
    wmqtt-admin unban    dave
    wmqtt-admin moderator carol                # carol gets /report messages for the server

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
secrecy, edits and reactions, history, permissions, one identity on two
computers, safety codes, locked rooms and rekeying, big files (also from the
archive), presence and bridging. `.github/workflows/ci.yml` runs it on every
push and builds the Debian packages.

## Limits

- Trust on first use protects a nickname from the moment you first see it,
  not before: use safety codes for the people who matter.
- Replay protection is a one-day window plus duplicate detection. Within
  that day, a recorded message that is no longer in a client's recent memory
  could be shown again.
- A passphrase room has one shared key: someone who leaves still knows it.
  Lock the room and `/rekey` to leave someone out. A locked room's key
  forgets days older than eight; within those eight days a stolen key opens
  what was said. Topic lines and pins of a locked room still use the space
  passphrase.
- Anyone holding a locked room's key can invite and rekey; there is no owner.
  `/rekey` can only reach people whose computers have been seen online.
- Copying an identity to another computer starts from the copy: history,
  nickname book and room keys you held before stay on the first computer
  (room keys you get later reach both).
- Forward secrecy covers messages on the network and at the broker, not your
  local history file: set a local passphrase to protect that.
- Which rooms you are in is visible to everyone in the space (that is how the
  directory counts), except private and locked rooms.
- Formatting is the small set above, not full Markdown.
- Moderator removals aren't archived. Someone offline for more than a day
  who catches up from the archive may still see a removed message.
- Edits and reactions only apply to messages in a client's recent history.
- Files are limited to 100 MB, and pictures are shown up to 30 MB.
- Speech, sound effects and voice notes need a player, a microphone and an
  audio device; they were tested here with stand-in programs, not with real
  sound (Zack's voice notes were made and sent for real). Notifications need
  `notify-send` and a notification daemon.
- The Arch PKGBUILD has not been built on Arch yet (the Debian packages and
  systemd units were built and checked).
- Tested against Mosquitto only.

## License

MIT. See [LICENSE](LICENSE).
