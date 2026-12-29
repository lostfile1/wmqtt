#!/bin/bash
# WMQtt end-to-end tests.
#
# Starts its own Mosquitto (with the Dynamic Security plugin and TLS), the
# sign-up service and an archive, then drives everything with wmqtt-say and
# checks what arrives.  Needs: mosquitto 2.x, mosquitto_ctrl, mosquitto_sub,
# mosquitto_pub, openssl.  Run from the source folder after "make":
#
#   ./tests/run.sh          (or: make test)
#
# Nothing outside a temporary folder is touched.
set -u
cd "$(dirname "$0")/.."
BIN=$PWD
T=$(mktemp -d /tmp/wmqtt-test.XXXXXX)
PASS=0; FAIL=0; FAILED=()
P=$(( 20000 + $$ % 20000 )); PTLS=$((P + 1)); PB=$((P + 2))
PIDS=()

cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	if [ "$FAIL" = 0 ]; then rm -rf "$T"; else echo "logs kept in $T"; fi
}
trap cleanup EXIT

ok()   { PASS=$((PASS + 1)); printf '  \033[32mpass\033[0m  %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); FAILED+=("$1"); printf '  \033[31mFAIL\033[0m  %s\n' "$1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
# wait up to N seconds for a pattern in a file
waitfor() { for _ in $(seq 1 $(( $3 * 10 ))); do grep -qaP -- "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
bg() { "$@" & PIDS+=($!); }

for tool in mosquitto mosquitto_ctrl mosquitto_sub mosquitto_pub openssl; do
	command -v $tool >/dev/null || { echo "missing: $tool"; exit 2; }
done
PLUGIN=$(ls /usr/lib/*/mosquitto_dynamic_security.so /usr/lib/mosquitto_dynamic_security.so /usr/local/lib/mosquitto_dynamic_security.so 2>/dev/null | head -1)
[ -n "$PLUGIN" ] || { echo "the Mosquitto Dynamic Security plugin was not found"; exit 2; }

echo "== programs"
V=$(sed -n 's/.*WQ_VERSION "\(.*\)"/\1/p' "$BIN/wmqtt-version.h")
for prog in wmqtt wmqtt-dock wmqtt-term wmqtt-say wmqtt-bot wmqtt-status wmqtt-archive wmqtt-signup wmqtt-admin; do
	check "$prog --version says $V and has a man page" \
		"[ \"\$($BIN/$prog --version 2>&1)\" = \"$prog $V\" ] && [ -f $BIN/man/$prog.1 ] && ! LC_ALL=C.UTF-8 groff -man -ww -z $BIN/man/$prog.1 2>&1 | grep -q ."
done
check "translations compile and cover every string" \
	"for l in \$(cat $BIN/po/LINGUAS); do msgfmt -c -o /dev/null $BIN/po/\$l.po && ! msgfmt --statistics -o /dev/null $BIN/po/\$l.po 2>&1 | grep -q untranslated || exit 1; done"

echo "== setting up a broker in $T"
openssl req -x509 -newkey rsa:2048 -nodes -keyout $T/ca.key -out $T/ca.crt -days 2 -subj "/CN=WMQtt test CA" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout $T/srv.key -out $T/srv.csr -subj "/CN=localhost" 2>/dev/null
echo "subjectAltName=DNS:localhost,IP:127.0.0.1" > $T/ext
openssl x509 -req -in $T/srv.csr -CA $T/ca.crt -CAkey $T/ca.key -CAcreateserial -out $T/srv.crt -days 2 -extfile $T/ext 2>/dev/null
chmod 644 $T/srv.key
mosquitto_ctrl dynsec init $T/dynsec.json admin adminpass >/dev/null
chmod 644 $T/dynsec.json
{
	[ "$(id -u)" = 0 ] && echo "user root"
	echo "per_listener_settings false"
	echo "allow_anonymous true"
	echo "plugin $PLUGIN"
	echo "plugin_opt_config_file $T/dynsec.json"
	echo "listener $P 127.0.0.1"
	echo "listener $PTLS 127.0.0.1"
	echo "cafile $T/ca.crt"
	echo "certfile $T/srv.crt"
	echo "keyfile $T/srv.key"
} > $T/broker.conf
bg mosquitto -c $T/broker.conf -v > $T/broker.log 2>&1
sleep 0.8

export WMQTT_ADMIN_PASSWORD=adminpass
export WMQTT_TEST_FAST_KDF=1	# identity copies and local passphrases: quick key derivation in tests
check "sign-up setup creates roles"  "$BIN/wmqtt-signup --setup -p $P > $T/setup.log 2>&1"
check "sign-up setup can run again"  "$BIN/wmqtt-signup --setup -p $P >> $T/setup.log 2>&1"
WMQTT_INVITE=tea bg $BIN/wmqtt-signup -p $P > $T/signup.log 2>&1
sleep 0.5

echo "== accounts"
signup() { WMQTT_PASSWORD="$2" WMQTT_INVITE="${3:-tea}" $BIN/wmqtt-say -p $P --signup "$1"; }
for u in alice bob carol dave eve gina botty archive bridge; do signup $u "pw-$u-123" > $T/signup-$u.out 2>&1; done
check "accounts are created through wmqtt-signup"   "grep -q 'account created' $T/signup-alice.out && grep -q 'account created' $T/signup-archive.out"
check "a wrong invite code is refused"              "! signup mallory pw-mallory-1 wrongcode > $T/m.out 2>&1 && grep -q invite $T/m.out"
check "a taken name is refused"                     "! signup alice another-pass-1 > $T/m2.out 2>&1 && grep -q taken $T/m2.out"
check "anonymous clients cannot read chat topics"   "timeout 2 mosquitto_sub -p $P -V mqttv5 -t 'wmqtt/#' -C 1 2>&1 | grep -qi 'denied\|not auth' || [ \"\$(timeout 2 mosquitto_sub -p $P -V mqttv5 -t 'wmqtt/#' -C 1 -W 1 2>/dev/null | wc -l)\" = 0 ]"

echo "== services"
WMQTT_PASSWORD=pw-archive-123 bg $BIN/wmqtt-archive -s lobby -p $P -u archive -d $T/archive > $T/archive.log 2>&1
export WMQTT_PHRASE=open-sesame
SAY() { local who=$1; shift; WMQTT_PASSWORD="pw-$who-123" $BIN/wmqtt-say -p $P -u $who --dir $T/id-$who -n $who "$@"; }
SAYTLS() { local who=$1; shift; WMQTT_PASSWORD="pw-$who-123" $BIN/wmqtt-say -p $PTLS --cafile $T/ca.crt -u $who --dir $T/id-$who -n $who "$@"; }
LISTEN() { local who=$1 out=$2; shift 2; WMQTT_PASSWORD="pw-$who-123" stdbuf -oL $BIN/wmqtt-say -p $P -u $who --dir $T/id-$who -n $who --listen --raw "$@" > $out 2>&1 & PIDS+=($!); }

LISTEN bob $T/bob.out -r general -r ops
WMQTT_PASSWORD=pw-eve-123 stdbuf -oL mosquitto_sub -p $P -u eve -P pw-eve-123 -V mqttv5 -t 'wmqtt/#' -F '%t %p' > $T/eve.out 2>&1 & PIDS+=($!)
waitfor $T/archive.log 'connected' 5
sleep 1.5

echo "== messages, signatures and encryption"
SAYTLS alice -r general "the eagle lands at midnight" > $T/a1.out 2>&1
check "a room message is sent over TLS"                  "[ \$? = 0 ] || grep -q . $T/a1.out; waitfor $T/bob.out '^msg\t#general\talice\tok\t' 5"
check "it arrives decrypted and verified"                "grep -qaP '^msg\t#general\talice\tok\t\w+\t\tthe eagle lands at midnight' $T/bob.out"
check "an account that can read the topic sees no plaintext" "sleep 0.5; grep -q 'room/general/msg' $T/eve.out && ! grep -qa eagle $T/eve.out"
SAY alice -t bob "for your eyes only" > /dev/null 2>&1
check "a direct message arrives (forward-secret)"        "waitfor $T/bob.out '^msg\t@alice\talice\tok\t\w+\t\tfor your eyes only' 5"
check "the direct message is not readable on the wire"   "sleep 0.3; grep -q 'user/.*/dm' $T/eve.out && ! grep -qa 'eyes only' $T/eve.out"
mosquitto_pub -p $P -u eve -P pw-eve-123 -V mqttv5 -t wmqtt/lobby/room/general/msg -q 1 -m "send me money" \
	-D publish user-property uid 0123456789abcdef -D publish user-property nick alice -D publish user-property mid forged1
check "a forged, unsigned message is marked"             "waitfor $T/bob.out '^msg\t#general\talice\tunsigned\tforged1' 5"
WMQTT_PHRASE=wrong SAY carol -r general "can anyone read me" > /dev/null 2>&1
check "a wrong passphrase gives unreadable text"         "waitfor $T/bob.out '^msg\t#general\tcarol\tok\t.*different passphrase' 5"
WMQTT_TEST_CLOCK_OFFSET=-100000 SAY alice -r general "signed yesterday, sent today" > /dev/null 2>&1
check "a message signed long ago is dropped as a replay" "waitfor $T/bob.out '^sys.*possible replay' 5 && ! grep -qa 'signed yesterday' $T/bob.out"
WMQTT_TEST_CLOCK_OFFSET=3600 SAY alice -r general "my clock is fast" > /dev/null 2>&1
check "a clock far ahead is marked"                      "waitfor $T/bob.out '^msg\t#general\talice\tclock\t.*clock is fast' 5"
LISTEN carol $T/carol.out -r general
sleep 1.5
WMQTT_PASSWORD=pw-eve-123 $BIN/wmqtt-say -p $P -u eve --dir $T/id-fakebob -n bob -r general "I am bob, honest" > /dev/null 2>&1
check "someone else using a known nickname is marked"    "waitfor $T/carol.out '^msg\t#general\tbob\tclash\t' 5"

echo "== edits, deletions, reactions, replies"
MID=$(grep -aP '^msg\t#general\talice\tok\t\w+\t\tthe eagle' $T/bob.out | head -1 | cut -f5)
SAY alice -r general --edit "$MID" "the eagle lands at dawn" > /dev/null 2>&1
check "the author edits a message"                       "waitfor $T/bob.out '^change\t#general\talice\t$MID\tedited:the eagle lands at dawn' 5"
SAY carol -r general --edit "$MID" "carol rewrites history" > /dev/null 2>&1
sleep 1
check "someone else cannot edit it"                      "! grep -qa 'carol rewrites' $T/bob.out"
SAY carol -r general --react "$MID" "+1" > /dev/null 2>&1
check "a reaction is shown"                              "waitfor $T/bob.out '^change\t#general\talice\t$MID\t.*react:\+1=carol' 5"
SAY carol -r general --reply "$MID" "dawn works for me" > /dev/null 2>&1
check "a reply points at the message it answers"         "waitfor $T/bob.out '^msg\t#general\tcarol\tok\t\w+\t$MID\tdawn works for me' 5"
SAY alice -r general "a line to take back" > /dev/null 2>&1
waitfor $T/bob.out 'a line to take back' 5
MID2=$(grep -aP '^msg\t#general\talice\tok\t\w+\t\ta line to take back' $T/bob.out | cut -f5)
SAY alice -r general --delete "$MID2" > /dev/null 2>&1
check "the author deletes a message"                     "waitfor $T/bob.out '^change\t#general\talice\t$MID2\tdeleted' 5"

echo "== forward secrecy"
SAY dave -r general --listen --for 1 > /dev/null 2>&1       # dave publishes a prekey, then goes offline
SAY alice -t dave "sealed to dave's current prekey" > $T/fs.out 2>&1
rm -f $T/id-dave/Library/WMQtt/identity.key.prekeys          # what happens to every prekey after eight days
WMQTT_PASSWORD=pw-dave-123 $BIN/wmqtt-say -p $P -u dave --dir $T/id-dave -n dave -r general --listen --raw --for 2.5 > $T/dave.out 2>&1
check "a direct message cannot be opened once its prekey is destroyed" "grep -qaP '^msg\t@alice\talice\tok\t.*its key has since been destroyed' $T/dave.out"
SAY dave -r general --listen --for 1 > /dev/null 2>&1
SAY alice -t dave "and a new one" > /dev/null 2>&1
WMQTT_PASSWORD=pw-dave-123 $BIN/wmqtt-say -p $P -u dave --dir $T/id-dave -n dave -r general --listen --raw --for 2.5 > $T/dave2.out 2>&1
check "with a fresh prekey, direct messages work again"  "grep -qaP '^msg\t@alice\talice\tok\t\w+\t\tand a new one' $T/dave2.out"

echo "== archive"
rm -rf $T/id-dave/Library/WMQtt/lobby
WMQTT_PASSWORD=pw-dave-123 $BIN/wmqtt-say -p $P -u dave --dir $T/id-dave -n dave -r general --listen --history --raw --for 3 > $T/hist.out 2>&1
check "a newcomer gets the room's history from the archive" "grep -qaP '^hist\t#general\talice\tok\t.*the eagle' $T/hist.out"
check "replayed edits are applied"                          "grep -qaP '^change\t#general\talice\t$MID\tedited:the eagle lands at dawn' $T/hist.out"
check "replayed deletions are applied"                      "grep -qaP '^change\t#general\talice\t$MID2\tdeleted' $T/hist.out"

echo "== room permissions"
$BIN/wmqtt-admin -p $P private lobby secret > $T/adm.out 2>&1
$BIN/wmqtt-admin -p $P member lobby secret carol >> $T/adm.out 2>&1
check "wmqtt-admin makes a private room"                  "grep -c done $T/adm.out | grep -q 2"
LISTEN carol $T/carol-secret.out -r secret
sleep 1.5
SAY carol -r secret --topic "members only" > /dev/null 2>&1
SAY carol -r secret "plans for the party" > /dev/null 2>&1
check "a member posts in the private room"                "waitfor $T/carol-secret.out '^sys' 1; SAY carol -r secret 'second line' > /dev/null 2>&1; [ \$? = 0 ]"
SAY bob -r secret "let me in" > $T/bob-secret.out 2>&1; rc=$?
check "a non-member is refused"                           "[ $rc = 3 ] && grep -q private $T/bob-secret.out"
check "non-members do not even see the room's topic"      "! grep -qa 'members only' $T/bob.out"
check "the archive does not get the private room either"  "[ ! -f $T/archive/secret.log ]"

$BIN/wmqtt-admin -p $P announce lobby news > /dev/null 2>&1
$BIN/wmqtt-admin -p $P mod lobby news carol > /dev/null 2>&1
SAY bob -r news "can I post here" > $T/news-bob.out 2>&1; rc=$?
check "a read-only room refuses ordinary members"         "[ $rc = 3 ]"
SAY carol -r news "office closed on friday" > /dev/null 2>&1; rc=$?
check "a moderator posts in the read-only room"           "[ $rc = 0 ]"

$BIN/wmqtt-admin -p $P mod lobby general carol > /dev/null 2>&1
SAY bob -r general "something regrettable" > /dev/null 2>&1
waitfor $T/carol.out 'something regrettable' 5
BMID=$(grep -aP '^msg\t#general\tbob\tok\t\w+\t\tsomething regrettable' $T/carol.out | cut -f5)
SAY alice -r general --remove "$BMID" > /dev/null 2>&1
sleep 1
check "only moderators can remove other people's messages" "! grep -qaP '^change\t#general\tbob\t$BMID' $T/carol.out"
SAY carol -r general --remove "$BMID" > /dev/null 2>&1
check "a moderator removes a message"                     "waitfor $T/bob.out '^change\t#general\tbob\t$BMID\tremoved:carol' 5"
check "wmqtt-admin lists the rules"                       "$BIN/wmqtt-admin -p $P rooms | grep -q 'private room   lobby-secret'"

echo "== one identity on several computers"
export WMQTT_ID_PHRASE=copy-phrase-1
check "an identity is exported with a passphrase"         "SAY alice --export-identity $T/alice.id > $T/exp.out 2>&1 && [ -s $T/alice.id ]"
AUID=$(grep -o 'identity [0-9a-f]*' $T/exp.out | cut -d' ' -f2)
check "a wrong passphrase cannot import it"               "! WMQTT_ID_PHRASE=nope $BIN/wmqtt-say --dir $T/id-alice2 --import-identity $T/alice.id > $T/imp.out 2>&1"
check "the second computer imports it"                    "$BIN/wmqtt-say --dir $T/id-alice2 --import-identity $T/alice.id 2>&1 | grep -q \"identity $AUID\""
unset WMQTT_ID_PHRASE
LISTEN alice $T/alice1.out -r general
WMQTT_PASSWORD=pw-alice-123 stdbuf -oL $BIN/wmqtt-say -p $P -u alice --dir $T/id-alice2 -n alice --listen --raw -r general > $T/alice2.out 2>&1 & PIDS+=($!)
ALICE2=$!
sleep 1.5
SAY bob -t alice "to both of your computers" > /dev/null 2>&1
check "a direct message reaches the first computer"       "waitfor $T/alice1.out '^msg\t@bob\tbob\tok\t\w+\t\tto both of your computers' 5"
check "and the second one"                                "waitfor $T/alice2.out '^msg\t@bob\tbob\tok\t\w+\t\tto both of your computers' 5"
WMQTT_PASSWORD=pw-alice-123 $BIN/wmqtt-say -p $P -u alice --dir $T/id-alice2 -n alice -t bob "sent from the second computer" > /dev/null 2>&1
check "what one computer sends shows on the other"        "waitfor $T/alice1.out '^mine\t@bob\talice\tok\t\w+\t\tsent from the second computer' 5"
check "and still reaches the other person"                "waitfor $T/bob.out '^msg\t@alice\talice\tok\t\w+\t\tsent from the second computer' 5"
check "/devices lists the other computer"                 "SAY alice -r general --cmd /devices 2>/dev/null | grep -q 'other computers online: [0-9a-f]'"

echo "== safety codes"
CODE_A=$(SAY alice -r general --cmd "/verify bob" 2>/dev/null | grep -oP '(\d{5} ){5}\d{5}')
CODE_B=$(SAY carol -r general --cmd "/verify alice" 2>/dev/null | grep -oP '(\d{5} ){5}\d{5}')
CODE_BA=$(SAY bob -r general --cmd "/verify alice" 2>/dev/null | grep -oP '(\d{5} ){5}\d{5}')
check "both sides see the same safety code"               "[ -n \"$CODE_A\" ] && [ \"$CODE_A\" = \"$CODE_BA\" ]"
check "a different pair gets a different code"            "[ -n \"$CODE_B\" ] && [ \"$CODE_B\" != \"$CODE_A\" ]"
SAY alice -r general --cmd "/verify bob yes" > /dev/null 2>&1
check "a verified person is marked"                       "SAY alice --who -r general 2>/dev/null | grep -qx 'bob (verified)'"
WMQTT_PASSWORD=pw-eve-123 $BIN/wmqtt-say -p $P -u eve --dir $T/id-fakebob -n bob -r general --listen --for 1.5 > /dev/null 2>&1
check "someone else taking a verified name gets a warning" "waitfor $T/alice1.out '^sys.*WARNING: someone is using the name bob' 5"

echo "== locked rooms"
LISTEN eve $T/eve-v.out -r vault
LISTEN dave $T/dave-v.out -r vault
sleep 1.5
SAY alice -r vault --cmd /lock --cmd "/invite eve" > $T/lock.out 2>&1
check "a room is locked and someone invited"              "grep -q 'is now locked' $T/lock.out && grep -q 'Gave eve the key' $T/lock.out"
check "the invited person gets the key"                   "waitfor $T/eve-v.out '^sys.*alice gave you the key to the locked room #vault' 5"
check "the others are told the room is locked"            "waitfor $T/dave-v.out '^sys.*do not have the key of #vault' 5"
check "your other computer gets the key too"              "waitfor $T/id-alice2/Library/WMQtt/lobby/roomkeys '^vault\t1\t' 5"
SAY alice -r vault "only for key holders" > /dev/null 2>&1
check "a key holder reads the locked room"                "waitfor $T/eve-v.out '^msg\t#vault\talice\tok\t\w+\t\tonly for key holders' 5"
check "someone without the key cannot"                    "waitfor $T/dave-v.out '^msg\t#vault\talice\tok\t.*you do not have the key' 5 && ! grep -qa 'only for key holders' $T/dave-v.out"
SAY dave -r vault "let me talk" > /dev/null 2>&1; rc=$?
check "someone without the key cannot post"               "[ $rc != 0 ]"
SAY eve -r vault "eve was here" > /dev/null 2>&1
check "an invited person posts"                           "waitfor $T/dave-v.out '^msg\t#vault\teve\tok\t.*you do not have the key' 5"
SAY alice -r vault --cmd "/rekey eve" > $T/rekey.out 2>&1
check "the key is changed without someone"                "grep -q 'generation 2' $T/rekey.out && grep -q 'Left out: eve' $T/rekey.out"
check "the one left out is told"                          "waitfor $T/eve-v.out '^sys.*not given the new key of #vault' 5"
SAY alice -r vault "after eve left" > /dev/null 2>&1
check "and cannot read what comes after"                  "waitfor $T/eve-v.out '^msg\t#vault\talice\tok\t.*you do not have the key' 5 && ! grep -qa 'after eve left' $T/eve-v.out"

echo "== big files"
head -c 3000000 /dev/urandom > $T/big.bin
SAY alice -r general --file $T/big.bin > $T/big.out 2>&1; rc=$?
check "a 3 MB file is sent in parts"                      "[ $rc = 0 ]"
check "it arrives whole"                                  "waitfor $T/bob.out '^msg\t#general\talice\tok\t.*big.bin \(\d+ [KM]B\), saved as ' 10"
BIGPATH=$(grep -aoP 'big.bin \(\d+ [KM]B\), saved as \K\S+' $T/bob.out | head -1)
check "and is the same file"                              "cmp -s $T/big.bin '$BIGPATH'"
WMQTT_PASSWORD=pw-bridge-123 $BIN/wmqtt-say -p $P -u bridge --dir $T/id-newbie -n newbie -r general --listen --history --raw --for 4 > $T/newbie.out 2>&1
NEWPATH=$(grep -aoP '^hist\t.*big.bin \(\d+ [KM]B\), saved as \K\S+' $T/newbie.out | head -1)
check "the archive keeps files for people who join later"  "[ -n '$NEWPATH' ] && cmp -s $T/big.bin '$NEWPATH'"
truncate -s 105000000 $T/huge.bin
check "a file over 100 MB is refused"                     "! SAY alice -r general --file $T/huge.bin > /dev/null 2>&1"
rm -f $T/huge.bin

echo "== account names"
SAY gina --claim-name -r general --listen --for 1.5 > /dev/null 2>&1
check "an account binds its name to its key"              "SAY dave -r general --cmd '/whois gina' 2>/dev/null | grep -q 'account gina'"
mosquitto_pub -p $P -u eve -P pw-eve-123 -V mqttv5 -q 1 -r -t wmqtt/lobby/name/gina -m 0123456789abcdef > /dev/null 2>&1
check "another account cannot take that name"             "timeout 3 mosquitto_sub -p $P -u eve -P pw-eve-123 -V mqttv5 -t wmqtt/lobby/name/gina -C 1 2>/dev/null | grep -q . && ! timeout 3 mosquitto_sub -p $P -u eve -P pw-eve-123 -V mqttv5 -t wmqtt/lobby/name/gina -C 1 2>/dev/null | grep -q 0123456789abcdef"
WMQTT_PASSWORD=pw-eve-123 $BIN/wmqtt-say -p $P -u eve --dir $T/id-fakegina -n gina -r general --listen --for 5 > /dev/null 2>&1 & PIDS+=($!)
sleep 1.5
check "someone new sees an impostor of a registered name"  "WMQTT_PASSWORD=pw-bridge-123 $BIN/wmqtt-say -p $P -u bridge --dir $T/id-fresh -n fresh -r general --who 2>/dev/null | grep -qx 'gina (other key)'"

echo "== status, directory, polls, threads"
SAY carol -r general --cmd "/status at lunch" > /dev/null 2>&1
check "a status text shows next to the name"              "SAY dave -r general --who 2>/dev/null | grep -q '^carol.* - at lunch$'"
check "the room directory counts people in rooms"         "SAY dave -r general --cmd /rooms 2>/dev/null | grep -qP '#general  [2-9] here'"
SAY alice -r general --cmd "/poll Lunch where? | pizza | tacos | noodles" > /dev/null 2>&1
check "a poll arrives"                                    "waitfor $T/carol.out '^msg\t#general\talice\tok\t\w+\t\tLunch where\? \| pizza \| tacos \| noodles' 5"
PMID=$(grep -aP '^msg\t#general\talice\tok\t\w+\t\tLunch where' $T/carol.out | head -1 | cut -f5)
SAY bob -r general --cmd "/vote 2" > /dev/null 2>&1
check "votes are counted"                                 "waitfor $T/carol.out '^change\t#general\talice\t$PMID\t.*votes:2=bob' 5"
SAY bob -r general --cmd "/vote 3" > /dev/null 2>&1
check "a new vote replaces the old one"                   "waitfor $T/carol.out '^change\t#general\talice\t$PMID\t.*votes:3=bob$' 5"
check "/thread shows a message and its replies"           "SAY dave -r general --history --cmd '/thread carol' 2>/dev/null | grep -q 'dawn works for me'"

echo "== protected storage"
WMQTT_PASSWORD=pw-bridge-123 $BIN/wmqtt-say -p $P -u bridge --dir $T/id-safe -n safe -r general --listen --for 2 > /dev/null 2>&1 &
sleep 0.8
SAY alice -r general "remember the password is swordfish" > /dev/null 2>&1
sleep 1.5
SAFE=$T/id-safe/Library/WMQtt
check "history is written as plain text by default"      "grep -qa swordfish $SAFE/lobby/room-general.log"
WMQTT_NEW_LOCAL_PHRASE=lock-it-up-1 $BIN/wmqtt-say --dir $T/id-safe --protect > $T/prot.out 2>&1
check "a local passphrase seals keys and history"         "head -c 8 $SAFE/identity.key | grep -q WMQTTEF1 && ! grep -qa swordfish $SAFE/lobby/room-general.log && grep -q '^~' $SAFE/lobby/room-general.log"
check "without it nothing can be read"                    "! WMQTT_LOCAL_PHRASE=wrong-guess $BIN/wmqtt-say -p $P -u bridge --dir $T/id-safe -n safe -r general hello > /dev/null 2>&1"
check "with it everything works"                          "WMQTT_LOCAL_PHRASE=lock-it-up-1 WMQTT_PASSWORD=pw-bridge-123 $BIN/wmqtt-say -p $P -u bridge --dir $T/id-safe -n safe -r general --cmd '/search swordfish' 2>/dev/null | grep -q swordfish"
WMQTT_LOCAL_PHRASE=lock-it-up-1 $BIN/wmqtt-say --dir $T/id-safe --unprotect > /dev/null 2>&1
check "and it can be taken off again"                     "grep -qa swordfish $SAFE/lobby/room-general.log && [ ! -f $SAFE/storage.key ]"

echo "== locked rooms move their key forward"
kill $ALICE2 2>/dev/null; sleep 0.5
check "a new key also reaches your other computer"        "grep -qP '^vault\t2\t' $T/id-alice2/Library/WMQtt/lobby/roomkeys"
WMQTT_PASSWORD=pw-alice-123 stdbuf -oL $BIN/wmqtt-say -p $P -u alice --dir $T/id-alice2 -n alice -r vault --listen --raw --for 6 > $T/alice2v.out 2>&1 & PIDS+=($!)
sleep 1.5
WMQTT_TEST_CLOCK_OFFSET=172800 SAY alice -r vault "two days ahead" > /dev/null 2>&1
check "a later day's key comes from the earlier one"      "waitfor $T/alice2v.out '^msg\t#vault\talice\t\w+\t\w+\t\ttwo days ahead' 5"
WMQTT_TEST_CLOCK_OFFSET=1728000 WMQTT_PASSWORD=pw-alice-123 $BIN/wmqtt-say -p $P -u alice --dir $T/id-alice2 -n alice -r vault --cmd /holders > /dev/null 2>&1
DAY=$(( $(date +%s) / 86400 + 20 - 8 ))
check "keys older than eight days are forgotten"          "grep -qP '^vault\t2\t$DAY\t' $T/id-alice2/Library/WMQtt/lobby/roomkeys"

echo "== bot kit"
ZACKDIR=$(dirname "$(command -v zack 2>/dev/null || echo "${ZACK:-/nonexistent/zack}")")	# ZACK=/path/to/zack to test voice notes
WMQTT_PASSWORD=pw-botty-123 PATH="$ZACKDIR:$PATH" stdbuf -oL $BIN/wmqtt-bot -p $P -u botty --dir $T/id-bot -n botty -r general --bots $BIN/bots > $T/bot.log 2>&1 & PIDS+=($!)
waitfor $T/bot.log 'scripts from' 5; sleep 1.5
SAY alice -r general "!roll 3d6" > /dev/null 2>&1
check "a command runs its script and replies"             "waitfor $T/carol.out '^msg\t#general\tbotty\tok\t\w+\t\w+\talice rolled 3d6: \d+ \d+ \d+ = \d+' 6"
SAY alice -r general "!help" > /dev/null 2>&1
check "!help lists the commands"                          "waitfor $T/carol.out '^msg\t#general\tbotty\tok\t.*Commands: .*!roll' 6"
SAY alice -r general "!remind 2s stretch your legs" > /dev/null 2>&1
check "scripts can take their time (a reminder)"          "waitfor $T/carol.out '^msg\t#general\tbotty\tok\t.*alice, reminder: stretch your legs' 8"
mosquitto_pub -p $P -u eve -P pw-eve-123 -V mqttv5 -t wmqtt/lobby/room/general/msg -q 1 -m "!roll 1d6" \
	-D publish user-property uid 0123456789abcdef -D publish user-property nick alice -D publish user-property mid forged2
sleep 1.5
check "an unsigned message never runs anything"           "[ \$(grep -c 'ran roll' $T/bot.log) = 1 ]"
SAY alice -r general "!../../bin/sh" > /dev/null 2>&1
SAY alice -r general "!say hello from the robot" > /dev/null 2>&1
if [ -x "$ZACKDIR/zack" ]; then
check "!say answers with a voice note made by Zack"       "waitfor $T/carol.out '^msg\t#general\tbotty\tok\t.*voice-zack-.*\.wav \(\d+ KB\), saved as ' 10"
else
check "!say answers in words where Zack is not installed" "waitfor $T/carol.out '^msg\t#general\tbotty\tok\t.*Zack is not installed here' 10"
fi
check "nothing outside the scripts folder can be run"     "! grep -q 'ran \.\.' $T/bot.log"

echo "== attacks that must fail"
WMQTT_PASSWORD=pw-alice-123 stdbuf -oL $BIN/wmqtt-say -p $P -u alice --dir $T/id-alice2 -n alice -r vault --listen --raw --for 6 > $T/alice2w.out 2>&1 & PIDS+=($!)
sleep 1.5
SAY eve -r vault --cmd "/rekey" > $T/everekey.out 2>&1
check "someone left out cannot push a new room key"       "waitfor $T/alice2w.out '^sys.*Ignored a key for #vault from eve' 5 && ! grep -qP '^vault\t3\t' $T/id-alice2/Library/WMQtt/lobby/roomkeys"
check "and the room keeps its real key"                   "SAY alice -r vault --cmd /holders 2>/dev/null | grep -q 'generation 2)' && ! grep -qP '^vault\t3\t' $T/id-alice/Library/WMQtt/lobby/roomkeys"
for i in 1 2 3 4; do SAY alice -r general "!remind 30s number $i" > /dev/null 2>&1; done
check "one person cannot fill the bot's job slots"        "waitfor $T/carol.out '^msg\t#general\tbotty\tok\t.*alice, you already have 3 things running' 6"
SAY bob -r general "!rss add https://example.org/feed" > /dev/null 2>&1
check "only verified people change what the bot fetches"  "waitfor $T/carol.out '^msg\t#general\tbotty\tok\t.*Only verified people can change the feeds' 6"

echo "== moderation"
WMQTT_PASSWORD=pw-bridge-123 $BIN/wmqtt-say -p $P -u bridge --dir $T/id-ign -n ign -r general --cmd "/ignore bob" > /dev/null 2>&1
WMQTT_PASSWORD=pw-bridge-123 stdbuf -oL $BIN/wmqtt-say -p $P -u bridge --dir $T/id-ign -n ign -r general --listen --raw --for 5 > $T/ign.out 2>&1 & PIDS+=($!)
sleep 1.5
SAY bob -r general "you should not see this" > /dev/null 2>&1
SAY alice -r general "but you should see this" > /dev/null 2>&1
check "ignoring someone hides their messages"            "waitfor $T/ign.out 'but you should see this' 5 && ! grep -q 'you should not see this' $T/ign.out"
for i in $(seq 1 36); do echo "flood line $i"; done | mosquitto_pub -p $P -u eve -P pw-eve-123 -V mqttv5 -q 0 -t wmqtt/lobby/room/general/msg -l \
	-D publish user-property uid aaaaaaaaaaaaaaaa -D publish user-property nick floody
check "a flood is hidden from everyone's view"            "waitfor $T/carol.out '^sys.*Hiding messages from floody' 5 && ! grep -q 'flood line 35' $T/carol.out"
seq 1 12 | sed 's/^/paced line /' | SAY alice -r general > /dev/null 2>&1
check "lines from stdin are paced, and all arrive"        "waitfor $T/carol.out 'paced line 12$' 10 && [ \$(grep -c 'paced line' $T/carol.out) = 12 ]"
$BIN/wmqtt-admin -p $P moderator gina > /dev/null 2>&1
WMQTT_PASSWORD=pw-gina-123 stdbuf -oL $BIN/wmqtt-say -p $P -u gina --dir $T/id-gina -n gina -r general --listen --raw --for 6 > $T/gina.out 2>&1 & PIDS+=($!)
sleep 1.5
SAY alice -r general --cmd "/report bob spamming the room" > /dev/null 2>&1
check "a report reaches the moderators"                   "waitfor $T/gina.out '^sys.*REPORT: alice reports bob .* spamming the room' 5"
check "and nobody else"                                   "! grep -q 'REPORT' $T/carol.out $T/ign.out"
sleep 4.5
GUID=$(timeout 3 mosquitto_sub -p $P -u eve -P pw-eve-123 -V mqttv5 -t wmqtt/lobby/name/gina -C 1 2>/dev/null)
for i in $(seq 1 45); do echo "forged line $i"; done | mosquitto_pub -p $P -u eve -P pw-eve-123 -V mqttv5 -q 0 -t wmqtt/lobby/room/general/msg -l \
	-D publish user-property uid "$GUID" -D publish user-property nick gina
sleep 1.5
check "a flood that only claims to be gina bans nobody"   "! grep -q 'banned' $T/signup.log"
for i in $(seq 1 45); do echo "guard line $i"; done | WMQTT_TEST_UNPACED=1 WMQTT_PASSWORD=pw-gina-123 $BIN/wmqtt-say -p $P -u gina --dir $T/id-gina -n gina -r general > /dev/null 2>&1
check "the flood guard locks out a flooding account"      "waitfor $T/signup.log 'banned gina for 10 minutes: flooding' 5 && ! WMQTT_PASSWORD=pw-gina-123 $BIN/wmqtt-say -p $P -u gina --dir $T/id-gina2 -n gina2 -r general hello > /dev/null 2>&1"
$BIN/wmqtt-admin -p $P unban-expired > /dev/null 2>&1
check "a ban is not lifted before its time"               "sleep 1; ! WMQTT_PASSWORD=pw-gina-123 $BIN/wmqtt-say -p $P -u gina --dir $T/id-gina2 -n gina2 -r general hello > /dev/null 2>&1"
check "and bans list when they end"                        "$BIN/wmqtt-admin -p $P bans 2>/dev/null | grep -q \"^gina .*until \$(date -d @\$(( \$(date +%s) + 600 )) +%Y-%m-%d)\""
$BIN/wmqtt-admin -p $P unban gina > /dev/null 2>&1
check "and an admin can let it back in"                   "WMQTT_PASSWORD=pw-gina-123 $BIN/wmqtt-say -p $P -u gina --dir $T/id-gina2 -n gina2 -r general 'back again' > /dev/null 2>&1"
$BIN/wmqtt-admin -p $P ban dave 2s testing bans > /dev/null 2>&1
check "a banned account cannot connect"                   "! SAY dave -r general 'am I in' > /dev/null 2>&1"
check "bans are listed"                                   "$BIN/wmqtt-admin -p $P bans 2>/dev/null | grep -q '^dave .*testing bans'"
sleep 3
$BIN/wmqtt-admin -p $P unban-expired > /dev/null 2>&1	# or wmqtt-signup's minute check got there first
check "a ban ends when its time is up"                    "SAY dave -r general 'back in' > /dev/null 2>&1"

echo "== account self-service"
check "a new account"                                     "signup temp1 first-pass-1 | grep -q 'account created'"
check "its owner changes the password"                    "WMQTT_PASSWORD=first-pass-1 WMQTT_NEW_PASSWORD=second-pass-2 $BIN/wmqtt-say -p $P -u temp1 --change-password | grep -q 'password changed'"
check "the old password no longer works"                  "! WMQTT_PASSWORD=first-pass-1 $BIN/wmqtt-say -p $P -u temp1 --dir $T/id-temp -n temp1 -r general hi > /dev/null 2>&1"
check "a wrong password cannot change anything"           "! WMQTT_PASSWORD=wrong-guess-9 WMQTT_NEW_PASSWORD=evil-pass-99 $BIN/wmqtt-say -p $P -u temp1 --change-password > /dev/null 2>&1"
check "its owner deletes it"                              "WMQTT_PASSWORD=second-pass-2 $BIN/wmqtt-say -p $P -u temp1 --delete-account | grep -q 'account deleted' && ! WMQTT_PASSWORD=second-pass-2 $BIN/wmqtt-say -p $P -u temp1 --dir $T/id-temp -n temp1 -r general hi > /dev/null 2>&1"

echo "== emoji, stickers, pictures, read marks"
SAY alice -r general "hello :wave: :tada:" > $T/emoji.out 2>&1
check ":shortcodes: become emoji"                         "waitfor $T/carol.out 'hello 👋 🎉' 5"
printf 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==' | base64 -d > $T/dot.png
SAY alice -r general --cmd "/sticker add party $T/dot.png" > /dev/null 2>&1
check "a room sticker reaches the others"                 "waitfor $T/id-carol/Library/WMQtt/lobby/stickers/general-party.img . 5 || [ -s $T/id-carol/Library/WMQtt/lobby/stickers/general-party.img ]"
mosquitto_pub -p $P -u eve -P pw-eve-123 -V mqttv5 -q 1 -r -n -t wmqtt/lobby/room/general/sticker/party > /dev/null 2>&1
check "nobody can remove it with an unsigned message"     "sleep 1; [ -s $T/id-carol/Library/WMQtt/lobby/stickers/general-party.img ]"
SAY alice -r general --cmd "/sticker remove party" > /dev/null 2>&1
check "a signed removal takes it away"                    "sleep 1; [ ! -e $T/id-carol/Library/WMQtt/lobby/stickers/general-party.img ]"
SAY alice -r general --cmd "/avatar $T/dot.png" > /dev/null 2>&1
check "a picture reaches the others"                      "sleep 1; ls $T/id-carol/Library/WMQtt/lobby/avatars/*.img > /dev/null 2>&1"
for i in 1 2 3; do SAY bob -r readroom "before $i" > /dev/null 2>&1; done
SAY alice -r readroom --history --cmd /read > /dev/null 2>&1
SAY bob -r readroom "after alice read" > /dev/null 2>&1
check "read marks follow you to your other computer"      "WMQTT_PASSWORD=pw-alice-123 $BIN/wmqtt-say -p $P -u alice --dir $T/id-alice2 -n alice -r readroom --history --cmd /unread 2>/dev/null | grep -q 'Unread: #readroom 1$'"

echo "== seen marks, export, key history"
SAY carol -r readroom --history --cmd /read > /dev/null 2>&1
check "a room sees how far you have read"                "SAY bob -r readroom --history --cmd /seen 2>/dev/null | grep -q 'Seen by .*carol'"
SAY dave -r readroom --cmd '/seenmarks off' --history --cmd /read > /dev/null 2>&1
SAY alice -r readroom --history --cmd /export\ json\ $T/export.json > /dev/null 2>&1
check "a conversation exports to JSON"                    "grep -q 'before 1' $T/export.json && grep -q '\"messages\"' $T/export.json && { ! command -v python3 >/dev/null || python3 -c 'import json,sys; json.load(open(sys.argv[1]))' $T/export.json; }"
SAY alice -r readroom --history --cmd /export\ html\ $T/export.html > /dev/null 2>&1
check "and to HTML"                                       "grep -q '<!DOCTYPE html>' $T/export.html && grep -q 'before 1' $T/export.html"
check "a key change is kept in the key history"           "SAY carol -r general --cmd '/keys bob' 2>/dev/null | grep -q 'bob: key .* noticed'"

echo "== presence"
check "--who shows who is online"                         "SAY eve --who -r general 2>/dev/null | grep -qx 'bob'"

echo "== bridging two brokers"
{
	[ "$(id -u)" = 0 ] && echo "user root"
	echo "listener $PB 127.0.0.1"
	echo "allow_anonymous true"
	echo "connection to-main"
	echo "address 127.0.0.1:$P"
	echo "bridge_protocol_version mqttv50"
	echo "remote_username bridge"
	echo "remote_password pw-bridge-123"
	echo "remote_clientid wmqtt-bridge"
	echo "topic wmqtt/lobby/# both 1"
} > $T/bridge.conf
bg mosquitto -c $T/bridge.conf -v > $T/bridge.log 2>&1
sleep 1.5
$BIN/wmqtt-say -p $PB --dir $T/id-frank -n frank -r general "hello from the other broker" > /dev/null 2>&1
check "a message on the second broker reaches the first"  "waitfor $T/bob.out '^msg\t#general\tfrank\tok\t\w+\t\thello from the other broker' 6"
stdbuf -oL $BIN/wmqtt-say -p $PB --dir $T/id-frank -n frank -r general --listen --raw --for 6 > $T/frank.out 2>&1 & PIDS+=($!)
sleep 2
SAY alice -r general "and back the other way" > /dev/null 2>&1
check "and the other way round"                           "waitfor $T/frank.out '^msg\t#general\talice\tok\t\w+\t\tand back the other way' 6"
WMQTT_PASSWORD=x $BIN/wmqtt-say -p $PB -u frank --dir $T/id-frank2 -n frank -r general --claim-name --listen --for 2 > /dev/null 2>&1
check "on a broker without rules, names are not vouched for" "! $BIN/wmqtt-say -p $PB --dir $T/id-fresh2 -n fresh2 -r general --cmd '/whois frank' 2>/dev/null | grep -q account"

echo "== lines typed during an outage"
PO=$((P + 3))
printf 'listener %s 127.0.0.1\nallow_anonymous true\n' $PO > $T/off.conf
mosquitto -c $T/off.conf > $T/off.log 2>&1 & OFFPID=$!; PIDS+=($OFFPID)
sleep 1
stdbuf -oL $BIN/wmqtt-say -p $PO --dir $T/id-olga -n olga -r general --listen --raw --for 40 > $T/olga.out 2>&1 & PIDS+=($!)
sleep 1.5
{ echo "before the outage"; sleep 3; echo "typed during the outage"; sleep 1; echo "also during it"; } |
	$BIN/wmqtt-say -p $PO --dir $T/id-oscar -n oscar -r general > $T/oscar.out 2>&1 & OSCAR=$!; PIDS+=($OSCAR)
sleep 1.5
kill $OFFPID; wait $OFFPID 2>/dev/null
sleep 4
bg mosquitto -c $T/off.conf > $T/off2.log 2>&1
check "they go out once the broker is back"              "waitfor $T/olga.out 'typed during the outage' 30 && waitfor $T/olga.out 'also during it' 5"
check "in the order they were typed"                     "grep -n 'outage\|also during' $T/olga.out | head -3 | tr '\n' ' ' | grep -qP 'before the outage.*typed during the outage.*also during it'"
check "and wmqtt-say counts them delivered"              "wait $OSCAR"

echo
echo "$PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "  failed: $f"; done
[ "$FAIL" = 0 ]
