PREFIX ?= /usr/local
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wno-format-truncation
MOSQ_CFLAGS = $(shell pkg-config --cflags libmosquitto)
MOSQ_LIBS = $(shell pkg-config --libs libmosquitto)
CORE_LIBS = $(MOSQ_LIBS) $(shell pkg-config --libs libcrypto)
GUI_CFLAGS = $(shell pkg-config --cflags WINGs) $(MOSQ_CFLAGS)
GUI_LIBS = $(shell pkg-config --libs WINGs) -lWMaker -lwraster -lX11
CURSES_LIBS = $(shell pkg-config --libs ncursesw 2>/dev/null || echo -lncursesw)

PROGRAMS = wmqtt wmqtt-dock wmqtt-term wmqtt-say wmqtt-bot wmqtt-status wmqtt-archive wmqtt-signup wmqtt-admin

all: $(PROGRAMS)

wmqtt-core.o: wmqtt-core.c wmqtt-core.h wmqtt-version.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -c -o $@ wmqtt-core.c

wmqtt-media.o: wmqtt-media.c wmqtt-media.h
	$(CC) $(CFLAGS) -c -o $@ wmqtt-media.c

# the Window Maker client
wmqtt: wmqtt.c wmqtt-core.o wmqtt-media.o wmqtt-core.h wmqtt-media.h
	$(CC) $(CFLAGS) $(GUI_CFLAGS) -DSOUNDDIR='"$(PREFIX)/share/wmqtt/sounds"' -DLOCALEDIR='"$(PREFIX)/share/locale"' -o $@ wmqtt.c wmqtt-core.o wmqtt-media.o $(GUI_LIBS) $(CORE_LIBS)

# the terminal client and the command line tool need no X11:
#   make wmqtt-term wmqtt-say
wmqtt-term: wmqtt-term.c wmqtt-core.o wmqtt-media.o wmqtt-core.h wmqtt-media.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ wmqtt-term.c wmqtt-core.o wmqtt-media.o $(CURSES_LIBS) $(CORE_LIBS)

wmqtt-say: wmqtt-say.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ wmqtt-say.c wmqtt-core.o $(CORE_LIBS)

wmqtt-dock: wmqtt-dock.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ wmqtt-dock.c wmqtt-core.o -lX11 $(CORE_LIBS)

wmqtt-status: wmqtt-status.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ wmqtt-status.c wmqtt-core.o $(CORE_LIBS)

wmqtt-bot: wmqtt-bot.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -DBOTDIR='"$(PREFIX)/share/wmqtt/bots"' -o $@ wmqtt-bot.c wmqtt-core.o $(CORE_LIBS)

# the services need only libmosquitto:
#   make wmqtt-archive wmqtt-signup wmqtt-admin
wmqtt-archive: wmqtt-archive.c wmqtt-version.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ $< $(MOSQ_LIBS)

wmqtt-signup: wmqtt-signup.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ wmqtt-signup.c wmqtt-core.o $(CORE_LIBS)

wmqtt-admin: wmqtt-admin.c wmqtt-version.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ $< $(MOSQ_LIBS)

test: all check
	./tests/run.sh

tests/unit: tests/unit.c wmqtt-core.c wmqtt-core.h wmqtt-version.h
	$(CC) $(CFLAGS) -Wno-unused-function $(MOSQ_CFLAGS) -o $@ tests/unit.c $(CORE_LIBS)

check: tests/unit
	./tests/unit

LINGUAS = $(shell cat po/LINGUAS)
MANPAGES = $(wildcard man/*.1)

po/%.mo: po/%.po
	msgfmt -c -o $@ $<

translations: $(LINGUAS:%=po/%.mo)

po/wmqtt.pot: wmqtt.c
	xgettext -k_ -kfield:2 -kprefSwitch:1 -o $@ --from-code=UTF-8 --package-name=wmqtt --package-version=$(shell sed -n 's/.*WQ_VERSION "\(.*\)"/\1/p' wmqtt-version.h) wmqtt.c

update-po: po/wmqtt.pot
	for l in $(LINGUAS); do msgmerge -U po/$$l.po po/wmqtt.pot; done

install: all translations
	for p in $(PROGRAMS); do install -Dm755 $$p $(DESTDIR)$(PREFIX)/bin/$$p; done
	install -Dm644 wmqtt.desktop $(DESTDIR)$(PREFIX)/share/applications/wmqtt.desktop
	install -Dm644 wmqtt.xpm $(DESTDIR)$(PREFIX)/share/pixmaps/wmqtt.xpm
	for s in sounds/*.wav; do install -Dm644 $$s $(DESTDIR)$(PREFIX)/share/wmqtt/$$s; done
	for b in bots/*; do install -Dm755 $$b $(DESTDIR)$(PREFIX)/share/wmqtt/$$b; done
	for l in $(LINGUAS); do install -Dm644 po/$$l.mo $(DESTDIR)$(PREFIX)/share/locale/$$l/LC_MESSAGES/wmqtt.mo; done
	for m in $(MANPAGES); do install -Dm644 $$m $(DESTDIR)$(PREFIX)/share/man/man1/$${m#man/}; done
	install -Dm644 servers $(DESTDIR)$(PREFIX)/share/wmqtt/servers

# systemd units for the services (the Debian and Arch packages do this too)
SYSTEMDDIR ?= $(PREFIX)/lib/systemd/system
install-services: wmqtt-signup wmqtt-archive wmqtt-status
	for u in wmqtt-signup.service wmqtt-archive@.service wmqtt-status@.service wmqtt-backup.service; do \
		sed 's|@BINDIR@|$(PREFIX)/bin|g; s|@DATADIR@|$(PREFIX)/share|g' packaging/systemd/$$u.in > $$u.tmp && \
		install -Dm644 $$u.tmp $(DESTDIR)$(SYSTEMDDIR)/$$u && rm -f $$u.tmp; done
	install -Dm644 packaging/systemd/wmqtt-backup.timer $(DESTDIR)$(SYSTEMDDIR)/wmqtt-backup.timer
	for t in tools/wmqtt-letsencrypt.sh tools/wmqtt-backup.sh; do install -Dm755 $$t $(DESTDIR)$(PREFIX)/share/wmqtt/$$t; done
	install -Dm644 packaging/systemd/signup.env.example $(DESTDIR)$(PREFIX)/share/doc/wmqtt/signup.env.example
	install -Dm644 packaging/systemd/archive.env.example $(DESTDIR)$(PREFIX)/share/doc/wmqtt/archive.env.example

clean:
	rm -f $(PROGRAMS) *.o *.tmp po/*.mo tests/unit

.PHONY: all test check install install-services clean translations update-po
