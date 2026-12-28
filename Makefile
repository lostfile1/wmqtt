PREFIX ?= /usr/local
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wno-format-truncation
MOSQ_CFLAGS = $(shell pkg-config --cflags libmosquitto)
MOSQ_LIBS = $(shell pkg-config --libs libmosquitto)
CORE_LIBS = $(MOSQ_LIBS) $(shell pkg-config --libs libcrypto)
GUI_CFLAGS = $(shell pkg-config --cflags WINGs) $(MOSQ_CFLAGS)
GUI_LIBS = $(shell pkg-config --libs WINGs) -lWMaker -lwraster -lX11
CURSES_LIBS = $(shell pkg-config --libs ncursesw 2>/dev/null || echo -lncursesw)

PROGRAMS = wmqtt wmqtt-term wmqtt-say wmqtt-archive wmqtt-signup wmqtt-admin

all: $(PROGRAMS)

wmqtt-core.o: wmqtt-core.c wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -c -o $@ wmqtt-core.c

# the Window Maker client
wmqtt: wmqtt.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(GUI_CFLAGS) -DSOUNDDIR='"$(PREFIX)/share/wmqtt/sounds"' -o $@ wmqtt.c wmqtt-core.o $(GUI_LIBS) $(CORE_LIBS)

# the terminal client and the command line tool need no X11:
#   make wmqtt-term wmqtt-say
wmqtt-term: wmqtt-term.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ wmqtt-term.c wmqtt-core.o $(CURSES_LIBS) $(CORE_LIBS)

wmqtt-say: wmqtt-say.c wmqtt-core.o wmqtt-core.h
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ wmqtt-say.c wmqtt-core.o $(CORE_LIBS)

# the services need only libmosquitto:
#   make wmqtt-archive wmqtt-signup wmqtt-admin
wmqtt-archive: wmqtt-archive.c
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ $< $(MOSQ_LIBS)

wmqtt-signup: wmqtt-signup.c
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ $< $(MOSQ_LIBS)

wmqtt-admin: wmqtt-admin.c
	$(CC) $(CFLAGS) $(MOSQ_CFLAGS) -o $@ $< $(MOSQ_LIBS)

test: all
	./tests/run.sh

install: all
	for p in $(PROGRAMS); do install -Dm755 $$p $(DESTDIR)$(PREFIX)/bin/$$p; done
	install -Dm644 wmqtt.desktop $(DESTDIR)$(PREFIX)/share/applications/wmqtt.desktop
	install -Dm644 wmqtt.xpm $(DESTDIR)$(PREFIX)/share/pixmaps/wmqtt.xpm
	for s in sounds/*.wav; do install -Dm644 $$s $(DESTDIR)$(PREFIX)/share/wmqtt/$$s; done

clean:
	rm -f $(PROGRAMS) *.o

.PHONY: all test install clean
