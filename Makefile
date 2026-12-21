PREFIX ?= /usr/local
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wno-format-truncation
GUI_CFLAGS = $(shell pkg-config --cflags WINGs libmosquitto libcrypto)
GUI_LIBS = $(shell pkg-config --libs WINGs libmosquitto libcrypto) -lWMaker -lwraster -lX11

all: wmqtt wmqtt-archive wmqtt-signup

wmqtt: wmqtt.c
	$(CC) $(CFLAGS) $(GUI_CFLAGS) -o $@ $< $(GUI_LIBS)

# the services need no X11 and no crypto: build it alone on a server with
#   make wmqtt-archive wmqtt-signup
wmqtt-archive: wmqtt-archive.c
	$(CC) $(CFLAGS) $(shell pkg-config --cflags libmosquitto) -o $@ $< $(shell pkg-config --libs libmosquitto)

wmqtt-signup: wmqtt-signup.c
	$(CC) $(CFLAGS) $(shell pkg-config --cflags libmosquitto) -o $@ $< $(shell pkg-config --libs libmosquitto)

install: all
	install -Dm755 wmqtt $(DESTDIR)$(PREFIX)/bin/wmqtt
	install -Dm755 wmqtt-archive $(DESTDIR)$(PREFIX)/bin/wmqtt-archive
	install -Dm755 wmqtt-signup $(DESTDIR)$(PREFIX)/bin/wmqtt-signup
	install -Dm644 wmqtt.desktop $(DESTDIR)$(PREFIX)/share/applications/wmqtt.desktop
	install -Dm644 wmqtt.xpm $(DESTDIR)$(PREFIX)/share/pixmaps/wmqtt.xpm

clean:
	rm -f wmqtt wmqtt-archive wmqtt-signup

.PHONY: all install clean
