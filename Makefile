
PIDGIN_TREE_TOP ?= ../pidgin-2.10.11
PIDGIN3_TREE_TOP ?= ../pidgin-main
LIBPURPLE_DIR ?= $(PIDGIN_TREE_TOP)/libpurple
WIN32_DEV_TOP ?= $(PIDGIN_TREE_TOP)/../win32-dev

WIN32_CC ?= $(WIN32_DEV_TOP)/mingw-4.7.2/bin/gcc

PKG_CONFIG ?= pkg-config
DIR_PERM = 0755
LIB_PERM = 0755
FILE_PERM = 0644
MAKENSIS ?= makensis
XGETTEXT ?= xgettext

CFLAGS	?= -O2 -g -pipe
LDFLAGS ?= 

# Do some nasty OS and purple version detection
ifeq ($(OS),Windows_NT)
  #only defined on 64-bit windows
  PROGFILES32 = ${ProgramFiles(x86)}
  ifndef PROGFILES32
    PROGFILES32 = $(PROGRAMFILES)
  endif
  TEAMS_TARGET = libteams.dll libteams-personal.dll
  TEAMS_DEST = "$(PROGFILES32)/Pidgin/plugins"
  TEAMS_ICONS_DEST = "$(PROGFILES32)/Pidgin/pixmaps/pidgin/protocols"
  MAKENSIS = "$(PROGFILES32)/NSIS/makensis.exe"
else

  UNAME_S := $(shell uname -s)

  #.. There are special flags we need for OSX
  ifeq ($(UNAME_S), Darwin)
    #
    #.. /opt/local/include and subdirs are included here to ensure this compiles
    #   for folks using Macports.  I believe Homebrew uses /usr/local/include
    #   so things should "just work".  You *must* make sure your packages are
    #   all up to date or you will most likely get compilation errors.
    #
    INCLUDES = -I/opt/local/include -lz $(OS)

    CC = gcc
  else
    INCLUDES = 
    CC ?= gcc
  endif

  ifeq ($(shell $(PKG_CONFIG) --exists purple-3 2>/dev/null && echo "true"),)
    ifeq ($(shell $(PKG_CONFIG) --exists purple 2>/dev/null && echo "true"),)
      TEAMS_TARGET = FAILNOPURPLE
      TEAMS_DEST =
	  TEAMS_ICONS_DEST =
    else
      TEAMS_TARGET = libteams.so libteams-personal.so
      TEAMS_DEST = $(DESTDIR)`$(PKG_CONFIG) --variable=plugindir purple`
	  TEAMS_ICONS_DEST = $(DESTDIR)`$(PKG_CONFIG) --variable=datadir purple`/pixmaps/pidgin/protocols
    endif
  else
    TEAMS_TARGET = libteams3.so
    TEAMS_DEST = $(DESTDIR)`$(PKG_CONFIG) --variable=plugindir purple-3`
	TEAMS_ICONS_DEST = $(DESTDIR)`$(PKG_CONFIG) --variable=datadir purple-3`/pixmaps/pidgin/protocols
  endif
endif

WIN32_CFLAGS = -I$(WIN32_DEV_TOP)/glib-2.28.8/include -I$(WIN32_DEV_TOP)/glib-2.28.8/include/glib-2.0 -I$(WIN32_DEV_TOP)/glib-2.28.8/lib/glib-2.0/include -I$(WIN32_DEV_TOP)/json-glib-0.14/include/json-glib-1.0 -DENABLE_NLS -DPACKAGE_VERSION='"$(PLUGIN_VERSION)"' -Wall -Wextra -Werror -Wno-deprecated-declarations -Wno-unused-parameter -fno-strict-aliasing -Wformat -Wno-sign-compare
WIN32_LDFLAGS = -L$(WIN32_DEV_TOP)/glib-2.28.8/lib -L$(WIN32_DEV_TOP)/json-glib-0.14/lib -lpurple -lintl -lglib-2.0 -lgobject-2.0 -ljson-glib-1.0 -g -ggdb -static-libgcc -lz
WIN32_PIDGIN2_CFLAGS = -I$(PIDGIN_TREE_TOP)/libpurple -I$(PIDGIN_TREE_TOP) $(WIN32_CFLAGS)
WIN32_PIDGIN3_CFLAGS = -I$(PIDGIN3_TREE_TOP)/libpurple -I$(PIDGIN3_TREE_TOP) -I$(WIN32_DEV_TOP)/gplugin-dev/gplugin $(WIN32_CFLAGS)
WIN32_PIDGIN2_LDFLAGS = -L$(PIDGIN_TREE_TOP)/libpurple $(WIN32_LDFLAGS)
WIN32_PIDGIN3_LDFLAGS = -L$(PIDGIN3_TREE_TOP)/libpurple -L$(WIN32_DEV_TOP)/gplugin-dev/gplugin $(WIN32_LDFLAGS) -lgplugin

C_FILES = \
	teams_connection.c \
	teams_contacts.c \
	teams_login.c \
	teams_messages.c \
	teams_util.c \
	purple-websocket.c \
	teams_trouter.c \
	teams_cards.c \
	teams_quote.c \
	teams_cesu8.c \
	markdown.c \
	libteams.c 
PURPLE_COMPAT_FILES := purple2compat/http.c purple2compat/purple-socket.c
PURPLE_C_FILES := libteams.c $(C_FILES)

# 1:1 calls (personal accounts only, see docs/CALLING.md): build with TEAMS_CALLING=1. A front
# end has to register to ring and drive calls; without one an incoming call is still announced
# as a message. The audio and video run in libpurple's own voice and video (PurpleMedia,
# Farstream; libpurple 2 built with it), in-process: TEAMS_PURPLEMEDIA=0 leaves that engine out.
# TEAMS_MEDIA_BIN=<path> adds an out-of-process engine (teams_media, one process per call); with
# both built in, TEAMS_CALL_ENGINE=teams_media in the environment picks it over PurpleMedia.
ifdef TEAMS_CALLING
TEAMS_PURPLEMEDIA ?= 1
TEAMS_CALL_FILES = teams_calling.c teams_call_sdp.c
TEAMS_CALL_FLAGS = -DTEAMS_CALLING
ifneq ($(TEAMS_MEDIA_BIN),)
TEAMS_CALL_FLAGS += -DTEAMS_MEDIA_BIN='"$(TEAMS_MEDIA_BIN)"'
else ifneq ($(TEAMS_PURPLEMEDIA),1)
$(error TEAMS_CALLING needs an engine: TEAMS_PURPLEMEDIA=1 or TEAMS_MEDIA_BIN=<path>)
endif
ifeq ($(TEAMS_PURPLEMEDIA),1)
TEAMS_CALL_FILES += teams_call_pmedia.c
TEAMS_CALL_FLAGS += -DTEAMS_PURPLEMEDIA $(shell $(PKG_CONFIG) gstreamer-1.0 gstreamer-rtp-1.0 gio-2.0 gmodule-2.0 --cflags)
TEAMS_CALL_LIBS += $(shell $(PKG_CONFIG) gstreamer-1.0 gstreamer-rtp-1.0 gio-2.0 gmodule-2.0 --libs)
endif
endif
# Only libteams-personal.so (libpurple 2, Unix-like) has calls: the other personal plug-ins
# (libpurple 3, Windows) stop on TEAMS_CALLING instead of building without them.
TEAMS_CALLING_UNSUPPORTED = $(if $(TEAMS_CALLING),$(error TEAMS_CALLING is for libteams-personal.so only, see docs/CALLING.md))



PURPLE_CFLAGS ?= $(shell $(PKG_CONFIG) purple glib-2.0 json-glib-1.0 zlib --cflags)
PURPLE_LIBS ?= $(shell $(PKG_CONFIG) purple glib-2.0 json-glib-1.0 zlib --libs)
PURPLE3_CFLAGS ?= $(shell $(PKG_CONFIG) purple-3 glib-2.0 json-glib-1.0 zlib --cflags)
PURPLE3_LIBS ?= $(shell $(PKG_CONFIG) purple-3 glib-2.0 json-glib-1.0 zlib --libs)

.PHONY:	all install FAILNOPURPLE clean translations check check-pmedia

all: $(TEAMS_TARGET)

libteams.so: $(PURPLE_C_FILES) $(PURPLE_COMPAT_FILES)
	$(CC) -fPIC $(CFLAGS) -shared -o $@ $^ $(LDFLAGS) $(PURPLE_CFLAGS) $(PURPLE_LIBS) $(INCLUDES) -Ipurple2compat -g -ggdb
libteams-personal.so: $(PURPLE_C_FILES) $(PURPLE_COMPAT_FILES) $(TEAMS_CALL_FILES)
	$(CC) -fPIC $(CFLAGS) -DENABLE_TEAMS_PERSONAL $(TEAMS_CALL_FLAGS) -shared -o $@ $^ $(LDFLAGS) $(PURPLE_CFLAGS) $(PURPLE_LIBS) $(TEAMS_CALL_LIBS) $(INCLUDES) -Ipurple2compat -g -ggdb

libteams3.so: $(PURPLE_C_FILES)
	$(CC) -fPIC $(CFLAGS) -shared -o $@ $^ $(LDFLAGS) $(PURPLE3_CFLAGS) $(PURPLE3_LIBS) $(INCLUDES) -g -ggdb
libteams3-personal.so: $(PURPLE_C_FILES)
	$(TEAMS_CALLING_UNSUPPORTED)
	$(CC) -fPIC $(CFLAGS) -DENABLE_TEAMS_PERSONAL -shared -o $@ $^ $(LDFLAGS) $(PURPLE3_CFLAGS) $(PURPLE3_LIBS) $(INCLUDES) -g -ggdb

libteams.dll: $(PURPLE_C_FILES) $(PURPLE_COMPAT_FILES)
	$(WIN32_CC) -shared -o $@ $^ $(WIN32_PIDGIN2_CFLAGS) $(WIN32_PIDGIN2_LDFLAGS) -Ipurple2compat
libteams-personal.dll: $(PURPLE_C_FILES) $(PURPLE_COMPAT_FILES)
	$(TEAMS_CALLING_UNSUPPORTED)
	$(WIN32_CC) -DENABLE_TEAMS_PERSONAL -shared -o $@ $^ $(WIN32_PIDGIN2_CFLAGS) $(WIN32_PIDGIN2_LDFLAGS) -Ipurple2compat

libteams3.dll: $(PURPLE_C_FILES)
	$(WIN32_CC) -shared -o $@ $^ $(WIN32_PIDGIN3_CFLAGS) $(WIN32_PIDGIN3_LDFLAGS)
libteams3-personal.dll: $(PURPLE_C_FILES)
	$(TEAMS_CALLING_UNSUPPORTED)
	$(WIN32_CC) -DENABLE_TEAMS_PERSONAL -shared -o $@ $^ $(WIN32_PIDGIN3_CFLAGS) $(WIN32_PIDGIN3_LDFLAGS)

install: $(TEAMS_TARGET) install-icons
	mkdir -m $(DIR_PERM) -p $(TEAMS_DEST)
	install -m $(LIB_PERM) -p $(TEAMS_TARGET) $(TEAMS_DEST)

install-icons: icons/16/teams.png icons/22/teams.png icons/48/teams.png icons/16/teams_personal.png icons/22/teams_personal.png icons/48/teams_personal.png
	mkdir -m $(DIR_PERM) -p $(TEAMS_ICONS_DEST)/16
	mkdir -m $(DIR_PERM) -p $(TEAMS_ICONS_DEST)/22
	mkdir -m $(DIR_PERM) -p $(TEAMS_ICONS_DEST)/48
	install -m $(FILE_PERM) -p icons/16/teams.png $(TEAMS_ICONS_DEST)/16/teams.png
	install -m $(FILE_PERM) -p icons/22/teams.png $(TEAMS_ICONS_DEST)/22/teams.png
	install -m $(FILE_PERM) -p icons/48/teams.png $(TEAMS_ICONS_DEST)/48/teams.png
	install -m $(FILE_PERM) -p icons/16/teams_personal.png $(TEAMS_ICONS_DEST)/16/teams_personal.png
	install -m $(FILE_PERM) -p icons/22/teams_personal.png $(TEAMS_ICONS_DEST)/22/teams_personal.png
	install -m $(FILE_PERM) -p icons/48/teams_personal.png $(TEAMS_ICONS_DEST)/48/teams_personal.png

installer: pidgin-teams.nsi libteams.dll
	$(MAKENSIS) "/DPIDGIN_VARIANT"="Pidgin" "/DPRODUCT_NAME"="pidgin-teams" "/DINSTALLER_NAME"="pidgin-teams-installer" "/DJSON_GLIB_DLL"="libjson-glib-1.0.dll" pidgin-teams.nsi

translations: po/purple-teams.pot

po/purple-teams.pot: $(PURPLE_C_FILES)
	$(XGETTEXT) $^ -k_ --no-location -o $@

po/%.po: po/purple-teams.pot
	msgmerge $@ po/purple-teams.pot > tmp-$*
	mv -f tmp-$* $@

po/%.mo: po/%.po
	msgfmt -o $@ $^

%-locale-install: po/%.mo
	install -D -m $(FILE_PERM) -p po/$(*F).mo $(LOCALEDIR)/$(*F)/LC_MESSAGES/purple-teams.mo
	
FAILNOPURPLE:
	echo "You need libpurple development headers installed to be able to compile this plugin"

# Unit test of the call SDP rules (GLib only).
tests/test_call_sdp: tests/test_call_sdp.c teams_call_sdp.c
	$(CC) $(CFLAGS) -I. -o $@ $^ $(LDFLAGS) $(shell $(PKG_CONFIG) glib-2.0 --cflags --libs)

# Unit test of the reply quotes (GLib only).
tests/test_quote: tests/test_quote.c teams_quote.c
	$(CC) $(CFLAGS) -I. -o $@ $^ $(LDFLAGS) $(shell $(PKG_CONFIG) glib-2.0 --cflags --libs)

# Unit test of the CESU-8 conversion (GLib only).
tests/test_cesu8: tests/test_cesu8.c teams_cesu8.c
	$(CC) $(CFLAGS) -I. -o $@ $^ $(LDFLAGS) $(shell $(PKG_CONFIG) glib-2.0 --cflags --libs)

check: tests/test_call_sdp tests/test_quote tests/test_cesu8
	./tests/test_call_sdp
	./tests/test_quote
	./tests/test_cesu8

# Loopback test of the PurpleMedia engine (see docs/CALLING.md): needs libpurple built with
# voice and video, Farstream and GStreamer; silent (audiotestsrc into fakesink).
tests/test_pmedia_loopback: tests/test_pmedia_loopback.c teams_call_pmedia.c teams_call_sdp.c
	$(CC) $(CFLAGS) -I. -o $@ $^ $(LDFLAGS) $(shell $(PKG_CONFIG) purple glib-2.0 gio-2.0 gmodule-2.0 gstreamer-1.0 gstreamer-rtp-1.0 --cflags --libs)

check-pmedia: tests/test_pmedia_loopback
	TEAMS_PMEDIA_SRC=audiotestsrc TEAMS_PMEDIA_SINK=fakesink TEAMS_PMEDIA_VSRC=1 ./tests/test_pmedia_loopback

# The same engine against a libpurple built without voice and video: it loads, and refuses calls.
tests/test_pmedia_novv: tests/test_pmedia_novv.c teams_call_pmedia.c teams_call_sdp.c
	$(CC) $(CFLAGS) -I. -o $@ $^ $(LDFLAGS) $(shell $(PKG_CONFIG) purple glib-2.0 gio-2.0 gmodule-2.0 gstreamer-1.0 gstreamer-rtp-1.0 --cflags --libs)

clean:
	rm -f $(TEAMS_TARGET) tests/test_call_sdp tests/test_quote tests/test_cesu8 tests/test_pmedia_loopback tests/test_pmedia_novv

