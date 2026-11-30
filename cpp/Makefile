CXX ?= g++
PKG_CONFIG ?= pkg-config
QT_CFLAGS := $(shell $(PKG_CONFIG) --cflags Qt6Core 2>/dev/null)
QT_LIBS := $(shell $(PKG_CONFIG) --libs Qt6Core 2>/dev/null)
# Debian/Ubuntu ставят Qt без .pc в общем поиске pkg-config; берём штатные пути.
ifeq ($(strip $(QT_CFLAGS)),)
QT_CFLAGS := -I/usr/include/x86_64-linux-gnu/qt6 -I/usr/include/x86_64-linux-gnu/qt6/QtCore
QT_LIBS := -lQt6Core
endif
CXXFLAGS := -std=c++17 -Os -pthread -fPIC -Isrc -Ithird_party/nghttp2-1.64.0/lib/includes -Ithird_party $(QT_CFLAGS)
CFLAGS := -Os -pthread -Ithird_party/nghttp2-1.64.0/lib/includes -DBUILDING_NGHTTP2 -DNGHTTP2_STATICLIB -DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -include arpa/inet.h
NG_SRC := $(wildcard third_party/nghttp2-1.64.0/lib/*.c)
NG_OBJ := $(patsubst third_party/nghttp2-1.64.0/lib/%.c,build/ng/%.o,$(NG_SRC))
# Сервер разложен по модулям, точка входа — src/server.cpp.
SRC := src/server.cpp src/app.cpp src/util.cpp src/logging.cpp src/sysinfo.cpp \
       src/net.cpp src/sessions.cpp src/filters.cpp src/profiles.cpp src/cover.cpp \
       src/tls_shaper.cpp src/chains.cpp src/http_server.cpp src/admin_api.cpp \
       src/portal.cpp src/update.cpp src/proxy_h2.cpp \
       src/crypto.cpp src/wire.cpp src/store.cpp src/h2client.cpp third_party/qrcodegen.cpp

.PHONY: all
all: build/myproxy-server

build/myproxy-server: $(SRC) $(NG_OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $(SRC) $(NG_OBJ) -lssl -lcrypto -lsqlite3 -pthread $(QT_LIBS)

build/ng/%.o: third_party/nghttp2-1.64.0/lib/%.c
	@mkdir -p build/ng
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -rf build
