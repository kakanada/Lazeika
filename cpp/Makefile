CXX ?= g++
CXXFLAGS := -std=c++17 -Os -pthread -Isrc -Ithird_party/nghttp2-1.64.0/lib/includes -Ithird_party
CFLAGS := -Os -pthread -Ithird_party/nghttp2-1.64.0/lib/includes -DBUILDING_NGHTTP2 -DNGHTTP2_STATICLIB -DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -include arpa/inet.h
NG_SRC := $(wildcard third_party/nghttp2-1.64.0/lib/*.c)
NG_OBJ := $(patsubst third_party/nghttp2-1.64.0/lib/%.c,build/ng/%.o,$(NG_SRC))
SRC := src/crypto.cpp src/wire.cpp src/store.cpp src/h2client.cpp src/server.cpp third_party/qrcodegen.cpp

.PHONY: all
all: build/myproxy-server

build/myproxy-server: $(SRC) $(NG_OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $(SRC) $(NG_OBJ) -lssl -lcrypto -lsqlite3 -pthread

build/ng/%.o: third_party/nghttp2-1.64.0/lib/%.c
	@mkdir -p build/ng
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -rf build
