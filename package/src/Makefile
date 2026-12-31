# SPDX-License-Identifier: MIT
VERSION ?= 2.0.2
LUA_LIB ?= -llua
include tls.mk
# Isolate third-party includes while retaining target ABI and musl fortification.
PG_TLS_CFLAGS = $(filter -m% -fhonour-copts,$(CFLAGS)) \
    $(patsubst -I%,-isystem%,$(filter -I%/fortify,$(CFLAGS)))
PG_TLS_LIBS = .tls/lib/libcurl.a .tls/lib/libnghttp2.a .tls/lib/libssl.a .tls/lib/libcrypto.a
# Let the SDK select packed relative relocations for supported loaders.
PG_TLS_LDFLAGS = -Oz -flto=3 -fno-semantic-interposition -fno-asynchronous-unwind-tables -fno-unwind-tables \
    -Wl,-z,noexecstack,-z,defs,--version-script=native.map,--exclude-libs,ALL
CPPFLAGS += -D_GNU_SOURCE -DPG_VERSION='"$(VERSION)"'
PG_CFLAGS = -std=gnu17 -fPIC -Wall -Wextra -Wformat=2 -ffunction-sections -fdata-sections
PG_LDFLAGS = -Wl,--gc-sections,-z,relro,-z,now
PROGRAMS = proxy-guard-core proxy_guard_native.so proxy_guard_observe.so

.PHONY: all clean
all: $(PROGRAMS)

# Recheck the command line even when only the SDK, version or flags changed.
.PHONY: FORCE
.build-flags: FORCE
	$(file >$@.tmp,$(CC) $(CPPFLAGS) $(PG_CFLAGS) $(CFLAGS) $(PG_LDFLAGS) $(LDFLAGS) $(LUA_LIB) $(PG_CROSS) $(PG_DL_DIR) $(PG_TLS_LDFLAGS))
	@cmp -s $@.tmp $@ && rm -f $@.tmp || mv -f $@.tmp $@

# Check cached downloads before extraction. Never fall back to SDK curl.
.tls/.built: tls.mk build-tls.sh .build-flags $(PG_DL_DIR)/$(PG_OPENSSL_FILE) $(PG_DL_DIR)/$(PG_CURL_FILE) $(PG_DL_DIR)/$(PG_NGHTTP2_FILE)
	cd "$(PG_DL_DIR)" && printf '%s  %s\n' "$(PG_OPENSSL_SHA256)" "$(PG_OPENSSL_FILE)" "$(PG_CURL_SHA256)" "$(PG_CURL_FILE)" "$(PG_NGHTTP2_SHA256)" "$(PG_NGHTTP2_FILE)" | sha256sum -c -
	rm -rf .tls
	bash build-tls.sh "$(PG_CROSS)" "$(PG_DL_DIR)/$(PG_OPENSSL_FILE)" "$(PG_DL_DIR)/$(PG_CURL_FILE)" "$(PG_DL_DIR)/$(PG_NGHTTP2_FILE)" $(PG_TLS_CFLAGS)
	touch $@

net-https.o net-ech.o: .tls/.built
net-https.o: private PG_INCLUDES := -I.tls
net-ech.o: private PG_INCLUDES := -I.tls -fvisibility=hidden

%.o: %.c pg.h Makefile .build-flags
	$(CC) $(PG_INCLUDES) $(CPPFLAGS) $(PG_CFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

proxy-guard-core: runtime.o common.o events.o
	$(CC) $(PG_LDFLAGS) $(LDFLAGS) -pie -o $@ $^ $(LUA_LIB)

proxy_guard_native.so: native.o signature.o common.o permit.o inventory.o net.o net-https.o net-ech.o net-udp.o native.map .tls/.built
	$(CC) $(PG_LDFLAGS) $(LDFLAGS) $(PG_TLS_LDFLAGS) -shared -o $@ $(filter %.o,$^) $(LUA_LIB) $(PG_TLS_LIBS) -ljson-c -ldl -pthread

proxy_guard_observe.so: observe.o common.o permit.o inventory.o
	$(CC) $(PG_LDFLAGS) $(LDFLAGS) -shared -o $@ $^ -lucode -pthread

clean:
	rm -rf .tls
	rm -f *.o *.d .build-flags .build-flags.tmp $(PROGRAMS)

-include $(wildcard *.d)
