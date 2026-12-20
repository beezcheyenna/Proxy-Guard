# SPDX-License-Identifier: MIT
VERSION ?= 2.0.0
LUA_LIB ?= -llua
CPPFLAGS += -D_GNU_SOURCE -DPG_VERSION='"$(VERSION)"'
PG_CFLAGS = -std=gnu17 -fPIC -Wall -Wextra -Wformat=2 -ffunction-sections -fdata-sections
PG_LDFLAGS = -Wl,--gc-sections,-z,relro,-z,now
PROGRAMS = proxy-guard-core proxy_guard_native.so proxy_guard_observe.so

.PHONY: all clean
all: $(PROGRAMS)

# Recheck the command line even when only the SDK, version or flags changed.
.PHONY: FORCE
.build-flags: FORCE
	$(file >$@.tmp,$(CC) $(CPPFLAGS) $(PG_CFLAGS) $(CFLAGS) $(PG_LDFLAGS) $(LDFLAGS) $(LUA_LIB))
	@cmp -s $@.tmp $@ && rm -f $@.tmp || mv -f $@.tmp $@

%.o: %.c pg.h Makefile .build-flags
	$(CC) $(CPPFLAGS) $(PG_CFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

proxy-guard-core: runtime.o common.o events.o
	$(CC) $(PG_LDFLAGS) $(LDFLAGS) -pie -o $@ $^ $(LUA_LIB)

proxy_guard_native.so: native.o signature.o common.o permit.o inventory.o net.o net-https.o net-udp.o
	$(CC) $(PG_LDFLAGS) $(LDFLAGS) -shared -o $@ $^ $(LUA_LIB) -lcurl -ljson-c -ldl

proxy_guard_observe.so: observe.o common.o permit.o
	$(CC) $(PG_LDFLAGS) $(LDFLAGS) -shared -o $@ $^ -lucode

clean:
	rm -f *.o *.d .build-flags .build-flags.tmp $(PROGRAMS)

-include $(wildcard *.d)
