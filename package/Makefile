include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-proxy-guard
PKG_VERSION:=2.0.2
PKG_RELEASE:=23

PKG_LICENSE:=MIT Apache-2.0 curl
PKG_MAINTAINER:=Proxy Guard contributors

include $(INCLUDE_DIR)/package.mk
include ./src/tls.mk

define Download/pg_openssl
  FILE:=$(PG_OPENSSL_FILE)
  URL:=https://github.com/openssl/openssl/releases/download/openssl-$(PG_OPENSSL_VERSION)
  HASH:=$(PG_OPENSSL_SHA256)
endef
$(eval $(call Download,pg_openssl))

define Download/pg_curl
  FILE:=$(PG_CURL_FILE)
  URL:=https://curl.se/download
  HASH:=$(PG_CURL_SHA256)
endef
$(eval $(call Download,pg_curl))

define Download/pg_nghttp2
  FILE:=$(PG_NGHTTP2_FILE)
  URL:=https://github.com/nghttp2/nghttp2/releases/download/v$(PG_NGHTTP2_VERSION)
  HASH:=$(PG_NGHTTP2_SHA256)
endef
$(eval $(call Download,pg_nghttp2))

define Package/luci-app-proxy-guard
  VERSION:=$(PKG_VERSION)$(if $(CONFIG_USE_APK),-r,-)$(PKG_RELEASE)
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Proxy connection protection
  DEPENDS:=@(x86_64||aarch64) +luci-base +lua +liblua +libuci-lua +luci-lib-jsonc +luci-lib-nixio +rpcd-mod-file +firewall4 +ca-bundle +libjson-c +ucode +libucode +ucode-mod-fs +ucode-mod-uci +libgcc
endef

define Package/luci-app-proxy-guard/description
  Disabled-by-default proxy health monitor with scoped firewall blocking,
  automatic recovery, LuCI controls and bounded event logs.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	case "$(ARCH_PACKAGES)" in x86_64|aarch64_generic|aarch64_cortex-a53|aarch64_cortex-a72|aarch64_cortex-a76) ;; *) echo "Unsupported CPU target $(ARCH_PACKAGES)" >&2; exit 1;; esac
	$(TARGET_CONFIGURE_OPTS) $(MAKE) -C $(PKG_BUILD_DIR) \
		PG_CROSS="$(TARGET_CROSS)" PG_DL_DIR="$(DL_DIR)" \
		VERSION="$(PKG_VERSION)" CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS) -Wl,-z,defs" all
endef

define Package/luci-app-proxy-guard/conffiles
/etc/config/proxy_guard
endef

# Match the canonical data/executable modes used by tools/build_ipk.py even
# when a shared development checkout uses a group-writable umask.
define ProxyGuard/FixPermissions
	find $(1) -type d -exec chmod 00755 {} +
	find $(1) -type f -exec chmod 644 {} +
	[ ! -d $(1)/etc/init.d ] || find $(1)/etc/init.d -type f -exec chmod 755 {} +
	[ ! -d $(1)/etc/hotplug.d ] || find $(1)/etc/hotplug.d -type f -exec chmod 755 {} +
	chmod 755 $(1)/usr/lib/pm-utils/sleep.d/99proxy-guard
	[ ! -d $(1)/usr/libexec ] || find $(1)/usr/libexec -type f -exec chmod 755 {} +
	chmod 755 $(1)/www/cgi-bin/proxy-guard-api
endef

define Package/luci-app-proxy-guard/install
	$(CP) ./root/* $(1)/
	sed -i 's/@PROXY_GUARD_VERSION@/$(PKG_VERSION) (r$(PKG_RELEASE))/' $(1)/www/luci-static/resources/view/proxy-guard/overview.js
	$(INSTALL_DIR) $(1)/usr/lib/lua $(1)/usr/lib/ucode
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/proxy-guard-core $(1)/usr/libexec/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/proxy_guard_native.so $(1)/usr/lib/lua/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/proxy_guard_observe.so $(1)/usr/lib/ucode/
	$(call ProxyGuard/FixPermissions,$(1))
	chmod 600 $(1)/etc/config/proxy_guard
endef

# Used by both upgrade and removal. Never skip the actual stop hook.
define ProxyGuard/StopHelpers
pg_pkg_unregistered() {
    local reply
    # Keep ubus diagnostics enabled. Its default JSON includes indentation.
    reply=$$(ubus -t 3 call service list "{\"name\":\"$$1\"}") || return 1
    [ "$$(printf '%s' "$$reply" | tr -d ' \t\r\n')" = '{}' ]
}
pg_pkg_stop() {
    # Always run the installed stop hook, even without a procd entry. It
    # invalidates pending starts, quiesces workers and revokes guard permits.
    local err rc=0
    if ! command -v cmp >/dev/null || ! pg_pkg_unregistered "$$1" ||
       ! err=$$(mktemp /var/run/proxy-guard/stop.XXXXXX); then
        "/etc/init.d/$$1" stop
        return $$?
    fi
    "/etc/init.d/$$1" stop 2>"$$err" || rc=$$?
    # Only the exact, single diagnostic for this absent service is benign.
    if [ "$$rc" -ne 0 ] ||
       ! printf 'Command failed: ubus call service delete { "name": "%s" } (Not found)\n' "$$1" | cmp -s - "$$err" ||
       ! pg_pkg_unregistered "$$1"; then
        cat "$$err" >&2
    fi
    rm -f "$$err"
    return "$$rc"
}
endef

define Package/luci-app-proxy-guard/preinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
umask 077
mkdir -p /var/run/proxy-guard /var/lock || exit 1
chmod 700 /var/run/proxy-guard || exit 1
# Refuse an unusable userspace before stopping an active installation.
case "$$(uname -m)" in x86_64|aarch64) ;; *) exit 1;; esac
lua -e 'require "luci.jsonc"; require "nixio.fs"; require "uci"' || exit 1
ucode -e 'require("fs"); require("uci");' || exit 1
pg_pkg_done=0
pg_pkg_setup_stopped=0
pg_pkg_main_stopped=0
pg_pkg_main_running=0
[ ! -x /etc/init.d/proxy-guard ] || ! /etc/init.d/proxy-guard running || pg_pkg_main_running=1
pg_pkg_abort() {
    [ "$$pg_pkg_done" = 1 ] && return 0
    rm -f /var/run/proxy-guard/removing
    if [ "$$pg_pkg_setup_stopped" = 1 ]; then /etc/init.d/proxy-guard-setup start >/dev/null 2>&1 || true; fi
    if [ "$$pg_pkg_main_stopped:$$pg_pkg_main_running" = 1:1 ]; then /etc/init.d/proxy-guard start >/dev/null 2>&1 || true; fi
}
trap pg_pkg_abort EXIT
pg_pkg_drain_setup() {
    if [ ! -f /usr/lib/proxy-guard/setup-main.lua ]; then
        touch /var/run/proxy-guard/removing
        return $$?
    fi
    pg_pkg_attempt=0
    while :; do
        # Restore a pending trial before marking removal: the worker refuses
        # rule reconciliation while that marker exists. Hold the setup lock
        # until the marker is durable in runtime to exclude concurrent applies.
        if PG_SETUP_PREINSTALL=1 ucode -e '
import { open, popen, lstat } from "fs";
let lock=open("/var/lock/proxy-guard-setup.lock","a",0o600);
let deadline=clock(true)[0]+2;
while (lock && !lock.lock("xn") && clock(true)[0]<deadline) sleep(50);
if (!lock || !lock.lock("xn")) exit(75);
// The installed worker exits 1 for both conflicts and a busy rollback.
// Retry only an explicit busy result with its journal still present.
// Release the setup lock before sleeping so the other writer can finish.
let worker=popen("exec lua /usr/lib/proxy-guard/setup-main.lua boot","r");
if (!worker) exit(1);
let reply=worker.read("all"), rc=worker.close();
if (rc===1 && reply && lstat("/etc/proxy-guard/setup/pending.json")) {
 try {
  let status=json(reply);
  if (status.ok===false && status.phase==="rollback_pending" && status.apply_busy===true)
   rc=75;
 } catch (e) { exit(1); }
}
if (rc===0) {
 let marker=open("/var/run/proxy-guard/removing","w",0o600);
 if (!marker) rc=1; else marker.close();
}
lock.close();exit(rc==null?1:rc<0?128-rc:rc);
' >/dev/null 2>&1; then return 0; else pg_pkg_rc=$$?; fi
        [ "$$pg_pkg_rc" = 75 ] || return "$$pg_pkg_rc"
        pg_pkg_attempt=$$((pg_pkg_attempt + 1))
        [ "$$pg_pkg_attempt" -lt 100 ] || return 75
        ucode -e 'sleep(100)'
    done
}
$(ProxyGuard/StopHelpers)
# Drain pending setup before stopping its independent observer. It must not
# mistake a package manager's temporary default conffile for a user edit.
pg_pkg_drain_setup || exit 1
if [ -x /etc/init.d/proxy-guard-setup ]; then
    pg_pkg_stop proxy-guard-setup || exit 1
    pg_pkg_setup_stopped=1
fi
if [ -x /etc/init.d/proxy-guard ]; then
    pg_pkg_stop proxy-guard || exit 1
    pg_pkg_main_stopped=1
    ucode -e 'import { open } from "fs"; let f=open("/var/lock/proxy-guard.lock","a",0o600); if (!f) exit(75); let deadline=clock(true)[0]+15; while (!f.lock("xn")) { if (clock(true)[0]>=deadline) exit(75); sleep(100); } f.close();' || exit 1
fi
# Reuse the interrupted-commit format for an interrupted package transaction.
if [ -f /etc/config/proxy_guard ]; then
    mkdir -p /etc/proxy-guard/setup || exit 1
    chmod 700 /etc/proxy-guard/setup || exit 1
    lua - <<'PG_INSTALL_JOURNAL' || exit 1
local json=require 'luci.jsonc'
local function read(path,limit)
 local f=io.open(path,'r');if not f then return nil end
 local value=f:read((limit or 65536)+1);f:close();assert(#value<=(limit or 65536));return value
end
local function write(path,text)
 local f=assert(io.open(path..'.new','w'));assert(f:write(text));assert(f:close());assert(os.rename(path..'.new',path))
end
local function uuid()return assert(read('/proc/sys/kernel/random/uuid',128)):gsub('%s','')end
local before=assert(read('/etc/config/proxy_guard'));assert(#before>0)
local installer_pid,installer_started
local pid=assert(read('/proc/self/stat',8192)):match('^(%d+)')
for _=1,32 do
 local text=pid and read('/proc/'..pid..'/stat',8192)
 if not text then break end
 local fields={};for value in (text:match('^.*%) (.*)$$')or''):gmatch('%S+')do fields[#fields+1]=value end
 local command=(read('/proc/'..pid..'/cmdline',8192)or''):match('^[^%z]+')or''
 local name=command:match('[^/]+$$')
 if name=='opkg' or name=='opkg-cl' or name=='apk' then installer_pid=pid;installer_started=fields[20];break end
 pid=fields[2]
end
assert(installer_pid and installer_started,'package manager identity unavailable')
local p={id=uuid(),token=uuid(),owner='local',previous=before,boot=assert(read('/proc/sys/kernel/random/boot_id',128)):gsub('%s',''),phase='checking',deadline=assert(tonumber(assert(read('/proc/uptime',512)):match('^[%d%.]+')))+120,generation=(read('/var/run/proxy-guard/control-generation',128)or'initial'):gsub('%s',''),package_install=true,installer_pid=installer_pid,installer_started=installer_started}
write('/etc/proxy-guard/setup/trial-previous',before)
write('/etc/proxy-guard/setup/pending.json',json.stringify(p)..string.char(10))
assert(os.execute('/bin/sync')==0)
PG_INSTALL_JOURNAL
fi
# A fragment left by a prior downgrade must not override a legacy policy
# with different source ranges when the new fw4 drop-in is unpacked.
if [ ! -e /usr/lib/proxy-guard/firewall-sync.uc ]; then
    rm -f /etc/proxy-guard/fw4-guard.nft /etc/proxy-guard/fw4-guard.nft.new || exit 1
fi
pg_pkg_done=1
exit 0
endef

define Package/luci-app-proxy-guard/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -f /var/run/proxy-guard/removing /var/run/proxy-guard/uninstall-ready || exit 1
/usr/libexec/proxy-guard-core check >/dev/null || exit 1
ucode -e 'let n=require("proxy_guard_observe"); assert(n.uptime_ms() != null && type(n.session)=="function" && type(n.service_permit)=="function" && type(n.activate)=="function" && n.version=="$(PKG_VERSION)");' || exit 1
/usr/libexec/proxy-guard-migrate || exit 1
chmod 600 /etc/config/proxy_guard || exit 1
pg_check_link() {
    [ -L "/etc/rc.d/$$1$$2" ] && [ "$$(readlink "/etc/rc.d/$$1$$2")" = "../init.d/$$2" ] &&
        [ -x "/etc/rc.d/$$1$$2" ] || {
        echo "Proxy Guard: invalid startup link /etc/rc.d/$$1$$2" >&2
        return 1
    }
}
# rc.common enable can succeed when only one of its two links was made.
/etc/init.d/proxy-guard enable || exit 1
pg_check_link S18 proxy-guard || exit 1
pg_check_link K10 proxy-guard || exit 1
/etc/init.d/proxy-guard-setup enable || exit 1
pg_check_link S17 proxy-guard-setup || exit 1
pg_check_link K09 proxy-guard-setup || exit 1
if [ "$$(readlink /etc/rc.d/K9proxy-guard-setup)" = ../init.d/proxy-guard-setup ]; then
    rm -f /etc/rc.d/K9proxy-guard-setup || exit 1
fi
/etc/init.d/proxy-guard-setup start || exit 1
/usr/libexec/proxy-guard-languages || exit 1
(umask 077; /usr/libexec/proxy-guard-policy-refresh) || exit 1
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || exit 1
/usr/libexec/proxy-guard-rpc-ready proxy_guard || exit 1
[ -x /www/cgi-bin/proxy-guard-api ] || exit 1
# Clear stale owned policy even when a disabled installation has no daemon.
if [ "$$(lua /usr/lib/proxy-guard/config-query.lua enabled)" = 0 ]; then
    /usr/libexec/proxy-guard apply >/dev/null 2>&1 || exit 1
fi
if /etc/init.d/proxy-guard running; then
    /etc/init.d/proxy-guard restart || exit 1
elif [ "$$(lua /usr/lib/proxy-guard/config-query.lua enabled)" = 1 ]; then
    /etc/init.d/proxy-guard start || exit 1
fi
# The setup observer and RPCs can briefly hold this lock on an active
# upgrade. Only the lock wrapper returns 75; a live user trial rejects
# installed inside the lock with a permanent error.
pg_setup_tries=8
while :; do
    if pg_setup_reply="$$(ucode /usr/lib/proxy-guard/setup-lock.uc installed)"; then
        printf '%s\n' "$$pg_setup_reply"
        break
    else
        pg_setup_rc=$$?
    fi
    pg_setup_tries=$$((pg_setup_tries - 1))
    if [ "$$pg_setup_rc" -ne 75 ] || [ "$$pg_setup_tries" -eq 0 ]; then
        printf '%s\n' "$$pg_setup_reply" >&2
        exit "$$pg_setup_rc"
    fi
    sleep 1 || exit 1
done
rm -f /var/run/proxy-guard/opkg-context.uc
# Flush newly installed executables and catalogs before reporting success.
/bin/sync || exit 1
exit 0
endef

define Package/luci-app-proxy-guard/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ "$${PKG_UPGRADE:-0}" != 1 ]; then
$(ProxyGuard/StopHelpers)
    pg_run=/var/run/proxy-guard
    pg_removed=0
    pg_services_touched=0
    pg_main=0
    pg_setup=0
    pg_main_enabled=0
    pg_setup_enabled=0
    /etc/init.d/proxy-guard running instance1 && pg_main=1
    /etc/init.d/proxy-guard-setup running && pg_setup=1
    [ ! -L /etc/rc.d/S18proxy-guard ] || pg_main_enabled=1
    [ ! -L /etc/rc.d/S17proxy-guard-setup ] || pg_setup_enabled=1
    pg_abort_remove() {
        [ "$$pg_removed" = 0 ] || return 0
        rm -f "$$pg_run/removing" "$$pg_run/uninstall-ready"
        # apk can proceed to post-deinstall after an error. Do not launch
        # processes that would outlive their program files in that case.
        command -v apk >/dev/null 2>&1 && return 0
        # A rejected preflight leaves both services running. Starting them
        # again would trigger boot recovery on a newer, unrelated edit.
        [ "$$pg_services_touched" = 1 ] || return 0
        [ "$$pg_setup_enabled" = 0 ] || /etc/init.d/proxy-guard-setup enable || :
        [ "$$pg_main_enabled" = 0 ] || /etc/init.d/proxy-guard enable || :
        [ "$$pg_setup" = 0 ] || /etc/init.d/proxy-guard-setup start || :
        [ "$$pg_main" = 0 ] || /etc/init.d/proxy-guard start || :
    }
    # procd delete initiates termination. A respawn already loading Lua can
    # still be in flight after the service lock and the worker lock are free.
    # Wait for the actual roles before opkg unlinks their code. Never signal a
    # process based on its command line or remove another process's lock.
    pg_wait_role_exit() {
        ucode -e '
import { glob, readfile } from "fs";
function active() {
    for (let path in glob("/proc/[0-9]*/cmdline") || []) {
        let a=split(readfile(path,512) || "","\x00");
        let role=a[0]=="/usr/libexec/proxy-guard-core" ? a[1] :
                 a[1]=="/usr/libexec/proxy-guard" ? a[2] : null;
        if (role=="daemon" || role=="supervisor" || role=="heartbeat_watch" ||
            role=="fast_watch" || a[1]=="/usr/lib/proxy-guard/fast-watch.uc" ||
            a[1]=="/usr/lib/proxy-guard/setup-watch.uc" ||
            a[1]=="/usr/libexec/proxy-guard-setup-watch") return true;
    }
    return false;
}
let deadline=clock(true)[0]+15;
while (active()) {
    if (clock(true)[0]>=deadline) exit(75);
    sleep(100);
}
'
    }
    # opkg force-reinstall unlinks the old setup worker before preinst.
    # Finish its transaction under the setup lock while the worker is still
    # available. A concurrent editor may have changed UCI outside that lock.
    pg_begin_removal() {
        pg_removal_apk=0
        command -v apk >/dev/null 2>&1 && pg_removal_apk=1
        PG_REMOVE_APK=$$pg_removal_apk PG_SETUP_PREINSTALL=1 ucode -e '
import { open, lstat, popen, readfile } from "fs";
let lock=open("/var/lock/proxy-guard-setup.lock","a",0o600);
if (!lock) exit(75);
let deadline=clock(true)[0]+15;
while (!lock.lock("xn")) {
    if (clock(true)[0]>=deadline) exit(75);
    sleep(100);
}
let pending="/etc/proxy-guard/setup/pending.json";
while (lstat(pending)) {
    let worker=popen("exec lua /usr/lib/proxy-guard/setup-main.lua boot","r");
    if (!worker) exit(1);
    let reply=worker.read("all"), rc=worker.close();
    if (!lstat(pending)) {
        if (rc!==0) {
            // apk unlinks the package even on a pre-deinstall error. A
            // resolved conflict leaves the newer UCI edit in place. Only
            // that explicit result can complete an otherwise clean removal.
            if (getenv("PG_REMOVE_APK")!=="1" || rc!==1 || !reply) exit(1);
            let status=json(reply);
            if (status.ok!==false || status.phase!=="conflict" ||
                status.error!=="configuration_changed") exit(1);
            let current=readfile("/etc/config/proxy_guard",65537);
            if (!current || length(current)>65536) exit(1);
        }
        break;
    }
    if (clock(true)[0]>=deadline) exit(75);
    sleep(200);
}
let marker=open("/var/run/proxy-guard/removing","w",0o600);
if (!marker) exit(1);
marker.close();
lock.close();
' >/dev/null
    }
    pg_context_rc=0
    ucode /usr/lib/proxy-guard/opkg-context.uc >/dev/null || pg_context_rc=$$?
    if [ "$$pg_context_rc" = 0 ]; then
        # force-reinstall reports "remove", PKG_UPGRADE=0. Keep the owned
        # kernel policy while opkg removes/replaces the program files.
        umask 077
        mkdir -p /var/run/proxy-guard || exit 1
        chmod 700 /var/run/proxy-guard || exit 1
        cp /usr/lib/proxy-guard/opkg-context.uc /var/run/proxy-guard/opkg-context.uc || exit 1
        chmod 600 /var/run/proxy-guard/opkg-context.uc || exit 1
        trap pg_abort_remove EXIT
        trap 'exit 1' HUP INT TERM
        pg_begin_removal || exit 1
        pg_services_touched=1
        if [ "$$pg_setup" = 1 ]; then
            pg_pkg_stop "proxy-guard-setup" || exit 1
        fi
        pg_pkg_stop "proxy-guard" || exit 1
        pg_wait_role_exit || exit 1
        ucode -e 'import { open } from "fs"; let f=open("/var/lock/proxy-guard.lock","a",0o600); if (!f) exit(75); let deadline=clock(true)[0]+15; while (!f.lock("xn")) { if (clock(true)[0]>=deadline) exit(75); sleep(100); } f.close();' || exit 1
        pg_removed=1
        exit 0
    elif [ "$$pg_context_rc" != 2 ]; then
        exit "$$pg_context_rc"
    fi
    mkdir -p /var/run/proxy-guard || exit 1
    chmod 700 /var/run/proxy-guard || exit 1
    trap pg_abort_remove EXIT
    trap 'exit 1' HUP INT TERM
    pg_links_ok=1
    if ! pg_begin_removal; then
        # apk can still unlink the package. Preserve the recovery journal
        # and attempt firewall cleanup before reporting the failure.
        command -v apk >/dev/null 2>&1 || exit 1
        touch "$$pg_run/removing" || exit 1
        pg_links_ok=0
    fi
    pg_services_touched=1
    # The apk default hook may already have stopped both instances.
    for pg_service in proxy-guard-setup proxy-guard; do
        if ! command -v apk >/dev/null 2>&1 || /etc/init.d/$$pg_service running >/dev/null 2>&1; then
            pg_pkg_stop "$$pg_service" || exit 1
        fi
    done
    pg_wait_role_exit || pg_links_ok=0
    /etc/init.d/proxy-guard-setup disable || pg_links_ok=0
    /etc/init.d/proxy-guard disable || pg_links_ok=0
    if [ "$$(readlink /etc/rc.d/K9proxy-guard-setup)" = ../init.d/proxy-guard-setup ]; then
        rm -f /etc/rc.d/K9proxy-guard-setup || pg_links_ok=0
    fi
    # opkg aborts here. apk may still remove the files, so clean the
    # owned firewall before returning the link error to apk.
    [ "$$pg_links_ok" = 1 ] || command -v apk >/dev/null 2>&1 || exit 1
    /usr/libexec/proxy-guard cleanup || exit 1
    [ "$$pg_links_ok" = 1 ] || exit 1
    touch "$$pg_run/uninstall-ready" || exit 1
    pg_removed=1
fi
exit 0
endef

define Package/luci-app-proxy-guard/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
# Only a completed explicit uninstall can discard the confirmed backup.
if [ "$${PKG_UPGRADE:-0}" != 1 ] && [ -f /var/run/proxy-guard/uninstall-ready ]; then
    rm -rf /etc/proxy-guard/setup || exit 1
    rmdir /etc/proxy-guard 2>/dev/null || :
    rm -f /var/run/proxy-guard/uninstall-ready
fi
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null
exit 0
endef

$(eval $(call BuildPackage,luci-app-proxy-guard))
