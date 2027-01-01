import os as _fixture_os
if not __debug__ or _fixture_os.getenv('PG_VM_HOST') != 'disconnected':
    raise SystemExit('Requires an isolated Linux VM controller. See tests/README.rst.')

import json,time
import vm_boot_guard as h


def wait_status_tick(previous):
    # The status clock has one-second resolution. Give each netifd action
    # a distinct timestamp even when the detector is paused.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        for line in h.cmd('cat /proc/uptime', 5).splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[0].replace('.', '', 1).isdigit():
                if int(float(fields[0])) > previous:
                    return
        time.sleep(0.1)
    raise AssertionError(f'Router uptime did not advance beyond {previous}')


def wait_lan_ipv6():
    # ifup may finish while the router is still checking its LAN address.
    # Wait for address readiness before the one-shot forwarding assertions.
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        flags = []
        for line in h.cmd('cat /proc/net/if_inet6', 5).splitlines():
            fields = line.split()
            if len(fields) == 6 and fields[5] == 'br-lan' and fields[3] == '00':
                flags.append(int(fields[4], 16))
        if any(state & 0x08 for state in flags):
            raise AssertionError('Duplicate IPv6 address detected on br-lan')
        if flags and not any(state & 0x40 for state in flags):
            return
        time.sleep(0.05)
    raise AssertionError('LAN IPv6 address remained absent or tentative')


h.tag();h.results=[];h.result_file=h.lab/'logs/native016-pending.json'
h.cmd("""cp /opt/pgvm/boot019-before-fresh.conf /etc/config/proxy_guard
uci set proxy_guard.main.enabled=1
uci set proxy_guard.main.mode=guard
uci set proxy_guard.main.passwall_watch=0
uci set proxy_guard.main.boot_guard=0
uci set proxy_guard.main.self_heal=0
uci set proxy_guard.main.udp_check=0
uci set proxy_guard.main.schedule_enabled=0
uci set proxy_guard.main.startup_grace=0
uci -q delete proxy_guard.main.interfaces
uci add_list proxy_guard.main.interfaces=pg-missing0
uci commit proxy_guard
/etc/init.d/proxy-guard start""")
s=h.wait_for(lambda s:s.get('interface_waiting') is True,35)
assert s['phase']=='waiting_interface' and s['enforcement']=='unverified' and s.get('blocked') is None,s
h.record('missing ingress preloads rules but does not claim verified traffic coverage',status=s,traffic=h.traffic(False))
pid=h.cmd('cat /var/run/proxy-guard/daemon.pid').strip()
h.cmd('kill -STOP '+pid)
try:
 h.cmd('nft add rule inet proxy_guard decision counter')
 s=h.state();assert s['enforcement']=='unverified' and not s.get('interface_waiting'),s
 h.record('damaged preloaded rules are not hidden by the normal waiting state',status=s)
finally:h.cmd('kill -CONT '+pid)
h.wait_for(lambda s:s.get('interface_waiting') is True,30)
h.cmd('uci -q delete proxy_guard.main.interfaces\nuci add_list proxy_guard.main.interfaces=br-lan\nuci commit proxy_guard\n/etc/init.d/proxy-guard reload')
h.wait_for(lambda s:s['enforcement']=='allowing',60)
pid=h.cmd('cat /var/run/proxy-guard/daemon.pid').strip()
h.cmd('kill -STOP '+pid)
try:
 before=h.state()['updated_uptime']
 wait_status_tick(before)
 h.cmd('ifdown lan',40)
 s=h.wait_for(lambda s:s.get('interface_waiting') is True and s['updated_uptime']>before,30)
 h.record('actual netifd ifdown without DEVICE synchronizes preloaded policy',status=s)
 before=s['updated_uptime']
 wait_status_tick(before)
 h.cmd('ifup lan',40)
 s=h.wait_for(lambda s:s['firewall_present'] and s['updated_uptime']>before and not s.get('interface_waiting'),30)
 assert h.cmd('cat /var/run/proxy-guard/daemon.pid').strip()==pid
 h.record('actual netifd down/up synchronizes status without restarting the detector',status=s)
finally:h.cmd('kill -CONT '+pid)
h.wait_for(lambda s:s['enforcement']=='allowing',60)
h.cmd('uci set proxy_guard.main.enabled=0\nuci commit proxy_guard\n/usr/libexec/proxy-guard apply\nsha256sum -c /opt/pgvm/system-config.sha256')
wait_lan_ipv6()
h.record('interface recovery verifies fresh checks and retains system configuration',status=h.state(),traffic=h.traffic(False))
print('ALL PENDING POLICY AND REAL NETIFD CASES PASSED',flush=True)
