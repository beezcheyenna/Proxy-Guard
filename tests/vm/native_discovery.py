#!/usr/bin/env python3
"""Validate actual netifd discovery, aliases, VLAN/zone scope, and IPv6 prefix drift."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json, os, subprocess, time
from pathlib import Path
from native_heartbeat_api import confirm_change, run, start_probe_fixture, state, wait

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
OUT=Path('/mnt/pg-evidence')
assert OUT.is_mount()
config=Path('/etc/config')
checks=[]

def ok(value,description):
    assert value,description
    print('PASS '+description,flush=True)
    checks.append(description)

def call(obj,method,data=None):
    return json.loads(run('ubus','-S','-t','8','call',obj,method,json.dumps(data or {})))

def batch(lines):
    p=subprocess.run(['uci','batch'],input=lines,text=True,capture_output=True,timeout=40)
    assert not p.returncode,(p.stderr,p.stdout)

def read_only_snapshot():
    return {path.name:path.read_bytes() for path in config.iterdir() if path.name not in ('luci','proxy_guard') and path.is_file()}

def installed_sources6(stage):
    raw=run('nft','-j','list','set','inet','proxy_guard','sources6')
    (OUT/f'sources-{stage}.json').write_text(raw)
    sets=[row['set'] for row in json.loads(raw)['nftables'] if 'set' in row]
    assert len(sets)==1,sets
    current=sets[0]
    assert (current['family'],current['table'],current['name'],current['type'])==(
        'inet','proxy_guard','sources6','ipv6_addr'),current
    # A network reload can recreate this set with a new kernel handle.
    # Preserve every policy field, including the complete element list.
    current.pop('handle',None)
    return current

def main():
    original=call('proxy_guard','setup_discover')
    assert original.get('ok'),original
    (OUT/'vendor-discovery.json').write_text(json.dumps(original,indent=2))
    clients=('passwall','passwall2','openclash','nikki','homeproxy')
    if not any((Path('/etc/init.d')/name).is_file() and (config/name).is_file() for name in clients):
        detected=original['client']
        ok(not detected['available'] and not detected.get('installed') and
           detected['error']=='no_supported_client_installed',
           'native automatic discovery identifies the absence of any supported client')
    if not any(row['device']=='br-lan' for row in original['interfaces']):
        lan=call('network.interface.lan','status')
        assert lan.get('device')=='br-lan' and not lan.get('ipv4-address') and not lan.get('ipv6-address'),lan
        ok(not lan.get('up'),'unconfigured vendor DHCP LAN contributes no invented network')
        batch("""set network.lan.proto='static'
set network.lan.ipaddr='10.77.0.1/24'
add_list network.lan.ip6addr='fd77:88::1/64'
commit network
""")
        run('/etc/init.d/network','reload')
        wait(lambda:any(row['device']=='br-lan' and row['recommended']
                        for row in call('proxy_guard','setup_discover')['interfaces']),52)
    ok(any(row['device']=='br-lan' and row['recommended']
           for row in call('proxy_guard','setup_discover')['interfaces']),
       'real netifd LAN with configured addresses is recommended')
    run('ip','link','add','pg-lab-vlan','type','dummy')
    run('ip','link','add','pg-lab-wan','type','dummy')
    for name in ('pg-ip6wan','pg-uplink','pg-v6only'):
        run('ip','link','add',name,'type','dummy')
    for name in ('pg-lab-vlan','pg-lab-wan','pg-ip6wan','pg-uplink','pg-v6only'):
        run('ip','link','set',name,'up')
    batch("""set network.lab_vlan=device
set network.lab_vlan.type='8021q'
set network.lab_vlan.name='pg-lab-vlan.42'
set network.lab_vlan.ifname='pg-lab-vlan'
set network.lab_vlan.vid='42'
set network.lab_l3=interface
set network.lab_l3.device='pg-lab-vlan.42'
set network.lab_l3.proto='static'
set network.lab_l3.ipaddr='198.19.42.1/24'
add_list network.lab_l3.ip6addr='2001:db8:42::1/64'
set network.lab_alias=interface
set network.lab_alias.device='br-lan'
set network.lab_alias.proto='static'
set network.lab_alias.ipaddr='198.19.43.1/24'
add_list network.lab_alias.ip6addr='2001:db8:43::1/64'
set network.lab_wan=interface
set network.lab_wan.device='pg-lab-wan'
set network.lab_wan.proto='static'
set network.lab_wan.ipaddr='198.19.44.1/24'
set firewall.lab_external=zone
set firewall.lab_external.name='outside_fixture'
set firewall.lab_external.masq='1'
add_list firewall.lab_external.network='lab_wan'
set network.lab_wan6=interface
set network.lab_wan6.device='pg-ip6wan'
set network.lab_wan6.proto='static'
add_list network.lab_wan6.ip6addr='2001:db8:45::1/64'
set firewall.lab_external6=zone
set firewall.lab_external6.name='outside_ipv6'
set firewall.lab_external6.masq6='1'
add_list firewall.lab_external6.network='lab_wan6'
set network.lab_uplink=interface
set network.lab_uplink.device='pg-uplink'
set network.lab_uplink.proto='static'
set network.lab_uplink.ipaddr='198.19.46.1/24'
set network.lab_uplink.gateway='198.19.46.254'
set network.lab_v6only=interface
set network.lab_v6only.device='pg-v6only'
set network.lab_v6only.proto='static'
add_list network.lab_v6only.ip6addr='2001:db8:47::1/64'
commit network
commit firewall
""")
    for name in ('flow_offloading','flow_offloading_hw'):
        run('uci','set',f'firewall.@defaults[0].{name}=0')
    run('uci','commit','firewall')
    run('/etc/init.d/network','reload')
    run('/etc/init.d/firewall','reload')
    for network in ('lab_l3','lab_wan6','lab_uplink','lab_v6only'):
        wait(lambda:call('network.interface.'+network,'status').get('up'),35)
    frozen=read_only_snapshot()
    dump=call('network.interface','dump')
    (OUT/'network-discovery-input.json').write_text(json.dumps(dump,indent=2))
    found=call('proxy_guard','setup_discover')
    (OUT/'network-discovery-output.json').write_text(json.dumps(found,indent=2))
    rows={row['device']:row for row in found['interfaces']}
    ok('lo' not in rows and 'pg-lab-wan' not in rows,'loopback and masquerading WAN are excluded from discovery')
    lan=rows.get('br-lan',{})
    ok(lan.get('recommended') and lan.get('name')=='lan' and '198.19.43.0/24' in lan.get('sources4',[]),
       'same device aliases contribute source ranges without obscuring the canonical LAN')
    vlan=rows.get('pg-lab-vlan.42',{})
    ok(vlan.get('up') and not vlan.get('recommended') and vlan['sources4']==['198.19.42.0/24'],
       'an actual secondary VLAN is available but its scope is opt-in')
    ok(read_only_snapshot()==frozen,'discovery does not change network, firewall, DNS or installed client files')
    excluded={'pg-ip6wan','pg-uplink'}
    check_data={'expected_excluded':sorted(excluded),'incorrectly_present':sorted(excluded.intersection(rows)),
                'ipv6_only_present':rows.get('pg-v6only')}
    (OUT/'egress-discovery.json').write_text(json.dumps(check_data,indent=2))
    ok(not excluded.intersection(rows),'IPv6 masquerading WAN and static default-route uplink are excluded')
    v6only=rows.get('pg-v6only',{})
    ok(not v6only.get('sources4') and v6only.get('sources6')==['2001:db8:47::1/64'] and not v6only.get('recommended'),
       'a real IPv6-only internal interface is offered as opt-in')
    if os.environ.get('PG_TEST_DISCOVERY_ONLY')=='1':
        return
    draft=dict(found['defaults'])
    draft.update(enabled='1',mode='monitor',interfaces=['missing-lab999'],exit_check='0',udp_check='0',passwall_watch='0')
    result=call('proxy_guard','preflight',{'draft':json.dumps(draft)})
    (OUT/'monitor-preflight.json').write_text(json.dumps(result,indent=2))
    ok(result.get('ok') and not any(row['code']=='kernel_features' for row in result['checks']),
       'monitor preflight omits the enforcement-only kernel and interface prerequisites')
    draft['mode']='guard'
    result=call('proxy_guard','preflight',{'draft':json.dumps(draft)})
    (OUT/'guard-preflight.json').write_text(json.dumps(result,indent=2))
    ok(not result.get('ok') and any(row['code']=='interfaces' and row['level']=='error' for row in result['checks']),
       'guard preflight rejects a missing ingress interface')
    start_probe_fixture(request_timeout=12, ready_by=85)
    values={'enabled':'1','check_mode':'public','mode':'guard','setup_complete':'1','passwall_watch':'0','startup_grace':'0',
             'socks_port':'19080','public_hb_timeout':'12','public_hb_interval':'3',
            'ipv6_protect':'1','ipv6_scope_mode':'detected','exit_check':'0','self_heal':'0'}
    lines=''.join(f"set proxy_guard.main.{key}='{value}'\n" for key,value in values.items())
    for key,members in {'interfaces':['pg-lab-vlan.42'],'sources4':vlan['sources4'],'sources6':vlan['sources6'],
                        'local4':vlan['local4'],'local6':vlan['local6']}.items():
        run('uci','-q','delete','proxy_guard.main.'+key,check=False)
        lines+=''.join(f"add_list proxy_guard.main.{key}='{v}'\n" for v in members)
    batch(lines+'commit proxy_guard\n')
    confirm_change(timeout=110, trace=OUT/'discovery-confirmation.jsonl')
    def confirmed_scope():
        snapshot = state()
        return (snapshot.get('ipv6_scope',{}).get('state')=='matching'
                and snapshot.get('enforcement')=='allowing'
                and snapshot.get('last_probe_ok') is True)
    wait(confirmed_scope,70)
    ok(True,'normal confirmation verifies the selected IPv6 scope and real HTTPS through SOCKS')
    old=installed_sources6('before')
    ok(old.get('elem')==[{'prefix':{'addr':'2001:db8:42::','len':64}}],
       'installed scope contains exactly the original IPv6 VLAN prefix')
    batch("""add_list network.lab_l3.ip6addr='2001:db8:46::1/64'
commit network
""")
    run('/etc/init.d/network','reload')
    waiting=wait(lambda: (s if s.get('ipv6_scope',{}).get('state')=='changed' else False) if (s:=state()) else False,62)
    ok(waiting['ipv6_scope']['observed']>waiting['ipv6_scope']['covered'],
       'real netifd IPv6 renumbering is detected on the selected VLAN')
    ok(installed_sources6('after')==old,
       'prefix drift never silently adds the new prefix to the installed rules')
    (OUT/'ipv6-drift.json').write_text(json.dumps(waiting,indent=2))

try:
    main()
    (OUT/'discovery.json').write_text(json.dumps({'ok':True,'checks':checks},indent=2))
except BaseException as error:
    (OUT/'discovery.json').write_text(json.dumps({'ok':False,'checks':checks,'error':repr(error)},indent=2))
    raise
