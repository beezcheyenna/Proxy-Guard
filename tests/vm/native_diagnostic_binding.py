#!/usr/bin/env python3
"""Verify that explicit diagnostics identify the real local SOCKS process."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
import os
import shutil
import sys
from pathlib import Path

from native_heartbeat_api import run, uci

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
OUT = Path('/mnt/pg-evidence')
assert OUT.is_mount()
client = sys.argv[1]
assert client in ('passwall', 'passwall2', 'openclash', 'nikki', 'homeproxy')

def rpc(object_name, method, arguments=None):
    return json.loads(run('ubus', '-t', '30', '-S', 'call', object_name, method,
                          json.dumps(arguments or {})))

def verify_owner(result, port):
    listener = result['socks']
    owner = listener['owner']
    assert listener['port'] == port and owner['client'] == client, listener
    pid = owner['pid']
    executable = Path(f'/proc/{pid}/exe').readlink()
    assert pid > 0 and owner['core'] == executable.name, owner
    argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    config = owner['config']
    if client == 'nikki' and b'/etc/nikki/run' in argv:
        assert config == '/etc/nikki/run/config.yaml', config
    else:
        assert config.encode() in argv, owner

def require_manual_selection():
    before=rpc('proxy_guard','setup_discover',{'proxy_client':'auto'})['client']
    installed=[name for name in ('passwall','passwall2','openclash','nikki','homeproxy')
               if (Path('/etc/config')/name).is_file() and (Path('/etc/init.d')/name).is_file()]
    assert before['available'] and before['client']=='passwall' and installed==['passwall'],(before,installed)
    archive=Path('/mnt/pg-clients/packages')
    apk=shutil.which('apk') is not None
    wildcard='luci-app-passwall2-*.apk' if apk else 'luci-app-passwall2_*.ipk'
    files=list(archive.glob(wildcard))
    assert len(files)==1,files
    base=('apk','--no-network','--repositories-file','/dev/null','--allow-untrusted','add') if apk else ('opkg','install')
    (OUT/'second-client-install.txt').write_text(run(*base,str(files[0])))
    automatic=rpc('proxy_guard','setup_discover',{'proxy_client':'auto'})['client']
    (OUT/'ambiguous-proxy-discovery.json').write_text(json.dumps(automatic,indent=2))
    assert not automatic['available'] and automatic['error']=='multiple_clients_select_one',automatic
    assert not automatic.get('socks_port') and not automatic.get('proxy_ports') and not automatic.get('dns_ports'),automatic
    resolved = json.loads(run('ucode', '/usr/lib/proxy-guard/inspect-client.uc', 'auto'))
    (OUT/'ambiguous-client-profile.json').write_text(json.dumps(resolved, indent=2))
    assert set(resolved['installed']) == {'passwall', 'passwall2'}, resolved
    assert all((Path('/etc/config')/name).is_file() and (Path('/etc/init.d')/name).is_file()
               for name in resolved['installed']), resolved
    print('PASS actual PassWall and PassWall2 installations require explicit selection in automatic discovery',flush=True)
    selected=rpc('proxy_guard','setup_discover',{'proxy_client':'passwall'})['client']
    assert selected['available'] and selected['client']=='passwall' and selected['socks_port']==before['socks_port'],selected
    draft={'enabled':'1','mode':'guard','proxy_client':'auto','client_auto_ports':'1','passwall_watch':'1',
           'interfaces':['br-lan'],'sources4':['10.77.0.2/32'],'sources6':['fd77:88::2/128']}
    preflight=rpc('proxy_guard','preflight',{'draft':json.dumps(draft)})
    (OUT/'ambiguous-proxy-preflight.json').write_text(json.dumps(preflight,indent=2))
    assert any(item.get('code')=='client_mode' and item.get('detail')=='multiple_clients_select_one'
               for item in preflight['checks']),preflight
    print('PASS read-only preflight explains ambiguity and manual selection resolves the running PassWall',flush=True)

def main():
    if os.environ.get('PG_TEST_AMBIGUOUS_CLIENT')=='1':
        assert client=='passwall'
        require_manual_selection()
    profile = json.loads(run('ucode', '/usr/lib/proxy-guard/inspect-client.uc', client))
    assert profile['available'] and profile['socks_port'], profile
    port = profile['socks_port']
    password = json.loads(Path('/tmp/pg-latest-login.json').read_text())['password']
    sid = rpc('session', 'login', {'username': 'root', 'password': password})['ubus_rpc_session']
    policy = {'proxy_client': client, 'check_mode': 'public', 'socks_port': str(port),
              'public_hb_timeout': '6', 'client_auto_ports': '0', 'passwall_watch': '0', 'exit_check': '0'}
    before = rpc('proxy_guard', 'status')
    test = rpc('proxy_guard', 'test_proxy', {'ubus_rpc_session': sid, 'draft': json.dumps(policy)})
    (OUT / 'proxy-test-selected.json').write_text(json.dumps(test, indent=2) + '\n')
    assert test['ok'] and test['connectivity_ok'], test
    verify_owner(test, port)
    print('PASS real draft HTTPS probe identifies the native SOCKS owner and process configuration', flush=True)

    mismatch = rpc('proxy_guard', 'test_proxy',
                   {'ubus_rpc_session': sid, 'draft': json.dumps(dict(policy, socks_port='65533'))})
    (OUT / 'proxy-test-unverified.json').write_text(json.dumps(mismatch, indent=2) + '\n')
    assert mismatch['ok'] and not mismatch['connectivity_ok'], mismatch
    assert mismatch['socks']['port'] == 65533 and not mismatch['socks'].get('owner'), mismatch
    print('PASS a different manual port carries no inferred identity from the selected client', flush=True)

    uci(dict(policy, enabled='0'))
    detailed = rpc('proxy_guard', 'run_diagnostics', {'ubus_rpc_session': sid})
    (OUT / 'proxy-test-detailed.json').write_text(json.dumps(detailed, indent=2) + '\n')
    assert detailed['ok'] and detailed['diagnostics']['ok'], detailed
    verify_owner(detailed['diagnostics'], port)
    print('PASS authenticated detailed HTTPS diagnostic identifies the applied SOCKS process', flush=True)

    after = rpc('proxy_guard', 'status')
    assert before['enforcement'] == after['enforcement'] == 'off'
    assert not before['firewall_present'] and not after['firewall_present']
    print('PASS neither manual diagnostic changes firewall enforcement', flush=True)

if __name__ == '__main__':
    main()
