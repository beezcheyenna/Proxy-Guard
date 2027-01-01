if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
def special(g,test,combo,mode):
 if test in ('protocol_quick','protocol_matrix','shadow_stock'):
  assert g.fw=='ow24'
  want='pws' if test=='shadow_stock' else 'pwx'
  step(g,'client-deps','sh /mnt/deps/install.sh client',240)
  step(g,'client-install','sh /mnt/pg-clients/install.sh '+want+' fixture',280)
  step(g,'extended-install','set -e;cd /mnt/pg-protocol/clients;opkg install "$PWD"/*.ipk; command -v hysteria;command -v naive;command -v ssserver;command -v sslocal;command -v shadow-tls',220)
  step(g,'gateway','set -e;cp /mnt/pg-protocol/protocol_fixture.py /tmp/pg-native-protocol-fixture.py;cp native_protocol_guard.py /tmp/pg-native-protocol-guard.py;PG_TEST_FIXTURE_HTTPS_KEY=ecdsa-p256 python3 -Bu /tmp/pg_latest_fixture.py setup',260)
  if test=='protocol_quick':
   step(g,'test','python3 -Bu /tmp/pg-native-protocol-fixture.py quick',950)
  elif test=='protocol_matrix':
   step(g,'start-servers','set -e; mkdir -p /root/pg-acceptance/candidate8-install;cp /mnt/pg-evidence/install.json /root/pg-acceptance/candidate8-install/complete.json;python3 -Bu /tmp/pg-native-protocol-fixture.py peers',200)
   step(g,'test','PG_TEST_CHECK_MODE='+mode+' python3 -Bu native_protocol_matrix.py passwall',7700)
  else:
   step(g,'test','set -e;python3 -Bu /mnt/pg-protocol/shadow.py; python3 -Bu native_shadow_stock.py',620)
  return
 if test in ('native016_heartbeat','native016_pending','native016_vm','vm_off_lock015'):
  assert g.fw in ('ow24','ow25')
  step(g,'client-deps','sh /mnt/deps/install.sh client',240)
  step(g,'client-install','sh /mnt/pg-clients/install.sh pws fixture',280)
  step(g,'gateway','PG_TEST_FIXTURE_HTTPS_KEY=ecdsa-p256 python3 -Bu /mnt/pg-protocol/legacy_peer.py',260)
  step(g,'test','python3 -Bu /mnt/pg-protocol/legacy_lab.py '+test,880)
  return
 if test=='listener_pressure':
  assert combo=='p2s'
  client_install(g,combo)
  step(g,'test','set -e;sleep 4;python3 -Bu /mnt/pg-protocol/native_listener_pressure.py',435)
  return
 if test=='dns_observation':
  assert combo=='p2s'
  client_install(g,combo)
  import base64,gzip
  template=P(os.environ['W'])/'opt/proto/observeDense20.py'
  g.rec['tester_sha256']=sha(template)
  payload=base64.b64encode(gzip.compress(template.read_bytes())).decode()
  step(g,'tester',"set -e;echo "+payload+"|base64 -d|gzip -d >/tmp/observe_dns12.py;echo '"+sha(template)+"  /tmp/observe_dns12.py'|sha256sum -c -")
  wrap=P(os.environ['W'])/'opt/proto/dnsCounter14.py'
  g.rec['counter_sha256']=sha(wrap)
  payload=base64.b64encode(gzip.compress(wrap.read_bytes())).decode()
  step(g,'counter',"set -e;echo "+payload+"|base64 -d|gzip -d >/tmp/dnsCounter14.py;echo '"+sha(wrap)+"  /tmp/dnsCounter14.py'|sha256sum -c -")
  step(g,'test','python3 -Bu /tmp/dnsCounter14.py',480)
  return
 if test=='final_matrix':
  assert combo in ('ocr','pwx','pws','nkr','hpr','p2x')
  pair={'ocr':'oct','pwx':'pwxr','pws':'pwsr','nkr':'nkt','hpr':'hpt','p2x':'p2s'}[combo]
  step(g,'client-deps','sh /mnt/deps/install.sh client',240)
  step(g,'client-install','sh /mnt/pg-clients/install.sh '+combo+' fixture',295)
  step(g,'gateway','set -e;cp native_client_guard.py /tmp/pg_latest_guard_test.py;cp native_final_matrix.py /tmp/pg_latest_matrix.py;cp native_packet_capture.py /tmp/pg_packet_capture.py;PG_TEST_FIXTURE_HTTPS_KEY=ecdsa-p256 python3 -Bu /tmp/pg_latest_fixture.py setup',280)
  step(g,'test','set -e;PG_TEST_CHECK_MODE='+mode+' python3 -Bu /tmp/pg_latest_matrix.py "" '+combo+' '+pair+'''; python3 -Bc 'import json; from pathlib import Path as P; d=P("/root/pg-acceptance/candidate8-matrix"); v=json.load((d/"complete.json").open()); assert v["ok"] and len(v["cases"])==2 and all(c.get("checks")for c in v["cases"]),v;assert not (d/"ocr").exists() or (d/"ocr/private-packets.json").stat().st_size>100' ''',3500)
  return
 raise ValueError(test)
