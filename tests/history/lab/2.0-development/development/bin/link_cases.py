if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import base64
def special(g,test,combo,mode):
  assert test=='shadow_guard' and combo=='pws' and mode in ('web','public')
  assert g.fw=='ow24'
  want='pws'
  step(g,'client-deps','sh /mnt/deps/install.sh client',240)
  step(g,'client-install','sh /mnt/pg-clients/install.sh '+want+' fixture',280)
  step(g,'extended-install','set -e;cd /mnt/pg-protocol/clients;opkg install "$PWD"/*.ipk; command -v hysteria;command -v naive;command -v ssserver;command -v sslocal;command -v shadow-tls',220)
  step(g,'gateway','set -e;cp /mnt/pg-protocol/protocol_fixture.py /tmp/pg-native-protocol-fixture.py;cp native_protocol_guard.py /tmp/pg-native-protocol-guard.py;PG_TEST_FIXTURE_HTTPS_KEY=ecdsa-p256 python3 -Bu /tmp/pg_latest_fixture.py setup',260)
  code=base64.b64encode((P(os.environ['W'])/'opt/proto/shadow_guest.py').read_bytes()).decode()
  step(g,'test','set -e;python3 -Bu /mnt/pg-protocol/shadow.py;echo '+code+'|base64 -d >/tmp/pg-shadow-guard.py;python3 -Bu /tmp/pg-shadow-guard.py '+mode,650)
