if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import net_loopback as test
from pathlib import Path
import subprocess, os, threading, tempfile
with tempfile.TemporaryDirectory() as temp, test.Server(('127.0.0.1', 0), test.Relay) as server:
    tmp = Path(temp)
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-keyout',str(tmp/'key'),'-out',str(tmp/'cert'),'-subj','/CN=one.test',
                    '-addext','subjectAltName=DNS:one.test,DNS:two.test'],
                    check=True, capture_output=True)
    server.context=test.tls_context(tmp)
    server.errors,server.requests,server.accepts,server.mode=[],[],0,'ordinary'
    server.udp_seen=test.collections.defaultdict(list)
    threading.Thread(target=server.serve_forever,daemon=True,kwargs={'poll_interval':.05}).start()
    env=dict(os.environ,CURL_CA_BUNDLE=str(tmp/'cert'),TEST_PORT=str(server.server_address[1]),NO_PROXY='*',no_proxy='*')
    try:
        code=test.PRELUDE+"""
c.timeout=10
c.udp_timeout=5
c.public_hb_timeout=10
assert(request('ok').rc==0)
for i=1,4 do
    local pair=net.https(c,{'https://one.test/ok','https://two.test/headers'})
    assert(pair[1].rc==0 and pair[2].rc==63)
    assert(ext.public_probe(c,{full=true}).ok)
    c.udp_query='ok.test';assert(udp.probe(c).ok)
    c.udp_query='wrong.test';assert(not udp.probe(c).ok)
end
"""
        subprocess.run(['valgrind','--leak-check=full','--show-leak-kinds=definite,indirect','--errors-for-leak-kinds=definite,indirect','--track-fds=yes','--error-exitcode=17','lua5.1','-'],input=code,text=True,env=env,timeout=80,check=True)
        assert not server.errors,server.errors
    finally:
        server.shutdown()
