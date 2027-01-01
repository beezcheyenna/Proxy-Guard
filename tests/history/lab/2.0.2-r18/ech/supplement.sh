[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
mkdir -p integration
cp -a fixtures integration/
cat >integration/make.py <<'PY'
from pathlib import Path as P
f=P('integration')
s=P('src/tests/ech_server.c').read_text()
s=s.replace('        CHECK(count && SSL_write',r'''        /* Echo the actual diagnostic nonce in this offline integration fixture. */
        char *src = p ? strstr(p+2, "X-PGHB-Nonce: ") : NULL;
        char *dst = memmem(reply, count, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 32);
        if (dst) {
            CHECK(src && strcspn(src+14, "\r\n") == 32);
            memcpy(dst,src+14,32);
        }
        CHECK(count && SSL_write''')
(f/'echo.c').write_text(s)
s=P('src/tests/native_ech.py').read_text()
i=s.index('probe=r"""')
j=s.index('def outer(',i)
s=s[:i]+'''assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
probe=r"""
local ext=require 'proxy-guard.extensions'
local c=require('proxy-guard.core').config({socks_port=arg[2],public_hb_timeout='3'})
c._socks_auth_file='/var/run/proxy-guard/socks-echqa-'..arg[2]..'.json'
local full=arg[1]=='diag'
local r=ext.public_probe(c,{full=full,timeout=tonumber(arg[3])/1000})
if r.ok then
 assert(r.observed=='203.0.113.7')
 if full then assert(r.nonce_verified==true) end
end
print(r.rc,r.code,r.ech or '-',r.ok and 'ok' or r.reason)
"""
'''+s[j:]
s=s.replace("            env=dict",r'''            auth=Path('/var/run/proxy-guard')/('socks-echqa-'+str(port)+'.json')
            with auth.open('x') as a:a.write('{"username":"ech-user","password":"testonly"}')
            auth.chmod(0o600)
            env=dict''')
s=s.replace(r'''assert exact(1)==b"\5" and b"\0" in exact(exact(1)[0])
                            client.sendall(b"\5\0")''',r'''assert exact(1)==b"\5" and b"\2" in exact(exact(1)[0])
                            client.sendall(b"\5\2")
                            assert exact(1)==b"\1" and exact(exact(1)[0])==b"ech-user"
                            assert exact(exact(1)[0])==b"testonly"
                            client.sendall(b"\1\0")''')
s=s.replace('b"fixture123"','b"x"*32').replace('done.set();th.join(10)','done.set();th.join(10);auth.unlink()').replace('2 if again else 1','again or 1').replace('                    if case in ("slow","stall"):', '''                    assert values[2:]==[status,result],(case,i,values)
                    if case in ("slow","stall"):''')
s=s[:s.index('    run("positive"')]+'''    run("positive",[dns]+[encrypted]*60,"accepted",again=60)
    run("diagnostics",[dns]+[encrypted]*20,"accepted",kind="diag",again=20)
    run("rotate",[dns,encrypted,encrypted],"accepted",kind="diag")
    run("reject",[dns,encrypted,plain],"fallback",kind="diag")
    run("empty",[dns,plain,plain],"unavailable",again=2)
    run("badcert",[dns,encrypted],"attempted","transport_error")
    run("nonce",[dns,encrypted],"accepted","nonce_mismatch","diag")
    print("PASS authenticated SOCKS5h on both connections, 60 consecutive ordinary and 20 diagnostic ECH requests, real nonce, rotation, authenticated rejection, negative cache and errors")
'''
s=s.replace('print(case,values,wires,events,errors,flush=True)','print(case,values,len(wires),wires[:3],events[:3],errors,flush=True)')
(f/'test.py').write_text(s)
s=P('vm/life/test.py').read_text().replace("'upgrade' if upgrade else 'fresh'","'authenticated'").replace("Q.parent/'fixtures'","Q.parent/'integration/fixtures'").replace(' pkg=build/record',""" shutil.copy2(Q.parent/'integration/test.py',tests/'integration.py')
 pkg=build/record""")
s=s[:s.index(" step('protocol'")]+""" step('authenticated','set -e; mkdir -p /var/run/proxy-guard; chmod 700 /var/run/proxy-guard; export PG_ECH_FIXTURES=/mnt/pg-test/fixtures; export LUA_PATH="/usr/lib/?.lua;;"; python3 -Bu source/tests/integration.py')
"""+s[s.index(" step('finish'"):]
P('vm/life/integration.py').write_text(s)
PY
python3 -B integration/make.py
gcc -O2 -D_GNU_SOURCE -std=gnu17 -Wall -Wextra -static -Isslhost/include -o integration/fixtures/ech-server integration/echo.c sslhost/libssl.a sslhost/libcrypto.a -ldl -pthread >logs/echo-build.log 2>&1
sed -e 's@vm/life/test.py@vm/life/integration.py@' vms.sh >integration.sh
bash integration.sh authenticated
