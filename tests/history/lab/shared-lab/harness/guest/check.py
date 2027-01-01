if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,json,subprocess,shutil,os,sys
assert os.geteuid()==0 and P('/.proxy-guard-test-root').is_file() and P('/mnt/pg-test').is_mount()
import http.server,ssl,socketserver,threading,ipaddress,secrets,datetime,uuid,concurrent.futures,struct
pkg='luci-app-proxy-guard'
info=json.loads(P('/mnt/pg-test/runtime-manifest.json').read_text())['files']
mismatches=[p for p,h in info.items() if not P(p).is_file() or hashlib.sha256(P(p).read_bytes()).hexdigest()!=h]
apk=bool(shutil.which('apk'))
ver=subprocess.check_output(['apk','--no-network','list','--installed',pkg] if apk else ['opkg','status',pkg],text=True)
assert ('1.0.2-r1' if apk else '1.0.2-1') in ver,ver
assert len(info)==94 and not mismatches,mismatches
print(json.dumps(dict(package=pkg,version='1.0.2-r1' if apk else '1.0.2-1',runtime_files=len(info),different=mismatches,python=sys.version.split()[0],openssl=ssl.OPENSSL_VERSION)))
