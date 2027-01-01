if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

p='usr/libexec/rpcd/proxy_guard'
src=w/'src/package/root'/p
docs=json.loads(re.search(r"if arg\[1\]=='list' then print\('(\{.*?\})'\)",src.read_text())[1])
assert len(docs)==17 and sha(src)==sha(P(os.environ['PRIOR'])/'baseline/src/package/root'/p)
contracts={k:{z:('Boolean' if isinstance(u,bool) else 'String')for z,u in t.items()}for k,t in docs.items()}
apps=sheet('ubus-interface');rights={i['name']:i['acl']for i in apps}
assert len(apps)==17 and set(rights)==set(contracts)
expected=set('ow24 ow25 im24 im25 is24 is25'.split())
rows=[];methods=[];full={};open_trials=[]
for path in sorted(o.glob('registered-api/*/manifest.json')):
 m=read(path);d=path.parent;name=m['fw'];assert name in expected and d.name==m['id']
 if not m.get('stopped')and os.getenv('INTERIM'):continue
 assert m['kvm']['enabled'] and m['stopped'] and m['status']==0 and not m.get('export_error')
 assert P(m['base'])==w/'vm/v14/prepared'/(name+'-guard.qcow2')
 assert m['base_sha256']==sha(P(m['base']))
 assert m['command'][m['command'].index('-nic')+1]=='none'
 assert m['workload']==sha(w/'bin/rawGuest26.py')
 report=d/'evidence/api.json';data=read(report)
 index=read(w/'pkg'/(name[-2:]+'-x86_64')/'files.json')
 assert data['rpc_digest']==sha(src)==index['luci-app-proxy-guard']['files'][p]
 assert data['declared']==docs and data['registered']==contracts
 assert data['count']==17 and data['raw_info']==2 and data['raw_parse']==3
 assert data['active_unchanged']and data['canonical_roundtrip']and data['one_field_preview']
 assert data['initial_value']!=data['preview_value']and data['options']>0
 assert m['ok'] and m['test_rc']==0 and 'PASS registered names' in log(d,'check')
 good=bool(m.get('powered_off'))
 rows.append(dict(firmware=name,run=d.name,verified=good,guest_assertions=True,poweroff_confirmed=good,options=data['options'],methods=17,raw_info_calls=2,raw_parse_calls=3,active_configuration_unchanged=True,code_sha256=m['workload'],starting_config_sha256=data['cfg_digest'],manifest_sha256=sha(path),report_sha256=sha(report)))
 if not good:
  open_trials.append((name,m['end']));continue
 assert name not in full
 full[name]=m['start']
 for k in sorted(contracts):
  types=' '.join(x+'='+t for x,t in sorted(contracts[k].items()))
  methods.append(dict(firmware=name,name=k,permission=rights[k],arguments=types,signature_match=True,run=d.name))
print('live ubus',sorted(full),len(methods),'without shutdown confirmation',len(open_trials))
if os.getenv('INTERIM'):sys.exit(0)
assert set(full)==expected and len(methods)==102
assert all(full[name]>t for name,t in open_trials)
table('registered-methods',methods);table('raw-roundtrips',rows)
save('registered-summary',dict(firmwares=6,methods_per_firmware=17,registration_comparisons=len(methods),raw_info=12,raw_parse=18,preview_only=6,verified_boots=len(full),earlier_unconfirmed_shutdown=len(open_trials),scope='Checks the live ubus method names and argument types on the six installed x86-64 firmware images. Reads a default configuration, previews a one-field edit, checks the canonical round trip and verifies the active config on disk and via UCI. Listing a method is not invoking it. No real router settings are used or changed.'))
