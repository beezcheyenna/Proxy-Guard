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

a=P(os.environ['PRIOR'])/'baseline/src/package/root';b=w/'src/package/root'
assert w.name=='verified17'and a.is_dir()and a!=b
rpc='usr/libexec/rpcd/proxy_guard';acl='usr/share/rpcd/acl.d/luci-app-proxy-guard.json'
lib='usr/lib/proxy-guard/'
http=lib+'http-api.lua';config='etc/config/proxy_guard'
paths=[rpc,acl,config,http,'www/cgi-bin/proxy-guard-api',lib+'api-auth.lua',lib+'extension-main.lua',lib+'config-schema.lua']
fns=['api_config','api_sync','api_status','api_mutate','api_diagnostics']
def unique(items):
 v=dict(items);assert len(v)==len(items);return v
def declarations(base):
 s=(base/rpc).read_text()
 methods=json.loads(re.search(r"if arg\[1\]=='list' then print\('(\{.*?\})'\)",s)[1],object_pairs_hook=unique)
 table=re.search(r"local methods=\{([^\n]*)\}",s)[1]
 ids=re.findall(r'(\w+)=\{\}',table)
 assert len(ids)==len(methods)==17 and set(ids)==set(methods)
 views=read(base/acl)['luci-app-proxy-guard']
 mapping={}
 for level,num in [('read',6),('write',11)]:
  group=views[level]['ubus']['proxy_guard']
  assert len(group)==num and not set(group)&set(mapping)
  for k in group:mapping[k]=level
 assert set(mapping)==set(methods)
 t=(base/http).read_text()
 routes=re.findall(r"\['(/\w+)'\] = \{ method = '(\w+)', action = '(\w+)' \}",t)
 assert len(routes)==4 and {(x,y) for x,y,z in routes}=={('/status','GET'),('/diagnostics','GET'),('/block','POST'),('/cancel','POST')}
 impl=(base/(lib+'extensions.lua')).read_text()
 signatures={}
 for k in fns:
  src=re.search(r'(?ms)^function M\.'+k+r'\(.*?^end\s*$',impl)[0]
  signatures[k]=hashlib.sha256(src.encode()).hexdigest()
 assert 'api_version=2' in impl
 return methods,mapping,routes,signatures
declaration=declarations(b)
assert declarations(a)==declaration
methods,levels,routes,signatures=declaration
catalog=[dict(name=k,acl=levels[k],arguments=' '.join(methods[k].keys()),unchanged=True) for k in sorted(methods)]
build=sheet('build-verification')
assert len(build)==10 and len({x['target'] for x in build})==10
checks=[]
for p in paths:
 dg=sha(b/p)
 assert sha(a/p)==dg
 for x in build:
  assert sha(release/x['filename'])==x['sha256']
  index=w/'pkg'/x['target']/'files.json'
  assert read(index)['luci-app-proxy-guard']['files'][p]==dg,(x['target'],p)
  checks.append(dict(target=x['target'],file=p,sha256=dg,baseline_identical=True,package_index_sha256=sha(index)))
assert len(checks)==80
table('ubus-interface',catalog)
table('interface-payloads',checks)
save('interface-comparison',dict(object='proxy_guard',methods=len(methods),access=dict(collections.Counter(levels.values())),api_version=2,https=[dict(path=x,method=y,action=z)for x,y,z in routes],matched_handlers=signatures,unchanged_files=len(paths),packages=len(build),file_checks=len(checks),scope='Checks registered methods and their parameters, LuCI ACL lists, HTTP routes, selected handler bodies, configuration declarations and package payload indexes against the repaired development copy. This is a static compatibility check.'))
print('interfaces verified',len(methods),len(routes),len(signatures),len(checks))
