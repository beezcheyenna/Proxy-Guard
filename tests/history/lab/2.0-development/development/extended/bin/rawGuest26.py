if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,re,subprocess as sp,hashlib
from pathlib import Path as P
out=P('/mnt/pg-evidence')
assert out.is_mount()and P('/etc/pgvm-fixture').is_file() and P('/.proxy-guard-test-root').is_file()
def digest(p):
 return hashlib.sha256(P(p).read_bytes()).hexdigest()
def query(argv):
 result=sp.run(argv,capture_output=True,timeout=32)
 assert result.returncode==0,(argv[0],argv[4]if len(argv)>4 else argv[-1],result.returncode)
 return result.stdout
def call(name,message):
 obj=json.loads(query(['ubus','-t','25','call','proxy_guard',name,json.dumps(message)]))
 assert obj.get('ok'),(name,obj.get('error'))
 return obj
cfg='/etc/config/proxy_guard'
before=digest(cfg)
assert query(['uci','-q','get','proxy_guard.main.enabled']).strip()==b'0'
rpc='/usr/libexec/rpcd/proxy_guard'
declared=json.loads(query([rpc,'list']))
descriptors=query(['ubus','-t','20','-v','list','proxy_guard']).decode()
registered={}
for line in descriptors.splitlines():
 m=re.match(r'^\s*"(\w+)":\s*(\{.*\})\s*,?\s*$',line)
 if m:registered[m[1]]=json.loads(m[2])
assert len(registered)==len(declared)==17 and set(registered)==set(declared),(list(registered),len(declared))
assert all(set(registered[k])==set(declared[k])for k in registered)
first=call('raw_info',{})
assert first['name']=='proxy_guard'and not first['template_loaded'] and first['template']
def parse(text):
 return call('raw_parse',{'text':text,'token':first['token']})
original=parse(first['text'])
assert original['text']==first['text']and len(original['sections'])==1
params=original['sections']['main']['options']
assert params['enabled']=='0'and not str(params['interval']).startswith('-')
old=params['interval'];new='11'if old!='11'else '12'
needle="option interval '"+old+"'"
assert first['text'].count(needle)==1
modified=parse(first['text'].replace(needle,"option interval '"+new+"'"))
assert modified['sections']['main']['options']==dict(params,interval=new)
assert parse(modified['text'])['text']==modified['text']
second=call('raw_info',{})
assert first['text']==second['text']and not second['template_loaded']
assert digest(cfg)==before
assert query(['uci','-q','get','proxy_guard.main.interval']).strip().decode()==old
assert query(['uci','-q','get','proxy_guard.main.enabled']).strip()==b'0'
result=dict(registered=registered,declared=declared,count=len(registered),options=len(params),raw_info=2,raw_parse=3,active_unchanged=True,canonical_roundtrip=True,one_field_preview=True,rpc_digest=digest(rpc),cfg_digest=before,initial_value=old,preview_value=new,record_sha256=hashlib.sha256(first['text'].encode()).hexdigest())
(out/'api.json').write_text(json.dumps(result,sort_keys=True)+'\n')
print('PASS registered names and arguments, raw configuration read, roundtrip and non-applying preview')
