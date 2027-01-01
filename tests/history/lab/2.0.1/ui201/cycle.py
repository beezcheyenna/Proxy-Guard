if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,shutil,re
d=P('scripts/cycle')
shutil.copytree('scripts/base',d)
titles=['General settings','Protection scope','Connection checks','Scheduled Internet blocking','Failure protection and recovery','Plugin health, logs and recovery','Local control API']
diag=['Standard heartbeat (%s)','Detailed diagnostics (%s)']
result={}
for lang in ['zh-cn','fa','ru','ja','en']:
 data=P('src/package/i18n/'+lang+'.po').read_text()
 words={json.loads(k):json.loads(v)for k,v in re.findall(r'^msgid (".*")\nmsgstr (".*")$',data,re.M)}
 result[lang.split('-')[0]]={'titles':[words[k] or k for k in titles],'diag':[(words[k] or k).replace('%s','\u2066https://hb.pghb.app/'+('f' if i else '')+'\u2069')for i,k in enumerate(diag)]}
(d/'ui/copy.json').write_text(json.dumps(result,ensure_ascii=False))
f=d/'ui/check.cjs'
s=f.read_text()
s=s[:s.index('async function grid(){')]+P('cycle.cjs').read_text()+s[s.rindex(';(async()=>{'):]
f.write_text(s)

