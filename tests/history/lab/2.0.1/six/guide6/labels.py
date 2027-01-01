if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,json,hashlib
src=P('src/package/i18n')
def table(name):
 s=(src/name).read_text()
 return {json.loads(k):json.loads(v) for k,v in re.findall('^msgid (".*")\nmsgstr (".*")$',s,re.M)if k!='""'}
catalog={}
lines=(src/'messages.tsv').read_text().splitlines()
plan=next(l.split('\t')[1] for l in lines if 'After you apply these settings, the schedule' in l)
notice=next(l.split('\t')[1]for l in lines if 'hb.pghb.app/f' in l and 'Remove' in l and 'routine' in l)
for l in ('ru','en','zh','ja','fa'):
 labels=table(('zh-cn'if l=='zh'else l)+'.po')
 vals={k:labels[v]for k,v in {'plan':plan,'notice':notice,'form':'Test proxy settings in this form','diagnostic':'Run official HTTPS diagnostics'}.items()}
 assert 'hb.pghb.app/f'in vals['notice'] and all(vals.values())
 catalog[l]=vals
 print(l,vals['notice'])
print('plans',catalog['en']['plan'],catalog['ru']['plan'])
assert catalog['ru']['plan']!='Расписание сохранено, блокировка не применяется'
assert catalog['en']['plan']!='Schedule saved without blocking'
P('scripts/guide6/ui/labels.json').write_text(json.dumps(catalog,ensure_ascii=False,indent=1)+'\n')
