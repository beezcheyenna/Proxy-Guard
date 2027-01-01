if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,collections
def read(n):
 rows=list(csv.DictReader(P('checks',n+'文字折行.tsv').open(),delimiter='\t'))
 index={(x['theme'],x['screenshot'],x['text']):x for x in rows}
 assert len(index)==len(rows)==900
 return index
def issues(d):
 return {k for k,v in d.items() if int(v['breaks_in_word']) or int(v['short_last_line'])}
old=read('r16-')
new=read('')
assert old.keys()==new.keys()
assert len(issues(old))==59
counts=[['语言','样本','r16 词中或单字断行','r17 词中或单字断行']]
for lang in ['zh','en','ja','ru','fa']:
 keys={k for k in old if k[1].startswith(lang+'-')}
 assert len(keys)==180
 counts.append([lang,len(keys),len(keys&issues(old)),len(keys&issues(new))])
 print(*counts[-1])
for k,x in new.items():
 assert ''.join(x['lines'].replace(' / ','').split())==''.join(x['text'].split()),(k,x['lines'])
with P('checks/折行对比.tsv').open('w') as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(counts)
print('Problem samples',len(issues(old)),'->',len(issues(new)))
assert not issues(new)
