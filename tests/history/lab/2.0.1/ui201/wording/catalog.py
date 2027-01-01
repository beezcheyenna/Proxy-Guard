if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,collections,re,hashlib
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
tsv=lambda f:csv.writer(open(f,'w',encoding='utf-8-sig',newline=''),delimiter='\t',lineterminator='\n')
src=P('../src')
manifest=P('../source.sha256')
assert sha(manifest)=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
rows=manifest.read_text().splitlines()
assert len(rows)==397 and all(sha(src/x[66:])==x[:64]for x in rows)
changed=[x for x in csv.DictReader(open('../changes.tsv'),delimiter='\t')if x['path'].startswith('package/')]
assert len(changed)==19 and all(sha(P('baseline')/x['path'])==x['baseline'] and sha(src/x['path'])==x['current'] for x in changed)
for base in [P('baseline'),src]:
 table=json.loads((base/'package/i18n/generated.json').read_text())
 for group in table.values():
  for k,h in group.items():assert sha(base/k)==h
def get(base):
 pkg=base/'package/i18n'
 lines=(pkg/'messages.tsv').read_text().splitlines()
 cols={i:t.split('\t')for i,t in enumerate(lines,1) if t and not t.startswith('#')}
 def no_duplicate(pairs):
  assert len(pairs)==len(dict(pairs))
  return dict(pairs)
 ru,fa=(json.loads((pkg/(lang+'.json')).read_text(),object_pairs_hook=no_duplicate)for lang in ['ru','fa'])
 assert ru.keys()==fa.keys()==set(r[1]for r in cols.values()) and len(ru)==len(cols)
 assert len(set(r[0]for r in cols.values()))==len(cols)
 return {en:(num,zh,en,ja,ru[en],fa[en])for num,(zh,en,ja)in cols.items()}
old,new=map(get,[P('baseline'),src])
diff=tsv('改词清单.tsv');diff.writerow('行 中文 英语 日语 俄语 波斯语 类别'.split())
tokens=lambda s:re.findall(r'%\w|\d+\.\d+\.\d+\.\d+(?:/\d+)?|::/0|HH:MM:SS|±HH:MM|hb\.pghb\.app(?:/f)?|https?://\w+\.\w+(?:/\w*)?|api_enabled|diagnostics_enabled|br-lan|proxy_guard|UUID|HTTPS|DNS|UDP|SOCKS|API|TCP|X25519MLKEM768',s)
issues=tsv('对照复核.tsv');issues.writerow('行 语言 项目 英语 译文'.split())
langs=['zh-cn','en','ja','ru','fa']
counts=collections.Counter()
langCounts=collections.Counter()
for en,row in new.items():
 action='新增英文键'if en not in old else ('同键改译'if row[1:]!=old[en][1:] else '不变')
 counts[action]+=1
 if action!='不变':diff.writerow([*row,action])
 for locale,t in zip(langs,row[1:]):
  langCounts[locale]+=int(en not in old or old[en][1+langs.index(locale)]!=t)
  assert t.strip() and '\ufffd' not in t,(locale,en)
  assert re.findall(r'%[a-zA-Z]',en)==re.findall(r'%[a-zA-Z]',t)
  if len(t)>=5 and t==en and locale!='en':
   counts['identical']+=1
   issues.writerow([row[0],locale,'同英语',en,t])
  if action!='不变':
   if locale!='en' and t==en:counts['sameDelta']+=1
   if set(tokens(en))-set(tokens(t)):
    issues.writerow([row[0],locale,'技术串缺项',en,t]);counts['tech']+=1
   if sorted(map(int,re.findall(r'\d+',en)))!=sorted(map(int,re.findall(r'\d+',t))):
    issues.writerow([row[0],locale,'数字',en,t]);counts['numerical']+=1
   if re.search(r'[\u202a-\u202e\u2066-\u2069]',t):
    issues.writerow([row[0],locale,'重排控制符',en,t]);counts['bidi']+=1
   if re.search(r'[\u3400-\u9fff]',t) and locale in ('en','ru','fa'):
    issues.writerow([row[0],locale,'中文残留',en,t]);counts['cjk']+=1
for key in sorted(old.keys()-new.keys()):
 diff.writerow([*old[key],'退役英文键'])
front=src/'package/root/www/luci-static/resources'
files=[front/'proxy_guard_setup.js',front/'view/proxy-guard/overview.js',front/'view/proxy-guard/raw.js']
calls=collections.Counter()
terms=tsv('源码引用.tsv');terms.writerow('文件 行 英文键 中文 日语 俄语 波斯语'.split())
import ast
for f in files:
 for line,row in enumerate(f.read_text().splitlines(),1):
  for match in re.finditer(r'''\b_\(\s*((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'))\s*\)''',row):
   term=ast.literal_eval(match.group(1))
   assert term in new and term not in (old.keys()-new.keys()),(f,line,term)
   calls[term]+=1
   terms.writerow([f.name,line,term,new[term][1],*new[term][3:]])
print('keyspace',len(old),len(new),'removed',len(old.keys()-new.keys()),dict(counts),dict(langCounts))
print('direct literals',sum(calls.values()),len(calls),'referenced new',len(set(calls)&(new.keys()-old.keys())))
print('format',sum('%s'in r for r in new),sum(r.count('%s')for r in new),sum('%s'in r and (r not in old or old[r][1:]!=new[r][1:])for r in new))
print('cbi',len(set(sha(p)for p in P('cbi').glob('*.js'))))
for f in P('cbi').glob('*.js'):assert len([s for s in P(f.name+'.log').read_text().splitlines()if s.startswith('PASS ')])==3

