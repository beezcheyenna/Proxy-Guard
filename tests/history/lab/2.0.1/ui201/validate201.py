if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import collections,csv,re,hashlib,json
def sha(p):return hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
s=P('src')
assert sha(P('source.sha256'))=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
assert json.loads(P('checks/staged.json').read_text())=={str(f.relative_to(s)):sha(f)for f in s.rglob('*')if f.is_file()}
def records(name):
 with open('analysis/'+name,encoding='utf-8-sig')as f:return list(csv.DictReader(f,delimiter='\t'if name.endswith('tsv')else','))
summary={}
for path in sorted(P('runs').glob('*/case.json')):
 m=json.loads(path.read_text());k=m['code'];r=path.parent
 if not k.startswith('pkg-')or m['result']!='executed':continue
 e=[json.loads(x)for x in(r/'browser/evidence/ui.jsonl').read_text().splitlines()]
 result={z['id']:z.get('value') for z in e}
 assert result.get('complete')
 data=collections.Counter(z['result']for z in e if 'result'in z)
 counts=collections.Counter(z['id']for z in e if z['id']in ['driver-error','observer-error','js-error','http'])
 reviews=[z['id'] for z in e if z.get('result')=='review']
 summary[k]=dict(folder=str(r),success=data['match'],reviews=reviews,events=counts,shots=len(list((r/'browser/evidence').glob('*.png'))))
 if k.startswith('pkg-grid-'):
  assert sum(key.startswith('served.') for key in result)==20
  assert sum(key.startswith('geometry.')for key in result)==205
  assert sum(key.startswith('native.')for key in result)==5
  assert sum(key.startswith('notice-')for key in result)==75
  assert sum(key.startswith('wording.')for key in result)==205
  assert result['raw-draft']==[320,320,5,[],True] and result['raw-clear']==[320,320,5,[],False] and result['template.cancel']
  assert m['kit']['ui/layout.js']==hashlib.sha256(b'module.exports='+(s/'tests/native_browser_layout.js').read_bytes()).hexdigest()
  assert not reviews and data['match']==820
 if k.startswith('pkg-cycle-'):
  keys=[z for z in result if '.bar.'in z]
  assert len(keys)==25 and all(result[z]==[True,True,True,True,0]for z in keys)
  assert sum(z.startswith('setting.') for z in result)==45
  assert sum(z.endswith('.endpoints') for z in result)==5
  assert all(z.startswith('cycle.')or z=='verdict' for z in reviews)
 if k.startswith('pkg-labels-'):
  data=[z for z in result if z.startswith('bind.')]
  bad=[z for z in data if result[z]['pre']==result[z]['change'][0]]
  noax=[z for z in data if re.search(r'(?m)^\s*- checkbox(?: \[checked\])?\s*$',result[z].get('ax')or'')]
  summary[k].update(titles=len(data),inactive=bad,unnamed=len(noax))
 if k.startswith('pkg-strip-'):
  hits=[z for z in e if z['id'].startswith('strip.')]
  summary[k].update(strip=len(hits),clip=sum(max(z['detail']['max'].values())>1.0 for z in hits))
 if k.startswith('pkg-switch-'):
  summary[k].update(switch=sum(z.startswith('configured.')for z in result))
grid=records('UI实测矩阵.csv')
tools=[x for x in records('按钮测量.csv') if x['控件组']=='pg-tools-row']
cnt=collections.Counter((x['系统'],x['页面'])for x in tools)
assert len(tools)==sum(x['页面']!='wizard'for x in grid)*7 and all(v==7 for v in cnt.values())
print('Grid',len(grid),sum(int(x['控件采样数'])for x in grid),len(tools),sum(int(x['页面按钮数'])for x in grid))
print('Runtime',collections.Counter(x['版本']for x in grid),'tab matches',sum(x['标签是否吻合']=='True'for x in grid))
print('JS',collections.Counter(x['吻合']for x in records('脚本响应.tsv')),'bindings',collections.Counter(x['一致']for x in records('标签与操作项.tsv')))
print('Warnings',[(k,d['reviews'][:9]) for k,d in summary.items()if d['reviews']])
print('UI coverage',sum(d['success']for d in summary.values()),len(summary))
P('analysis/运行核验.json').write_text(json.dumps(summary,ensure_ascii=False,indent=1)+'\n')

