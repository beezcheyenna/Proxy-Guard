if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import ast,hashlib,json,csv,itertools,sys
report = P("checks")
base = P("output/playwright")
def h(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def rows(file):return [json.loads(i) for i in file.read_text().splitlines() if i.strip()]
def tsv(path):return list(csv.DictReader(path.open(),delimiter="\t"))
package = next((report/"ipk").glob("*.ipk"))
expected="ab18296df0593c67d75283bdac12a4fb0962ea16a57bfb5992dbce7deade2bec"
assert h(package)==expected==h(report/"candidate"/package.name)
assert h(report/"server.sha256")==h(report/"source.sha256")=="e77a429cb2ea0011ad1124de1cc3791e21b0ce9af0dba4f7cce62000f7f6a712"
paths={r["path"]:r["r15"] for r in tsv(report/"package.tsv")}
setup="data/www/luci-static/resources/proxy_guard_setup.js"
for fw in ('is24','ow24'):
 for case in 'pilot timing forms wizard dialogs langs active save'.split():
  g=report/'guest'/case/fw
  assert paths[setup] in (g/"install.txt").read_text()
  assert package.name+': OK' in (g/"clean.txt").read_text()
  assert len([r for r in rows(base/case/fw/'ui.jsonl') if r['id']=='complete' and r.get('value') is True])==1
 for v in rows(base/'forms'/fw/'ui.jsonl'):
  if v['id'].startswith('menu-') and isinstance(v['value'],dict):
   print(fw,v['id'],v['value'])
 for width in (1440,390):
  records={r['id']:r for r in rows(base/'forms'/fw/'ui.jsonl')}
  assert all(records[k+str(width)]['result']=='match' for k in ('menu-flat-','split-','menu-position-'))
  assert records['pass.'+str(width)+'-split']['value']
  before=records['menu-auto-'+str(width)]['value']
  after=records['menu-view-'+str(width)]['value']
  assert before==after and all(before[k] for k in ('inside','seen','flat'))
  if width==390:
   assert before['menu'][1]+before['menu'][3]<=before['button'][1]

 print(fw,'browser',rows(base/'pilot'/fw/'ui.jsonl')[0]['value'])
 print(fw,'form widths',sorted(set(v['screen'][0]for v in rows(base/'forms'/fw/'geometry.jsonl'))))
 print(fw,'wizard widths',sorted(set(v['innerWidth']for v in rows(base/'wizard'/fw/'geometry.jsonl'))))
 print(fw,'form and tab languages',sorted({v['lang']for case in ('forms','langs')for v in rows(base/case/fw/'geometry.jsonl')}))
 all_labels=[(f.parent.name,v['id'],a[0],a[1])for f in base.glob('*/'+fw+'/effects.jsonl') for v in rows(f) for a in v['align']]
 assert all(abs(row[3])<=1 for row in all_labels),[r for r in all_labels if abs(r[3])>1][:4]
 print(fw,'label centers',len(all_labels),max(abs(row[3]) for row in all_labels))
 print(fw,'PNG count',sum(1 for p in base.glob('*/'+fw+'/*.png')if p.parent.parent.name!='r14'))
totals={}
for file,col in (('按钮文字','textOffset'),('控件对齐','centerError'),('控件对齐','noteOffset'),('复选框','deviation')):
 a=[float(x[col])for x in tsv(report/(file+'.tsv'))if x[col]]
 totals[col]=(len(a),max(map(abs,a)))
 assert totals[col][1]<=1
print('Maxima',totals)
foot=tsv(report/'页脚.tsv')
print('Button heights',Counter(x['height']for x in foot))
assert len(foot)==258 and all(ast.literal_eval(x['height'])==[40,40,40]for x in foot)
table=tsv(report/'截图清单.tsv')
for row in table:
 assert h(base/row['suite']/row['theme']/row['name'])==row['sha256']
assert len(table)==784 and len(set((row['theme'],row['suite'],row['name']) for row in table))==784
print('verified',len(table),'PNG checksums')

