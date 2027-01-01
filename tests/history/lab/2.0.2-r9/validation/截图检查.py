if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,collections,re,hashlib
out=P(__file__).resolve().parent
base=out.parent/'output/playwright/wizard'
def records(p):
 return [json.loads(l) for l in p.read_text().splitlines() if l]
geometry=['系统\t步骤\t视口宽度\t触屏\t标识\t左端\t右端\t整组宽度\t框高\t按钮宽度\t按钮高度\t输入框与按钮间距\t页面溢出']
warn=[]
for fw in ('is24','ow24'):
 d=base/fw
 root=next((out/'r9/vm/runs').glob('*-'+fw+'-none-wizard-*'))/fw
 frames=records(d/'geometry.jsonl')
 events=records(d/'ui.jsonl')
 assert (root/'after.txt').read_text().splitlines()[0]==(root/'install.txt').read_text().splitlines()[-1]
 assert 'Version: 2.0.2-9' in (root/'install.txt').read_text() and 'Not found' not in (root/'install.txt').read_text()
 if fw=='is24':assert (root/'previous.txt').read_text().splitlines()[-1]==(root/'after.txt').read_text().splitlines()[0]
 checks=[e for e in events if e.get('result')=='review' or e['id'] in ('js-error','left-edge')]
 print(fw,len(list(d.glob('*.png'))),'screenshots',len(frames),'views',len([e for e in events if e['id'].startswith('check-')]),'checks')
 for c in checks:print(c['id'],c['value'],c.get('detail',''))
 for e in events:
  if e.get('result')=='review' or e['id']=='left-edge' and not e['value']:warn.append(e['id'])
  if e['id']=='js-error' and 'proxy-guard' in e.get('detail',''):warn.append(e['id'])
 if not any(e['id']=='complete' and e['value'] for e in events):warn.append('incomplete')
 deltas=[abs(item['deltaY']) for e in events if e['id'].startswith('align-') for item in e['value']]
 print('Checkboxes',len(deltas),'max deviation',max(deltas))
 if len(deltas)!=100 or max(deltas)>1:warn.append('checkbox')
 for f in frames:
  name=f['id']; stage=name.split('-')[1]; touch='touch-' in name
  if f['over']>1:warn.append(('overflow',name,f['over']))
  rows=f['rows']
  if rows and any(max(row['box'][i] for row in rows)-min(row['box'][i] for row in rows)>.5 for i in [0,2,4]):
   warn.append(('column',name))
  for n,row in enumerate(rows):
   label=row['key']; x,y,w,h,right=row['box']
   fx,fy,fwid,fh,fright=row['field']
   gap=0
   if row['button']:
    bx,by,bw,bh,br=row['button']
    gap=round(bx-fright,2)
    if abs(by-fy)>.5 or abs(br-right)>.5 or abs(gap)>.5:warn.append(('gap',name,label,gap))
   elif row['remove']:
    bw,bh=[float(v.replace('px','')) for v in row['remove'][:2]]
   else:bw=bh=0
   if (bw and (abs(bw-40)>.5 or abs(bh-42)>.5)) or abs(fh-42)>.5 or abs(h-42)>.5 or (f['innerWidth']==1440 and abs(w-340)>.5):
    warn.append(('size',name,label,w,h,fh,bw,bh))
   geometry.append('\t'.join(map(str,[fw,stage,f['innerWidth'],touch,label,x,right,w,fh,bw,bh,gap,f['over']])))
  if rows and (f['innerWidth']==1440 or touch):print(name,len(rows),'rows',sorted(set(row['box'][2] for row in rows)), sorted(set(row['field'][3] for row in rows)))
 if len(frames)!=60 or {f["innerWidth"] for f in frames}!={320,390,465,560,561,600,601,768,1440}:warn.append('incomplete frames')
(out/'输入框测量.tsv').write_text('\n'.join(geometry)+'\n')
saved=base.parent/'save/is24'
saverec=next((out/'r9/vm/runs').glob('*-is24-none-save-*'))/'is24'
assert records(saved/'ui.jsonl')[-1]['id']=='complete'
assert (saverec/'saved.txt').read_text().splitlines()==['enabled=0','setup_complete=1','mode=monitor','socks_port=1088','sources4=10.77.0.42/32','ipv6_protect=1','sources6=fd77:88::1/128 fd77:88::2/128','local4=10.77.0.0/24','local6=fd77:88::/64','proxy_ports=1070 1111 1112','dns_ports=53 5353']
print('PASS verified saved configuration')
print('Measured rows',len(geometry)-1,'inconsistent samples',len(warn))
print(*warn[:12],sep='\n')
assert not warn
