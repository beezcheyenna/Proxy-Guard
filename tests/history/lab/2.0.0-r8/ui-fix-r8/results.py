if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,hashlib,sys,datetime,collections
v=sys.argv[1]
def table(name,fields):
 out=csv.writer(open('analysis/'+name,'w',encoding='utf-8-sig',newline=''))
 out.writerow(fields.split());return out.writerow
cases=table('用例.csv','编号 执行阶段 固件 版本 散列核对 资源模式 浏览器完成 断言数 需复核 证据')
issues=table('专项.csv','组 检查 实测值 断言 事件记录')
fix=table('布局变化.csv','系统 语言 宽度 改动 横滚或按钮间距 实测 原图')
file_sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text());fw=m['fw'];r=p.parent;label=m['code']
 log=r/'browser/evidence/ui.jsonl'
 data=[json.loads(s)for s in log.open()] if log.is_file() else []
 f=r/fw;s=(f/'ui-fixed.txt').read_text()if (f/'ui-fixed.txt').is_file()else''
 status='incomplete'
 if s:
  assert all(h+'  '+name in s for name,h in m['patched_resources'].items()),label
  status='js matches'
 mode=(f/'ui-modes.txt').read_text().count('-rw-r--r--')if(f/'ui-modes.txt').is_file()else 0
 review=[e['id']for e in data if e.get('result')=='review' or e.get('id')=='driver-error']
 d={e['id']:e['value']for e in data}
 cases([label,m['result'],fw,m.get('installed_line'),status,mode,d.get('complete'),sum(e.get('result')=='match'for e in data),' '.join(review),r])
 if mode!=4:continue
 for e in data:
  k=e['id'];z=e['value'];folder=log.parent
  if k.startswith('geometry.'):continue
  if k.startswith(('banner-',))and k.endswith('.web'):
   fix([fw,k[7:9],z['w'],'草稿提示及目标',z['dx'],[(a['full'],a['rect'][0]+float(a['remove'][3][:-2]))for a in z['links']],folder/(k[:-4]+'-targets.png')])
  elif '-actions-'in k and k[:3]in('ja-','ru-'):
   fix([fw,k[:2],k.split('-')[-1],'页尾按钮','',[(a['label'],a['width'],a['hit'])for a in z],folder/(k+'.png')])
  elif k.startswith('pair.')and isinstance(z,dict)and len(z.get('buttons',[]))==2:
   u,w=z['buttons'];a,b,c,h=u['box'];x,y,i,j=w['box'];gap=round(max(y-b-h,x-a-c),2)
   fix([fw,'en',k.split('.')[-1],k,gap,[u['box'],w['box']],folder/(k.replace('.','-')+'.png')])
  if e.get('result')=='review' or k.startswith(('toggle.','test.','dns.','hidden-','public.','web.','redraw-','invalid.','log.click','edge.scope','edge.connection','edge.general','template.','raw.','native.','action.native','zoom.readback','reset.','save.','delete.','plus.','explicit.','raw-')):
   issues([label,k,str(z)[:460],e.get('result'),log])
