if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json, hashlib, csv, math, sys, collections, struct, zlib
base=P('output/playwright')
reports=P('checks')
issues=[]
def check(cond,*info):
 if not cond:
  issues.append((fw,case,*info))
  if len(issues)<=14:print('CHECK',fw,case,*info)
def rows(f):return [json.loads(l)for l in f.read_text().splitlines() if l.strip()]
def hashfile(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def png(p):
 data=p.read_bytes()
 assert data[:8]==b'\x89PNG\r\n\x1a\n'
 i=8
 while i<len(data):
  length=int.from_bytes(data[i:i+4],'big')
  kind=data[i+4:i+8];block=data[i+4:i+8+length]
  assert zlib.crc32(block)==int.from_bytes(data[i+length+8:i+length+12],'big'),p
  i+=length+12
 assert i==len(data) and kind==b'IEND'
 return struct.unpack('>II',data[16:24])
def tsv(file,data):
 with (reports/file).open('w')as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(data)
tallies=collections.Counter()
facts=[('firmware','suite','events','assertions','screenshots','state')]
controls=[('firmware','suite','sample','option','separator','padStart','padEnd','centerError','noteOffset','mobileGap')]
buttons=[('firmware','suite','sample','button','height','textOffset','overflowX','overflowY')]
flags=[('firmware','sample','control','deviation')]
footers=[('firmware','sample','labels','height','top','overflow')]
images=[('theme','suite','name','width','height','sha256')]
raw='enabled=0\nsetup_complete=1\nmode=monitor\nsocks_port=1088\nsources4=10.77.0.42/32\nipv6_protect=1\nsources6=fd77:88::1/128 fd77:88::2/128\nlocal4=10.77.0.0/24\nlocal6=fd77:88::/64\nproxy_ports=1070 1111 1112\ndns_ports=53 5353'
cases=('pilot','timing','wizard','forms','langs','dialogs','active','save','display','words','phone','states')
prelim='--partial' in sys.argv
for fw in ['is24','ow24']:
 for case in cases:
  folder=base/case/fw
  if prelim and not (folder/'ui.jsonl').exists():continue
  g=reports/'guest'/case/fw
  manifest=json.loads((g/'case.json').read_text())
  assert manifest['variant']=='2.0.2-r16'
  actual='touch' if case=='phone' else 'repeat' if (fw,case)==('is24','active') else case
  assert actual in manifest['suites']
  steps={k[0]:k[3] for k in rows(g/'steps.jsonl')}
  assert steps[actual+'-tail.txt']==0
  if manifest['result']!='executed':
   assert fw=='is24' and manifest['scenario']=='timing' and case in ('timing','dialogs','langs')
   assert manifest['result']=='incomplete' and steps['active-tail.txt']==1
   assert all(steps[x+'-tail.txt']==0 for x in ('timing','dialogs','langs'))
   assert 'TimeoutError: locator.screenshot' in manifest['error']
  else:assert manifest.get('verified')
  for vm in (fw,'browser'):
   args=manifest[vm]['command']
   assert args[args.index('-nic')+1]=='none'
   assert args.count('-netdev')==1 and 'addr.type=unix' in args[args.index('-netdev')+1]
   assert manifest[vm]['exit']==0
  clean=(g/'clean.txt').read_text()
  assert '2.0.2-16_x86_64.ipk: OK' in clean and "DISTRIB_RELEASE='24.10.8'" in clean
  installed=(g/'install.txt').read_text()
  assert 'Version: 2.0.2-16' in installed and 'Not found' not in installed
  if case not in ['active','save','phone']:assert (g/'after.txt').read_text().splitlines()[0]==installed.splitlines()[-1]
  if case=='pilot':
   assert (g/'previous.txt').read_text().splitlines()[-1]==installed.splitlines()[-1]
   assert 'from 2.0.2-15 to 2.0.2-16' in installed
  assert next(x['r16'] for x in csv.DictReader((reports/'package.tsv').open(),delimiter='\t')if x['path'].endswith('proxy_guard_setup.js')) in installed
  if case=='save':assert (g/'saved.txt').read_text().strip()==raw
  logs=rows(folder/'ui.jsonl')
  check(any(v['id']=='complete' and v['value'] is True for v in logs),'browser incomplete')
  for i,v in enumerate(logs):
   name=v['id'];value=v.get('value')
   if name=='http' and value==403 and v.get('detail')=='/cgi-bin/luci/':continue
   if name=='js-error' and fw=='ow24' and 'uci/get failed with error -32002' in str(value) and v.get('detail','') in ('/cgi-bin/luci/','') and logs[i+1]['id'].startswith('land-'):continue
   check(name not in ['http','js-error','layout-failed','driver-error'] and not name.startswith(('error.','miss-','miss.','hidden-','skip-private-')) and v.get('result')!='review',name,str(value)[:78])
   if name in ('failures','issues'):check(not value,name)
   if name=='alerts':
    known=['未设置密码！ 尚未设置密码。请设置管理员密码以保护此设备。 转到密码配置…']
    observed=[' '.join(t.split())for t in value]
    check(not observed or (fw=='is24' and observed==known),name,observed)
   if name=='left-edge':check(value is True,'list remove')
   if name=='revision':check(value=='2.0.2 (r16)','revision')
   if name=='meta' and isinstance(value,dict):check(value['version']=='2.0.2 (r16)','meta')
   if name.startswith('geometry.') and case=='dialogs':
    check(value['dims'][0]==value['dims'][2],name,'page overflow')
    for item in value['items']:
     if item['tag']in ('BUTTON','A'):check(max(item['overflow'])<=1,name,'dialog action overflow')
   if name.startswith('geometry.') and case in ('active','phone'):
    check(value['overflow']==0 and not value['hasSecret'],name,'overflow or unmasked content')
    for item in value['children']:
     if 'button' in item['id']:check(max(item['clip'])<=1,name,'action clipped')
  if case in ('active','phone'):
   for k in ('service-confirmed','service-restored','uuid-copy-actual-1440','uuid-copy-actual-390'):
    check(any(q['id']==k and q['result']=='match' for q in logs),k)
  if case=='phone':
   for action in ('service-restored','reloaded-restored','service-applying-guard','credential-ready-restored'):
    check(sum(q['id']==action and q.get('result')=='match'for q in logs)==2,action,'expected two restorations')
  if case=='forms':
   for w in [390,1440]:
    for k in ('split-','menu-position-','menu-flat-'):
     check(any(q['id']==k+str(w) and q.get('result')=='match' for q in logs),'apply menu',k,w)

  if case=='pilot':
   assert len([k for k in logs if k['id'] in ['menu.390','menu.1440'] and k['result']=='match'])==2
   for r in logs:
    if r['id'].startswith('menu.sample.'):
     v=r['value']
     print(fw,r['id'],v)
     assert v['inside'] and v['flat'] and v['seen']
     if r['id'].endswith('.390'):assert v['up']
     assert v['bg']!='rgb(13, 70, 161)'
  if case=='states':
   for event,number in [('content.',20),('type.',20),('enabled.',20),('geometry.',60)]:
    check(len([k for k in logs if k['id'].startswith(event)])==number,'missing',event)
   check(next(k['value'] for k in logs if k['id']=='live-return')==['alert-message notice',13],'live return')
  if case=='words':
   check(len([k for k in logs if k['id'].startswith('lines.')])==125,'missing word samples')
  if case=='display':
   for q in logs:
    if q['id'].startswith('small.'):
     v=q['value']
     check(not v['overflow'] and not v['cut'],q['id'],v)

   for event,number in [('content.',17),('type.',17),('tap.',21),('geometry.',51)]:
    check(len([k for k in logs if k['id'].startswith(event)])==number,'missing',event)
   print(fw,'native UI',next(k['value']for k in logs if k['id']=='native-label'))
  if case=='wizard':
   delta=[abs(y['deltaY'])for x in logs if x['id'].startswith('align-')for y in x['value']]
   check(len(delta)==100 and max(delta)<=1,'checkbox count/offset',len(delta),max(delta,default=0))
   print(fw,'checkboxes',len(delta),'max delta',max(delta,default=None))
   a=rows(folder/'geometry.jsonl')
   check(len(a)==60,'wizard frames',len(a))
   for view in a:
    check(not view['over'],view['id'],'overflow')
    for i in [0,2,4]:
     positions=[r['box'][i] for r in view['rows']]
     if positions:check(max(positions)-min(positions)<1,view['id'],'inconsistent field edges')
    for r in view['rows']:
     box=r['box'];valid=abs(r['field'][3]-42)<1 and abs(box[3]-42)<1
     if r['button']:valid &= abs(r['button'][0]-r['field'][4])<1 and abs(r['button'][3]-42)<1 and abs(r['button'][2]-40)<1
     if view['innerWidth']==1440:valid &= abs(box[2]-340)<1
     check(valid,view['id'],r['key'],'field alignment')
     tallies['fields']+=1
  if case in ['forms','langs']:
   a=rows(folder/'geometry.jsonl')
   check(len(a)==(101 if case=='forms' else 28),'missing form frames',len(a))
   check(set(x['active'] for x in a)==set('general scope connection schedule fast health api'.split()),'missing tabs')
   for v in a:
    sample=v['id']
    check(v['over']==0 and not v['cut'],sample,'overflow or clipping',str(v['cut'])[:55])
    for name,label,box,*_ in v['ui']['flags']:
     diff=round(label[1]+label[3]/2-box[1]-box[3]/2,2)
     check(abs(diff)<=1,sample,name,'checkbox delta',diff)
     flags.append((fw,sample,name,diff))
    foot=next(x for x in v['fields']if x['name']=='cbi-page-actions')['cs']
    for c in foot:
     check(max(c['ov'])<=1,sample,'footer overflow',c['t'],c['ov'])
    for c in foot:
     for other in foot:
      if abs(c['b'][1]-other['b'][1])<12:
       check(abs(c['b'][3]-other['b'][3])<1 and abs(c['b'][1]-other['b'][1])<1,sample,'footer height',c['b'][3],other['b'][3])
    footers.append([fw,sample,' / '.join(x['t']for x in foot),[x['b'][3] for x in foot],[x['b'][1]for x in foot],max(max(x['ov']) for x in foot)])
  if (folder/'flat.jsonl').is_file():
   for v in rows(folder/'flat.jsonl'):
    check(not v['raised'],v['id'],'shadow',v['raised'][:1])
    for kind,rule,pt,pb,delta,hint,h,key,gap in v['opts']:
     check(rule=='1px' and min(pt,pb)>=(7 if kind=='TR' else 9),v['id'],key,'separator or spacing')
     check(abs(delta or 0)<=1 and abs(hint or 0)<=1 and (gap is None or gap>=5),v['id'],key,'alignment',delta,hint,gap)
     if case in ('langs','wizard')and (case=='wizard' or '-wizard-' in v['id']):
      controls.append([fw,case,v['id'],key,rule,pt,pb,delta,hint,gap])
    for cls,title,y,shadow,textshadow,bg,xover,yover,h,*_ in v['buttons']:
     check(abs(y)<=1 and max(xover,yover)<=1 and shadow==textshadow==bg=='none',v['id'],'button',title,y,shadow,bg,xover,yover)
     check('rgb(13, 70, 161)' not in _,v['id'],'dark blue button',title)
     if len(_)>=2:
      fg,basecolor=_
      check(fg!=basecolor and not(fg=='rgb(255, 255, 255)' and basecolor in ('rgba(0, 0, 0, 0)','rgb(255, 255, 255)')),v['id'],'invisible button text',title,fg,basecolor)
      if 'important' in cls and 'cbi-button-action' in cls:
       want={'is24':'rgb(94, 114, 228)','ow24':'rgb(21, 100, 192)'}[fw]
       check(basecolor==want and fg=='rgb(255, 255, 255)',v['id'],'diagnostic action',title,fg,basecolor)
       tallies[fw+'-diagnostic-actions']+=1

     buttons.append([fw,case,v['id'],title,h,y,xover,yover])
  if (folder/'effects.jsonl').exists():
   visual=rows(folder/'effects.jsonl')
   effects=set(k for x in visual for k in x['out'])
   check(not effects,'shadow or gradient',sorted(effects)[:8])
  if case=='dialogs':check(tallies[fw+'-diagnostic-actions']>=4,'missing diagnostic buttons')
  pngs=sorted(folder.glob('*.png'))
  for f in pngs:
   w,h=png(f);images.append([fw,case,f.name,w,h,hashfile(f)])
  check(len(pngs)>=2,'missing screenshots')
  n=sum(q.get('result')=='match' for q in logs)
  facts.append([fw,case,len(logs),n,len(pngs),'valid step in partial run' if manifest['result']!='executed' else 'executed'])
  tallies['assertions']+=n
  print(fw,case,n,'matched',len(pngs),'PNGs')
tsv('控件对齐.tsv',controls);tsv('按钮文字.tsv',buttons);tsv('页脚.tsv',footers);tsv('复选框.tsv',flags);tsv('复测清单.tsv',facts);tsv('截图清单.tsv',images)
print('Totals',dict(tallies),'frames',len(facts)-1,'images',len(images)-1,'checks',len(flags)-1,'buttons',len(buttons)-1,'wizard',len(controls)-1,'footers',len(footers)-1)
(reports/'exceptions.json').write_text(json.dumps(issues,ensure_ascii=False,indent=1))
print('Exceptions',len(issues))
assert not issues
