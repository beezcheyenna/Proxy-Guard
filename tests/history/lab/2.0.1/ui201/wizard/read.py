if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib,json,csv,pathlib as pl,collections,re,struct,sys
P=pl.Path; W=P('wizard'); S=P('src/package/root')
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
def parse(f):return json.loads(f.read_text())
def read(f):
 return list(map(json.loads,f.read_text().splitlines()))if f.is_file() else []
def tab(file,*headers):
 h=(W/(file+'.tsv')).open('w',encoding='utf-8-sig')
 w=csv.writer(h,delimiter='\t');w.writerow(headers)
 return lambda *a:w.writerow(a)
setup=tab('实装','场景','固件','安装包','包 SHA256','核对 JS','核对语言','核对事件文件','隔离 VM 数','退出状态','记录')
measure=tab('对话框','场景','标识','页宽','可视宽','文字方向','按钮数','按钮交叠','宽度异常元素','文字长度估计超过控件','下拉已选文字','原图')
trans=tab('配置过程','场景','来源','时间 ms','类型','内容')
pics=tab('截图','场景','固件','语言','宽度','高度','标识','相对路径','SHA256')
verdict=tab('断言','场景','项目','实际值','期望值','结论')
parse_uci=lambda txt:dict(re.findall(r"option (enabled|mode|setup_complete|socks_port|client_auto_ports|schedule_enabled|schedule_start|schedule_end|schedule_utc_offset|proxy_client) '([^']*)'",txt))
def info(r):
 fw=r['fw'];d=P(r['path']);c=r['code'];m=r['meta'];kit=P(m['script'])
 for n,h in {'runner.py':m['runner'],**{n:h for n,h in m['kit'].items()if n.startswith(('guest/','ui/'))}}.items():
  assert sha(kit/n)==h,(n,c)
 pkg=next(k for k in m['kit']if k.endswith(('.apk','.ipk')))
 ph=sha(P('candidate')/pkg)
 assert ph==m['kit'][pkg] and ph in (d/fw/'verify.txt').read_text()
 assert m['kit']['proxy-guard-local.pem']==sha(P('candidate/proxy-guard-local.pem'))
 files=(d/fw/'resources.txt').read_text()
 js=list((S/'www/luci-static/resources').rglob('*.js'))
 lmo=list((S/'usr/lib/lua/luci/i18n').glob('proxy-guard.*.lmo'))
 assert len(js)==4 and len(lmo)==5
 for f in js:assert hashlib.sha256(f.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest()in files
 for f in [*lmo,S/'usr/lib/proxy-guard/fast-watch.uc']:assert sha(f) in files
 assert 'fresh' in (d/fw/'base.txt').read_text()
 assert '2.0.1' in files
 guests=[g for g in [fw,'browser']if g in m]
 for g in guests:
  x=m[g];cmd=x['command']
  assert cmd[cmd.index('-nic')+1]=='none' and '-nodefaults' in cmd
  assert all(cmd[i+1].startswith('stream,')and 'addr.type=unix' in cmd[i+1] for i,v in enumerate(cmd)if v=='-netdev')
  assert x['exit']==0 and 'extracted' in x
 assert not(P('staging')/d.name.split('-')[-1]).exists()
 setup(c,fw,pkg,ph,4,5,1,len(guests),'全部为 0',d)
 b=d/'browser/evidence';ev=read(b/'ui.jsonl')
 o={e['id']:e.get('value')for e in ev}
 reviews=[]
 for e in ev:
  if e.get('result'):verdict(c,e['id'],e.get('value'),e.get('expected'),e['result'])
  if e.get('result')=='review'or e['id']=='driver-error':
   reviews.append(e)
  if e['id'].endswith('.read'):
   z=e['value'];k=e['id'][:-5]
   rows=z['rows'];select=[t for t in rows if t['tag']=='SELECT']
   cuts=[t['id']for t in select if t['estimate'][0]>t['estimate'][1]+1]
   measure(c,k,z['page'],z['width'],z['dir'],len(z['buttons']),z['overlap'],[t['id'] or t['label'][:32]for t in rows if t['outside']],cuts,[t['label']for t in select],b/(k+'.png'))
 for f in sorted(b.glob('*.png')):
  assert f.read_bytes()[:8]==b'\x89PNG\r\n\x1a\n'
  width,height=struct.unpack('>II',f.read_bytes()[16:24])
  l=f.stem.split('-')[0]
  pics(c,fw,l if l in ['ru','en','ja','zh','fa']else'zh',width,height,f.stem,f,sha(f))
 rpc=read(b/'rpc.jsonl');click=read(b/'clicks.jsonl')
 t=d/fw/'evidence/timeline'
 sequence=[];revs=[];last=''
 if (t/'revisions').is_file():
  for line in (t/'revisions').read_text().splitlines():
   uptime,epoch,h=line.split()
   if last==h:continue
   last=h
   values=parse_uci((t/(uptime+'.uci')).read_text())
   revs.append([h,values]);sequence.append((int(epoch)*1000,'UCI','快照',dict(sha256=h,**values)))
 prev={}
 for row in rpc:
  key=row['svc']+'.'+row['fn']
  detail={k:v for k,v in row.items() if k not in ('at','svc','fn') and (v or k=='rc')}
  reduced={**detail,'trial':{k:v for k,v in detail.get('trial',{}).items()if not k.startswith('remaining')}}
  if prev.get(key)==reduced and row['fn'] in ('setup_info','status','changes','logs','api_credentials'):continue
  prev[key]=reduced
  sequence.append((row['at'],'RPC',key,detail))
 for row in click:sequence.append((row['at'],'点击',row.get('key',''),row['xy']))
 for when,source,key,data in sorted(sequence,key=lambda r:r[0]):
  trans(c,source,when,key.replace('\n',' '),json.dumps(data,ensure_ascii=False))
 tail=d/fw/'ui-after.txt'
 if tail.is_file():
  txt=tail.read_text();after=json.JSONDecoder().raw_decode(txt[txt.index('{'):])[0];actual=parse_uci(txt)
 else:after={};actual={}
 r.update(revisions=revs,settings=actual,active={k:after.get(k)for k in ('version','package_release','mode','phase','enabled','enforcement','stale','socks_port','schedule')},dialogs=sum(e['id'].endswith('.read')for e in ev),screens=len(list(b.glob('*.png'))),clicks=len(click),assertions=sum(e.get('result')=='match'for e in ev),reviews=reviews,errors=[e for e in ev if e['id']in ('http','js-error','driver-error')],done=o.get('complete'),trials=[dict(t,fn=e['fn'])for e in rpc if (t:=e.get('trial')) and t.get('phase')],rpcErrors=[e for e in rpc if e.get('rc')!=0 or e.get('x',{}).get('ok')==False])
 print(c,m['result'],r['assertions'],len(reviews),'reviews',r['dialogs'],'dialogs',r['screens'],'shots',len(click),'clicks',len(revs),'disk changes',r['active']['phase'],r['active']['enforcement'])
 for e in reviews[:8]:print('  ',str(e)[:285])
forcase=[]
for f in sorted(P('runs').glob('*/case.json')):
 m=parse(f)
 if not m['code'].startswith('wizard-'):continue
 if m['result']=='in-progress':print(m['code'],'in progress');continue
 r=dict(code=m['code'],path=str(f.parent),fw=m['fw'],result=m['result'],meta=m)
 info(r);del r['meta'];forcase.append(r)
(W/'summary.json').write_text(json.dumps(forcase,indent=1,ensure_ascii=False)+'\n')

