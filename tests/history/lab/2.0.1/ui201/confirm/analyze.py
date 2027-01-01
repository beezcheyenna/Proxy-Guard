if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,csv,re,collections,json,sys,os
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
read=lambda f:[json.loads(s)for s in f.read_text().splitlines()if s]
def tab(f,colnames):
 w=csv.writer((P('confirm')/f).open('w',newline='',encoding='utf-8-sig'),delimiter='\t')
 w.writerow(colnames.split())
 return w.writerow
l=tab('checks.tsv','组 系统 条件 结果 实测 比较 备注 证据')
m=tab('summary.tsv','组 版本 固件 语言与宽度 预期符合 待核查 调用异常 事件 更新前后配置一致 登录提示 模拟官方请求数 原始记录')
a=tab('shots.tsv','组 固件 语言 宽度 名称 宽 高 SHA256 相对路径')
q=tab('layouts.tsv','组 固件 语言 名称 方向 文档宽 视口宽 横滚 上下 高宽信息 重叠 结论')
summary={}
manifest=json.loads(P('checks/r2.json').read_text())
assert manifest['sha']==sha(P('candidate/SHA256SUMS'))==P('checks/locked.sha256').read_text().strip()
assert sha(P('source.sha256'))=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
for case in sorted(P('runs').glob('*/case.json')):
 o=json.loads(case.read_text());k=o['code']
 if not k.startswith('confirm-'):continue
 r=case.parent;fw=o['fw'];s=r/fw;b=r/'browser/evidence';f=b/'ui.jsonl';kit=P(o['script'])
 print(k,fw,o['args'],o['result'],r)
 if o['result']!='executed':continue
 assert o['profile']=='2.0.1-2'
 assert o['runner']==sha(kit/'runner.py')
 for path,h in o['kit'].items():
  if path.startswith(('guest/','ui/')):assert sha(kit/path)==h,path
  if path.endswith(('.ipk','.apk','.pem')) and path in manifest['items']:assert manifest['items'][path]==h
 for x in (o[fw],o['browser']):assert x['exit']==0
 status=json.loads((s/'evidence/factory.json').read_text())
 assert (status['version'],status['package_release'],status['enabled'])==('2.0.1',2,False)
 pre,post=[(s/('ui-'+p+'.txt')).read_text()for p in ['before','after']]
 digest=lambda s:re.findall(r'([0-9a-f]{64}) +/etc/config/proxy_guard',s)[0]
 unch=digest(pre)==digest(post)
 http=read(s/'evidence/https-begin.jsonl') if (s/'evidence/https-begin.jsonl').exists()else []
 hits=collections.Counter(i['host']for i in http)
 ev=read(f)
 e={v['id']:v for v in ev}
 assert not re.search(r'\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|[0-9a-f]{32}',f.read_text(),re.I)
 assert e['complete']['value']
 tags=collections.Counter(i.get('result')for i in ev)
 fmt=lambda v:''if v is None else json.dumps(v,ensure_ascii=False,separators=(',',':'))
 for i in ev:
  name=i['id'];z=i.get('result')
  l([k,fw,name,z,*[fmt(i.get(v)) for v in ['value','expected','detail']],f])
  if name.endswith('.layout')and i.get('detail',{}).get('legs'):
   d=i['detail'];q([k,fw,name.split('.')[0],name,d['dir'],d['doc'],d['width'],d['wide'],d['body'],fmt(d['legs']),d['overlap'],z])
  if z=='review' or name=='driver-error':
   print('REVIEW',name,fmt(i.get('value'))[:105],fmt(i.get('expected'))[:100],fmt(i.get('detail'))[:126])
 locale={arg.split('-')[0]:arg.split('_')[-1] for arg in o['args']}
 for path in sorted(b.glob('*.png')):
  lang,step=path.stem.split('-',1);data=path.read_bytes()
  assert data[:8]==b'\x89PNG\r\n\x1a\n'
  a([k,fw,lang,locale[lang],step,int.from_bytes(data[16:20],'big'),int.from_bytes(data[20:24],'big'),sha(path),path])
 errs=[i for i in ev if i['id'] in ['js-error','http','driver-error']]
 line=[k,o['profile'],fw,' '.join(o['args']),tags['match'],tags['review'],sum(i['id']=='driver-error'for i in ev),len(ev),unch,len(errs),hits['hb.pghb.app'],f]
 m(line)
 print(line[:-1], 'hosts',dict(hits))
 summary[k]=dict(fw=fw,root=str(r),targets=o['args'],matches=tags['match'],reviews=tags['review'],unchanged=unch,shots=len(list(b.glob('*.png'))),hosts=dict(hits),issues=[i['id']for i in ev if i.get('result')=='review'],observations=errs)
P('confirm/results.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2))

