if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,re,csv,hashlib,collections
def read(path):
 return [json.loads(s)for s in path.read_text().splitlines()]
def save(name,headers,rows):
 with open('status/'+name,'w',encoding='utf-8-sig',newline='')as f:
  w=csv.writer(f,delimiter='\t');w.writerow(headers.split());w.writerows(rows)
results=json.loads(P('status/results.json').read_text())
matches=[];events=[];shots=[];diffs=[]
langmap={'en':'en','zh':'zh','ru':'ru','fa':'fa','ja':'ja'}
loc=P("src/package/i18n")
tables={'zh':{},'en':{},'ja':{},'fa':{},'ru':{}}
for row in (loc/'messages.tsv').read_text().splitlines():
 if row.startswith('#')or not row:continue
 zh,en,ja=row.split('\t')[:3]
 for lang,term in [('zh',zh),('en',en),('ja',ja)]:tables[lang][zh]=term
for lang in ('ru','fa'):
 tx=json.loads((loc/(lang+'.json')).read_text())
 tables[lang]={zh:tx.get(en,en)for zh,en in tables['en'].items()}
for key,v in results.items():
 r=P(v['dir']);guest=r/'ow25/evidence';web=r/'browser/evidence'
 if not (guest/'stages.jsonl').exists():continue
 stages=read(guest/'stages.jsonl');log=read(web/'ui.jsonl')
 browser={k['id']:k['value'] for k in log}
 terms=collections.defaultdict(set)
 for name,s in browser.items():
  if not name.startswith('panel.') or not s['log']:continue
  part=name[6:]
  lang=langmap.get(part.split('-')[0],'zh' if part!='pre' else 'en')
  for line in s['log'][0].splitlines():
   if not line.strip() or not re.search(r'\[(?:error|notice|info|warning|debug)\]',line):continue
   normalized=re.sub(r'^.*?\[(?:error|notice|info|warning|debug)\]\s*','',line)
   if normalized not in terms[lang]:
    terms[lang].add(normalized)
    events.append([key,lang,part,normalized,'../'+str(web/'ui.jsonl')])
  markers=[tables[lang][z]for z in ('定时保护窗口 ','代理探测已通过，等待快速保护确认放行')]
  bad=[x for x in s['log'][0].splitlines()if any(m in x for m in markers) or re.search('敏感观察|快速保护|定时保护|service protection to confirm access|Scheduled protection window|setTime|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-',x)]
  bad+=[x for x in s['log'][0].splitlines()if lang in ('en','ru','fa') and re.search('[一-鿿]',x)]
  if bad:diffs.append([key,lang,part,bad,'../'+str(web/'ui.jsonl')])
 for stage in stages:
  phase=stage['name'];s=stage['state'];rpcs=s['block_reasons']or []
  p={'beforewindow':'en-beforewindow','window':'en-window','windowzh':'zh-window','resumed':'zh-resumed','resumedfinal':'ru-resumedfinal'}.get(phase,phase)
  t=browser.get('panel.'+p)
  if not t:continue
  lang=langmap.get(p.split('-')[0],'zh')
  tx=tables[lang].__getitem__
  fields=dict(t['rows'])
  col=['外网访问状态','最近一次 HTTPS 连通性检测','正在阻断外网的原因','当前运行状态','恢复联网还需满足的条件']
  a,b,c,d,e=[fields.get(tx(k),'')for k in col]
  blocked=s.get('enforcement')=='blocked'
  expected={'allowing':'外网访问已放行','blocked':'外网访问已阻断','off':'仅监测，不设置联网限制'}
  expectedrow={'allowing':'本插件当前允许受保护设备访问外网','blocked':'本插件正在阻断受保护设备的外网访问','off':'未启用阻断'}
  https=s['heartbeat']['connectivity_ok']
  chk='缺少当期心跳' if https is None else ('网页标为过期' if tx(' · 检测结果已过期，等待更新') in b else '有当期心跳')
  valid={'mode':stage['mode']==s['mode'],'access':tx(expected[s['enforcement']])==t['h'],'text':tx(expectedrow[s['enforcement']])==a,'reasons':bool(c)==blocked,'multi':(len(rpcs)>1)==(tx('所有阻断原因都解除后才能恢复联网。') in e),'echo':stage['paths']==(['silent']*4 if blocked else ['proxy','proxy','direct','direct'])}
  if https is not None:valid['https']=b.startswith(tx('通过' if https else '失败'))
  if 'exit_mismatch' in rpcs and 'connectivity' in rpcs:
   valid['bothReasons']=all(tx(z) in c for z in ['出口 IPv4 曾不符，等待匹配的地址','连通性检测失败'])
  fail=[k for k,v in valid.items()if not v]
  matches.append([key,phase,stage['mode'],s['enforcement'],s['heartbeat']['connectivity_ok'],chk,rpcs,t['h'],a,b,c,d,e,stage['paths'],','.join(fail)if fail else'通过','../'+str(web/(p+'-panel.png'))])
 print(key,'event counts',{l:len(t)for l,t in terms.items()})
print('paired',len(matches),'problems',[(r[0],r[1],r[-2])for r in matches if r[-2]!='通过'])
for lang in langmap:
 msgs=[r[3] for r in events if r[1]==lang]
 print(lang,len(msgs),[s[:125]for s in msgs if re.search('快速保护|定时保护|敏感观察|service protection to confirm access|Scheduled protection window',s)][:10])
save('访问比对.tsv','组 阶段 UCI模式 实际控制 心跳HTTPS 心跳观测 RPC原因 页面标题 访问 最近HTTPS 阻断理由 运行 恢复条件 双栈四路 结果 局部截图',matches)
save('五语事件.tsv','组 语言 首次可见阶段 文案 证据',events)
save('旧词观察.tsv','组 语言 阶段 旧词或异语样例 证据',diffs)
