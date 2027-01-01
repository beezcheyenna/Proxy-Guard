if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pair import *
def loadtsv(n):
 with open('status/'+n,encoding='utf-8-sig') as f:return list(csv.DictReader(f,delimiter='\t'))
def translated(tx,source):
 suffix='（仅监测，未阻断）' if source.endswith('（仅监测，未阻断）') else ''
 base=source.removesuffix(suffix)
 if suffix and base=='代理探测已通过，等待快速保护确认放行':base='代理检测正常'
 if base.startswith('定时保护窗口 '):
  orig=base.split(' ',1)[1].split('（',1)
  return tx['定时保护窗口 ']+orig[0]+tx['（']+orig[1].split('）',1)[0]+tx['），局域网和 DNS 保留']
 return tx.get(base,base)+tx.get(suffix,suffix)
seen=set();rows=[]
for row in loadtsv('事件原文.tsv'):
 key=row['组'];typ=row['事件'];raw=row['原文']
 if not (typ.startswith('fast_') or typ in ('healthy','schedule')):continue
 if (key,typ,raw) in seen:continue
 seen.add((key,typ,raw))
 for lang in sorted(set(e[1]for e in events if e[0]==key)):
  subset=[e for e in events if e[0]==key and e[1]==lang]
  observed_source=raw
  shown_base={'定时保护结束，使用已验证的代理状态并进入敏感观察':'定时断网结束，代理已通过验证'}.get(raw,raw)
  expect=translated(tables[lang],shown_base)
  initial=translated(tables[lang],observed_source)
  raw_seen='出现' if any(e[3]==initial for e in subset)else '未匹配'

  find=next((e for e in subset if e[3]==expect),None)
  rows.append([key,typ,raw,lang,expect,'出现'if find else'未匹配',find[2]if find else'-',row['记录'],subset[0][-1],initial,raw_seen])
print('event checks',collections.Counter((v[0],v[5])for v in rows))
for v in rows:
 if v[5]!='出现':print('unmatched',v[:5])
save('事件比对.tsv','组 事件 原始文案 语言 含结束事件兼容映射的预期 实际显示 首次出现位置 事件来源 页面来源 不做结束事件兼容映射时的预期 不做结束事件兼容映射时的结果',rows)

checks=[]
for key,v in results.items():
 if v['result']!='executed':continue
 web=P(v['dir'])/'browser/evidence'
 data=read(web/'ui.jsonl')
 panels={r['id'][6:]:r['value']for r in data if r['id'].startswith('panel.')}
 if not key.startswith('status-multi'):continue
 for name,mobile in panels.items():
  if not name.endswith('-360'):continue
  regular=panels[name.removesuffix('-360')]
  lang=langmap.get(name.split('-')[0],'zh')
  tx=tables[lang].__getitem__
  left,right=[dict(x['rows'])for x in [regular,mobile]]
  for zh in ['外网访问状态','最近一次 HTTPS 连通性检测','正在阻断外网的原因','当前运行状态','恢复联网还需满足的条件','检测到的代理出口']:
   label=tx(zh)
   f=lambda v:v.split(' · ')[0] if zh=='最近一次 HTTPS 连通性检测'else v
   a,b=f(left.get(label,'')),f(right.get(label,''))
   verdict='一致' if a==b and (a or zh=='正在阻断外网的原因' and name in ['good-360','restored-360'])else '观察'
   checks.append([key,lang,name,zh,a,b,verdict,'../'+str(web/'ui.jsonl')])
save('宽度比对.tsv','组 语言 阶段 字段 1440像素 360像素 结果 证据',checks)
print('widths',collections.Counter(x[-2]for x in checks))
for x in checks:
 if x[-2]!='一致':print('review widths',x[:6])
