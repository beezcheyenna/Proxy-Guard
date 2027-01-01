"""Verify and summarize two small isolated follow-ups without changing guest state."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from lab import *
from collections import Counter
B=O/'controls'
def read(f):return json.loads(f.read_text())
rawcode=sha(D/'source/package/root/usr/lib/proxy-guard/udp.lua')
rows=[]
for mf in sorted(B.glob('is25-udp-*/manifest.json')):
 m=read(mf)
 if not m.get('stopped') or not m['ok']:continue
 assert m['powered_off'] and m['kvm']['enabled'] and not m.get('capture_error') and not m.get('export_error')
 e=mf.parent/'evidence'
 log=(e/'control.log').read_text()
 assert rawcode in log
 paced='-paced-' in m['id'];client='pwsr' if '-pwsr-' in m['id']else'p2s'
 driver=D/'timing'/('udp-paced' if paced else 'udp-watch')
 for k in ('watch.py','start.sh','check.lua'):assert sha(e/k)==sha(driver/k)
 data=[l.split()for l in(e/'probe.tsv').read_text().splitlines()]
 assert len(data)==(1100 if paced else 1400)
 groups={};qs=[];counts={};mismatches=[]
 for part in ['gateway','peer']:
  rec=(e/(part+'.tsv')).read_text().splitlines()
  assert rec[-1].startswith('end')
  for l in rec[:-1]:
   t,dev,direction,ident=l.split()
   key='-'.join((part,dev,direction))
   groups.setdefault(key,[]).append((float(t),int(ident)))
 counts={k:len(v) for k,v in groups.items()}
 keys=['gateway-lo-question','peer-pgwan1-question','peer-lo-question','peer-lo-answer','gateway-pgwan0-answer','gateway-lo-answer']
 assert set(groups)==set(keys)
 start=groups[keys[0]];assert len(start)==len(data)
 assert all(a[1]==b[1] for a,b in zip(start,groups[keys[1]])) and len(start)==len(groups[keys[1]])
 good=[pkt[1]for pkt,p in zip(start,data)if p[3]=='passed']
 for key in keys[2:]:
  if good!=[r[1]for r in groups[key]]:mismatches.append(key)
 for i,(p,first) in enumerate(zip(data,start),1):
  assert int(p[0])==i
  if p[3]!='passed':
   ids=[key for key in keys if any(ident==first[1] and first[0]-.03<=ts<=float(p[2])+.02 for ts,ident in groups[key])]
   qs.append(dict(index=i,start=first[0],dns_id=first[1],code=p[3],time_ms=int(p[4]),seen=ids))
 elapsed=round(float(data[-1][2])-float(data[0][1]),3)
 assert (paced and elapsed>87.9 and 'invalid number'not in log)or(not paced and log.count('invalid number')==len(data))
 backend=sum('accepted udp:9.9.9.9:53'in x for x in (e/'backend.log').read_text().splitlines())
 rows.append(dict(id=m['id'],client=client,paced=paced,total=len(data),elapsed=elapsed,ok=len(good),failed=qs,counts=counts,backend_accept_lines=backend,path_mismatches=mismatches))
hp=next(B.glob('is25-hp-control-sample-*/manifest.json'));h=read(hp)
assert h['ok'] and h['powered_off'] and h['kvm']['enabled'] and 'still-no-guard' in (hp.parent/'init.txt').read_text()
txt=(hp.parent/'evidence/control.log').read_text()
assert txt.count('SAMPLE round=')==8 and 'completed-clean'in txt and txt.count('rc=0 gone=1')==8
assert len(set((r['client'],r['paced'])for r in rows))==len(rows)
result=dict(homeproxy=h['id'],homeproxy_clean_stops=8,udp=rows,sha256=rawcode,utc=now())
save(B/'controls.json',result)
print('HomeProxy',h['id'],8)
for r in rows:print(r['id'],r['total'],r['elapsed'],r['ok'],r['failed'][:4],r['backend_accept_lines'],r['path_mismatches'])
lines=['# 追加对照证据','','## HomeProxy 停止服务','','iStoreOS 25 的一次组合测试在前 28 项检查通过后，执行停止 HomeProxy 的命令返回 1，导致该次测试中断。两个模式分别在独立来宾复测通过。新建未安装 Guard 的 iStoreOS 25 来宾，循环 8 次确认 TUN 设备存在、执行停止并确认设备消失，全部返回 0。尚不能推断首次返回 1 的原因。最早的一次对照在宿主发送命令前因脚本格式错误退出，没有进入测量。','',
'[最初失败](../runs/is25-client_pair-hpt-sample-068f0b/evidence/client-pair/public/integration.json) · [无 Guard 对照]('+h['id']+'/evidence/control.log) · [未安装证明]('+h['id']+'/init.txt)','','## UDP 探测路径','','这些对照使用 iStoreOS 25 和 sing-box，在 Guard 保护关闭时单独调用安装包的 udp.lua。与发行源码核对文件摘要。目标为本机模拟 DNS，查询 one.test。来宾只记录该测试查询的编号、方向、时间与接口。每轮等待应答上限为 2 秒。与完整探测不同，这里不运行心跳和出口校验流程。','','| 客户端 | 方式 | 调用数 | 耗时（秒） | 成功 | 模拟上游入口 | DNS 侧收到 | DNS 侧回复 | 来宾收到 | 原始记录 |','|---|---|---:|---:|---:|---:|---:|---:|---:|---|']
for r in rows:
 c=r['counts'];name='PassWall2' if r['client']=='p2s'else'PassWall REDIRECT';pace='每轮后等待 80 毫秒'if r['paced']else'连续调用'
 lines.append(f"| {name} | {pace} | {r['total']} | {r['elapsed']} | {r['ok']} | {c['peer-pgwan1-question']} | {c['peer-lo-question']} | {c['peer-lo-answer']} | {c['gateway-lo-answer']} | [{r['id'][-6:]}]({r['id']}/evidence/) |")
lines+=['','首轮来宾的 sleep 命令拒绝小数参数，未形成预期间隔。该轮只作快速连续调用的观测，不能解读为正常频率。第二轮使用 Python 定时，另核对首次和末次调用的时差。两轮均不能直接换算为日常使用的超时率。','']
for r in rows:
 for f in r['failed'][:8]:
  root=r['id']+'/evidence/'
  lines.append(f"- [{r['id'][-6:]} 第 {f['index']} 次]({root}probe.tsv) 的查询编号为 {f['dns_id']}，结果为 {f['code']}，耗时 {f['time_ms']} 毫秒。已观察到的接口记录为 "+'、'.join(f['seen'])+f"。[来宾记录]({root}gateway.tsv) · [模拟上游记录]({root}peer.tsv)")
lines+=['','快速连续组第 940 次、间隔 80 毫秒组第 690 次，两次请求均抵达模拟上游入口。随后没有观察到编号相同的本机 DNS 请求和回包。两组的 Xray 接受记录均比入口实际观测少一条，其余成功请求的编号、顺序和回复均匹配。这个范围内包含模拟上游接收、转发及本地处理，缺少证据指定是哪一步出了问题。原兼容性场景没有同等粒度的逐包记录，不能把四次超时都归于这一原因。','','[机器可读证据](controls.json) · [本轮问题汇总](../FINDINGS.zh-CN.md)','']
t=B/'REPORT.part';t.write_text('\n'.join(lines));t.replace(B/'REPORT.zh-CN.md')
