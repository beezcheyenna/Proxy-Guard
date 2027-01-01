if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json
root=P.cwd();assert root.name=='2.0.0-r8'
net=root/'net'
data=json.loads((net/'analysis.json').read_text())
shutdown=json.loads((net/'closed.json').read_text())
assert shutdown['closed']
execs={k:v for k,v in data.items()if v['status']=='executed'}
review=[(k,r)for k,v in execs.items()for r in v['review']]
nchecks=sum(v['check_count']for v in execs.values())
stages=sum(v['groups']for v in execs.values())
continuous=sum(v.get('continuity',{}).get('groups',0)for v in execs.values())
for k,v in data.items():assert all(v['verifications'].values()),k
intro=f"""# Proxy Guard 2.0.0 r8 独立网络回归

2026-12-26，在 Ubuntu 隔离测试区验证 x86_64 冻结发行件。共 {len(data)} 轮，{len(execs)} 轮执行到业务场景，{len(data)-len(execs)} 轮停在测试脚本校验。业务断言 {nchecks} 项，符合预期 {nchecks-len(review)} 项。阶段收发 {stages} 组，另有连续观测 {continuous} 组。每组都包括 IPv4 / IPv6 的 TCP / UDP。次数含校准和负向对照，不代表独立功能点数。共启动 {shutdown['number']} 台次，网络组并发峰值 {shutdown['peak']} 台，均已关机并释放本轮临时盘。关闭核对见 `closed.json`。

"""
idx="""## 完整证据索引

| 轮次 | 设备 | 场景 | 符合／总数 | 阶段组 | 连续组 | 原始目录 |
| --- | --- | --- | ---: | ---: | ---: | --- |
"""
for k,v in data.items():
 score=str(v['check_count']-len(v['review']))+' / '+str(v['check_count']) if v['status']=='executed' else '脚本中止'
 idx+=f"| {k} | {v['platform']} | {v['scenario']} | {score} | {v.get('groups',0)} | {v.get('continuity',{}).get('groups',0)} | `{v['path']}/` |\n"
parts=[(net/n).read_text()for n in ['outcomes.md','timeout.md','reload.md','boot.md','method.md']]
(net/'网络回归.md').write_text(intro+'\n\n'.join(parts)+'\n\n'+idx)
