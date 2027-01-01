"""Separate monitor/disabled controls and guard restarts. Times refer to fw4 return."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json
def get(name):return json.loads(P('net/'+name+'.json').read_text())
A=get('analysis');K=get('permit');B=get('paths');R=get('reload')
f=lambda v:'—'if v is None else f'{v:+.3f}'
def interval(z):return '，'.join(f(start)+' 至 '+f(end) for start,end,dur in z) or '—'
def t(x,key):return f(x[key]) if x else '—'
def title(key):return {'net-D':'D 守护','net-D2':'D2 守护','net-E':'E 已关闭','net-H':'H 仅监测'}[key]
def gen():
 yield '### 防火墙执行记录'
 yield ''
 yield '集合时间为观测到 br-lan 被删除至加回的区间，使用 nft monitor 的读数，以 netlink 事件交叉核对。表中列出相隔至少 0.1 秒的删除与加回。近乎同时成对出现的常规续期保留在[规则事件](规则事件.csv)。丢包数为重载后新规则上观察到的包计数，包含 ICMP、重传和其他测试流量，不能换算为独立用户请求数。'
 yield ''
 yield '| 轮次 | 服务集合缺失区间（秒） | 健康集合缺失区间（秒） | 服务丢包入向 / 回复 | 首次读到阻断（秒） | 阻断后首次读到放行（秒） |'
 yield '| --- | --- | --- | ---: | ---: | ---: |'
 for key in K:
  a=K[key];b=R[key];c=a['counters'];e=a['nft_pauses']
  yield f"| {title(key)} | {interval(e['service_ifaces'])} | {interval(e['healthy_ifaces'])} | {c['services_in']} / {c['services_reply']} | {f(b['first_block'])} | {f(b['first_after_block'])} |"
 yield ''
 yield '### 回显路径和实际体验'
 yield ''
 yield '隔离回显终点为 9.9.9.20 和 2001:4860:99::20，TCP 端口 8443、UDP 端口 23456。未启动客户端时，服务端读到 IPv4 和 IPv6 源分别为 10.77.0.2、fd77:88::2。PassWall 与 Xray 启用后，四轮重载样本中的 IPv4 TCP 和 UDP 来源均为模拟出口 9.9.9.20，IPv6 两路仍为 fd77:88::2。这里 IPv4 经代理，IPv6 直连。另行验证的 PassWall2 出口查询用例中，IPv6 对应的模拟出口来源为 2001:4860:99::20。所有地址仅在本轮来宾和隔离命名空间内使用。'
 yield ''
 yield '| 轮次 | 新请求完整回显组 / 总组 | 命令返回后首条新 IPv4 TCP 回显 | 命令返回后首组四路完成 | 持续 TCP 成功 / 错误 | 持续 TCP 首次回显 | 持续 TCP 遇错后首个回显 |'
 yield '| --- | ---: | ---: | ---: | ---: | ---: | ---: |'
 for key in K:
  b=B[key];series=R[key]['series'];k=b['persistent']
  for c,z in b['source_by_channel']['run'].items():assert set(z)==({'9.9.9.20'}if c[0]=='4'else {'fd77:88::2'})
  assert set(b['source_by_channel']['keep']['4tcp'])=={'9.9.9.20'}
  assert not k['no_receipt']
  yield f"| {title(key)} | {series['full']} / {series['groups']} | {t(b['after_return_first_echo']['4tcp'],'echo')} | {t(b['first_full_after_zero'],'end')} | {k['ok']} / {len(k['errors'])} | {t(k['first_success_after_zero'],'t')} | {t(k['after_failure'],'t')} |"
 yield ''
 yield '时间单位为秒。首条回显按完成时刻计算，可能先于保护阻断。持续 IPv4 TCP 在重载之前已建立连接，循环写入不同标记，每次成功后间隔约 0.24 秒。出现异常即关闭原连接并尝试重连，所以错误数可能同时包含已建连接读写超时和重连超时。恢复回显不能证明原有连接一直存活。新请求每组独立创建四个套接字，TCP 可能在重传后成功。'
 yield ''
 yield '| 轮次 | 已开始但全部静默的组号 | 仅部分回显的组号 | 最后一次丢失后的首组全通 | 完成时刻（秒） |'
 yield '| --- | --- | --- | ---: | ---: |'
 for key in K:
  b=B[key]
  loss=bool(b['fully_silent']or b['boundary'])
  u=b['first_full_after_last_loss']if loss else None
  yield f"| {title(key)} | {', '.join(map(str,b['fully_silent'])) or '—'} | {', '.join(str(z['g']) for z in b['boundary']) or '—'} | {u['g'] if u else '—'} | {t(u,'end')} |"
 yield ''
 yield 'E 在 UCI 中保存 enabled=0、mode=guard，运行时读到 enabled=false、mode=monitor、enforcement=off。core.lua 的 365–373 行在关闭时仅带入关闭标记和检测方式，其余使用默认值。H 同样读到 enforcement=off，区别在于启用状态为 true，UCI 和运行时均为 monitor。'
text='\n'.join(gen())+'\n'
P('net/detail.md').write_text(text)
print(text)
