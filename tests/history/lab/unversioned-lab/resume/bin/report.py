if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,json
from pathlib import Path as P
r=P(os.environ['R']);assert r==P.cwd()
q=json.load(open('evidence.json'))
assert (r/'checks.txt').read_text().rstrip().endswith('issues: []')
runs=[a for a in q['runs'].values() if a['stage']=='c6']
wire=[a for a in runs if 'wire' in a]
units=[a for a in q['guests'] if a['path'].startswith('c6/') and a['kvm']]
n=sum(a['wire']['before_probe']['n']for a in wire)
assert len(wire)==8 and n>0
nlimit=sum(a['ports']['lost']for a in runs if 'ports'in a)
nreq=sum(a['ports']['samples']for a in runs if 'ports'in a)
assert nreq==6240 and nlimit==1
assert all(a['ok'] for a in units)
total=sum(a['samples']['total'] for a in runs if 'samples'in a)
s=f"""## 最终源码 c6

两版各进行了 4 次持续发包的实际休眠测试，合计 8 次。按唤醒后首个健康检查成功事件划分，成功前的 {n} 次请求均未通过，受测目标直连计数增量为 0。下表最后一列由发包端记录，包含故障注入时间，不能作为正常启动时长。独立连续休眠测试另有 4 次唤醒。

| 系统 | 场景 | 休眠秒数 | 新验证通过前成功数 / 发送数 | 唤醒至首次成功秒数 |
| --- | --- | ---: | ---: | ---: |"""
for a in sorted(wire,key=lambda v:v['id']):
 w=a['wire']
 name=next(v for k,v in [('notify','睡前通知及取消'),('restart-repeat','代理失效与重启复测'),('restart','代理失效与重启'),('wire','无通知长休眠')]if k in a['id'])
 s+=f"\n| OpenWrt {a['fw'][-2:]} | {name} | {w['slept']:.2f} | {w['before_probe']['passed']} / {w['before_probe']['n']} | {w['first_ok']-w['boot']:.2f} |"
s+=f"""

4 轮故障和重启全部恢复。停机期间及重新启动之前对 IPv4、IPv6 的 TCP、UDP 逐一测试，均保持阻断，客户端恢复并完成新验证后都能转发。新加的日志读取时间记录均未再出现时钟回拨误报。原生内核上的四组客户端场景均通过。

两轮加大模拟后端文件上限的 UDP 复测中，{total} 个保护状态采样没有误阻断，Guard 拦截计数没有增加。6,240 个请求中 1 个未回复，未回复的包停在复用的中继端口。与 c5 的相同条件对照合计 2/12,480。业务请求偶发超时仍可复现。

| UDP 健康探测，配置超时 2 秒 | 首包丢失后通过 | 迟到的首包通过 | 两次均丢失后失败 | 错误 ID |
| --- | ---: | ---: | ---: | --- |"""
for a in sorted([a for a in runs if 'probes' in a],key=lambda v:v['fw']):
 p=a['probes']
 assert p['retry']['attempts']==p['late']['attempts']==p['lost']['attempts']==2
 assert p['retry']['code']==p['late']['code']=='passed' and p['invalid']['code']=='dns_response' and p['lost']['code']=='udp_reply'
 s+=f"\n| OpenWrt {a['fw'][-2:]} | {p['retry']['milliseconds']} ms | {p['late']['milliseconds']} ms | {p['lost']['milliseconds']} ms | 拒绝 |"
s+=f"\n\n最终阶段启动的 {len(units)} 台临时 KVM 客机全部通过各自场景并正常关机。运行次数包含环境准备和回归，不能与兼容组合数量相加。"
t=P('bin/report_template.md').read_text().replace('@@LIMITS@@',s)
assert '@@' not in t and q['full_sha256'] in t
P('RESULTS.md').write_text(t)
print(s)
