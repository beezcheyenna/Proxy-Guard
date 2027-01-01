if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv, json, re, hashlib, shutil
from pathlib import Path as P
ev=P('delivery/validation/r2')
pk=P('delivery/artifacts/r2')
res=json.loads((ev/'版本与载荷.json').read_text())
assert len(res)==10
def sha(path):
 return hashlib.sha256(path.read_bytes()).hexdigest()
rows=[]
compare=[]
logdir=ev/'握手日志'
logdir.mkdir(exist_ok=True)
for item in res:
 name=item['target']
 file=pk/item['filename']
 assert sha(file)==item['sha256']
 older=file.name.replace('2.0.1-r2','2.0.1-r1').replace('2.0.1-2','2.0.1-1')
 import os
 old=P(os.environ['R1'],'candidate',older)
 compare.append((name,old.stat().st_size,file.stat().st_size,file.stat().st_size-old.stat().st_size))
 log=P('logs/qa-'+name+'.log')
 s=log.read_text()
 assert s.count("group=X25519MLKEM768 SNI=unit.test")==3
 assert s.count("group=secp256r1 SNI=unit.test")==1
 assert s.count("group=x25519 SNI=unit.test")==1
 assert s.count("valid\ttls12.test\t35\t0\tfalse\ttransport_error")==2
 assert s.count("valid\tunit.test\t0\t200\ttrue\tnil\tTLSv1.3")==2
 assert "socks5h tls12.test b'/two' TLSv1.2" in s
 assert 'Traceback' not in s and 'QA PASS '+name in s
 for role,scope,group,rc in [('p256','官方','P-256',35),('x25519','官方','X25519',35),('hybrid','官方','X25519MLKEM768',0),('ed25519','官方（Ed25519 证书）','X25519MLKEM768',0),('both','官方','X25519MLKEM768 / X25519 / P-256',0),('thirdp256','第三方','P-256',0),('thirdx25519','第三方','X25519',0)]:
  status=0 if rc else 200
  assert f'r2\t{role}\t{rc}\t{status}\t{0 if rc else 2}' in s
  assert f'fixture {role} [{int(rc==0)}]' in s
  rows.append((name,scope,'1.3',group,'—' if rc else group.split(' / ')[0],rc,status))
 rows.extend([(name,'官方','1.2','默认','—',35,0),(name,'第三方','1.2','默认','未记录',0,200)])
 shutil.copyfile(log,logdir/(name+'.log'))
for n,h,r in [('密钥交换.tsv',('目标','请求','服务端 TLS','可用组','实际协商组','curl 返回码','HTTP 状态（0 表示无响应）'),rows),('体积对照.tsv',('目标','r1 字节','r2 字节','增量'),compare)]:
 with (ev/n).open('w') as f:
  w=csv.writer(f,delimiter='\t',lineterminator='\n')
  w.writerow(h)
  w.writerows(r)
print('PASS', len(rows), 'matrix rows',min(t[2] for t in compare),max(t[2] for t in compare), 'bytes',min(t[3] for t in compare),max(t[3] for t in compare),'delta')
for name in ['shellcheck.log','audit.log','payload.log','loopback-24.log','loopback-25.log']:
 log=P('logs')/name
 if log.is_file(): shutil.copyfile(log,ev/name)

