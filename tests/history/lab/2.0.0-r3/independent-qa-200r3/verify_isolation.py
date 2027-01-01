if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from catalog import *
def verify():
 records=[]
 targets=[*P('runs').glob('*/case.json'),*P('arm').glob('*/arm.json')]
 for p in sorted(targets):
  rec=obj(p)
  for j in [rec,*rec.values()]:
   if not isinstance(j,dict) or not j.get('command'):continue
   cmd=j['command']
   assert cmd[0].startswith('qemu-system-') and '-nodefaults'in cmd
   nics=[cmd[i+1] for i,z in enumerate(cmd)if z in ('-nic','-net')]
   assert nics==['none']
   assert not set(cmd).intersection({'-netdev_add','-readconfig','-incoming','-tap'})
   connections=[cmd[i+1]for i,z in enumerate(cmd)if z=='-netdev']
   for cfg in connections:
    assert cfg.startswith('stream,')
    attrs=dict(v.split('=',1)for v in cfg.split(',')[1:])
    assert attrs['addr.type']=='unix'
    assert P(attrs['addr.path']).is_relative_to(root/'staging')
    assert attrs['addr.path'].split('/')[-1] in ('link','transport')
   cards=[cmd[i+1]for i,z in enumerate(cmd) if z=='-device'and 'net'in cmd[i+1]]
   assert len(cards)==len(connections)
   assert all('virtio-net-pci,netdev=' in w for w in cards)
   assert not any(s.startswith(('user,','tap,','bridge,','passt,','vde,','vhost-user,'))for s in cmd)
   records.append([str(p),cmd[cmd.index('-name')+1],cmd[0],nics[0],len(connections),j.get('exit','')])
 sheet('isolation.csv','配置 进程名 QEMU 默认网络 私有Unix连接数 退出码'.split(),records)
 return records
if __name__=='__main__':
 rows=verify()
 print('isolated',len(rows),'exits',Counter(r[-1] for r in rows),'unix links',Counter(r[-2]for r in rows))
