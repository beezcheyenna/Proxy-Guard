"""Independent readback of individual LAN probes, WAN tags and transition states."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from catalog import *
def certify():
 a=collect()
 runs={x['run']:x for x in a}
 with (out/'matrix.csv').open(encoding='utf-8-sig',newline='')as f:matrix=list(csv.reader(f))[1:]
 assert len(matrix)==42 and len({(row[0],row[1]) for row in matrix})==42
 assert len({row[3]for row in matrix})==42
 raw=[];versions=[];summ=Counter();src=Counter();paths=Counter()
 for f,c,k,folder,n in matrix:
  x=runs[folder];assert x['outcome']=='executed'and x['scene']=='cycle'and x['profile']=='2.0.0-3'and not x['review']and k==key(x)
  assert x['fw']in fws and fws[x['fw']]==f and clients.get(x['client'])==c
  assert x['args']in ([],['vless','tcp'])
  assert int(n)==x['checks']==16
  meta=obj(row(x)[0]/'case.json')
  markers=evidence(x,'milestones')
  panel=next(r for r in markers if r['step']=='panel:inbound')
  assert panel['protocol']=='vless'and panel['network']=='tcp'
  basis=next(r['paths']for r in markers if r['step']=='calibrated')
  expected=['proxy','proxy']+(['direct','direct']if x['client']in ('pwxr','pwsr')else['proxy','proxy'])
  assert basis==expected,(k,basis)
  sam={v['key']:v for v in evidence(x,'samples')}
  checks={v['key']:v for v in evidence(x,'checks')}
  states={v['key']:v['state']for v in evidence(x,'snapshots')}
  arrivals=collections.defaultdict(list)
  for r in evidence(x,'arrivals'):arrivals[r['tag']].append(r)
  for tag,st in [('healthy','allowing'),('failure','blocked'),('restore','allowing'),('off','off')]:
   assert checks[tag+'.verdict']['seen']==st and states[tag]['enforcement']==st,(k,tag)
   for i in [0,1]:
    sample=sam[tag+str(i)]
    assert len(sample['probes'])==4
    for j,probe in enumerate(sample['probes']):
     mark=probe['tag']
     family=['4tcp','4udp','6tcp','6udp'][j]
     assert probe['version']+probe['proto']==family
     assert mark=='QA2-'+tag+str(i)+'-'+family
     received=arrivals[mark]
     path='silent'
     if received:
      rr=received[0];source=rr['source'];src[source]+=1
      assert rr['protocol']==probe['proto']
      path='direct' if source in ('10.77.0.2','10.88.0.1','fd77:88::2')else 'proxy'
     else:source=''
     assert path==('silent'if tag=='failure'else expected[j])and probe['echo']==(tag!='failure'),(k,tag,i,j)
     summ[tag]+=1;paths[path]+=1
     raw.append([k,x['run'],f,c,tag,st,mark,family,round(probe['t0'],5),round(probe['t1'],5),len(received),source,probe['echo'],path])
  for m in ('guest/init.sh','guest/suite.py','guest/wire.py','guest/netlab.py','runner.py'):
   h=meta['runner']if m=='runner.py'else meta['kit'][m]
   original=P('records')/x['group']/'program'/m
   if original.is_file():assert digest(original)==h,(k,m)
   versions.append([k,m,h,'批次副本已复核' if original.is_file()else '仅哈希'])
 assert len(raw)==1344 and paths['silent']==336
 assert len({(r[0],r[6])for r in raw})==len(raw)
 sheet('matrix-probes.csv','编号 证据目录 固件 客户端 阶段 状态 标记 协议 起始秒数 结束秒数 对端记录数 来源 回包 路径'.split(),raw)
 sheet('matrix-code.csv','编号 测试文件 SHA256 校验'.split(),versions)
 result={'combinations':len(matrix),'probes':len(raw),'matching':len(raw),'phases':summ,'received_via':paths,'sources':src,'version_files':len(versions),'available':sum('已复核'in z[3]for z in versions)}
 dump(out/'matrix-readback.json',result);return result
if __name__=='__main__':print(certify())
