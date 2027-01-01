if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
def change(s,a,b):
 assert s.count(a)==1,a
 return s.replace(a,b)
s=P('client/bench.c').read_text()
s=change(s,"#define N 16000","#define N 30000")
s=change(s,"static ns read_nl(int fd){","static ns added,deleted;\nstatic ns read_nl(int fd){")
s=change(s,"   seen=op==NFT_MSG_DELSETELEM?now:0;",'''   seen=op==NFT_MSG_DELSETELEM?now:0;
   if(seen) deleted=now;
   else if(deleted && now>=deleted && now-deleted<30000000LL) added=now;''')
s=change(s,"int nf=nl();ns start=time_ns(),killat=start+(delay+180)*1000000LL;",'''int nf=nl();ns start=time_ns(),killat=start+5400000000LL;
 ns event=0,del=0;''')
s=change(s,"  if(!requested && t>=killat){",'''  if(!requested && !event && added>start+100000000LL && added>=deleted){
   event=added;del=deleted;killat=event+delay*1000000LL;
  }
  OK(requested || t<start+5500000000LL);
  if(!requested && event && t>=killat){''')
s=change(s,' printf("{',r''' printf("{\"renew_ns\":%lld,\"replace_ns\":%lld,\"offset_ms\":%d,",event,del,delay);
 printf("''')
P('client/bench-synced.c').write_text(s)
t=P("client/observe-renew.c").read_text().replace('20000]','48000]').replace('used<19990','used<47990').replace('delay+600','delay+6200').replace('(delay+68)','(delay+10)')
P('client/observe-synced.c').write_text(t)
s=P('vm/renew/client/measure.py').read_text().replace("LAT22 ","ALIGNED ").replace("  delay=(109 if combo=='pwxr' else 234)+offset","  delay=offset")
s=change(s,"one(rep,True,[600,320,600,180,600,410,600,0][rep])","one(rep,True,[0,3,1,5,2,0,3,1,4,2,5,0,1,3][rep])")
s=change(s,"  assert out.returncode==0\n  if scene in ('busy','lock','shortlock'):","""  assert out.returncode==0
  check=json.loads(path.read_text())
  assert 0<check['replace_ns']<=check['renew_ns']<=check['kill_ns'] and check['kill_ns']-check['renew_ns']>=delay*1000000
  if scene in ('busy','lock','shortlock'):""")
compile(s,'measurement','exec')
P('vm/synced/client/measure.py').write_text(s)
s=P('vm/renew/route.py').read_text().replace("renew/runs","synced/runs").replace("mode,'vless','tcp',side,", "mode,'vless','tcp','candidate',")
s=s.replace("c.info['ipk']=sha(pkg)","c.info['ipk']=sha(pkg);c.info['tested_revision']='r22' if side=='prev' else 'r23'")
s=s.replace("c.info['verified']=True","c.info['verified']=True")
P('vm/synced/route.py').write_text(s)
