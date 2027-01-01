if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
cases=[]
for i,r in sorted(files.items()):
 _,c,d,b=load(i)
 sc=c['scenario']
 if c['result']=='in-progress' or sc not in ('ui-forms','ui-ghost','ui-bounds','ui-enable','ui-wizard','ui-live','ui-raw','ui-tools','ui-current','ui-mobile','ui-lang'):continue
 ui=list(lines(b/'ui.jsonl'));pool={x['id']:x.get('value') for x in ui}
 for k,v in pool.items():
  if re.search(r'feedback|rejected|\.errors$|after-reload|field.zero|trial$|^hidden\.|wizard\.port|\.fault|js-error|driver-error|\.bad$|^raw\.|\.current$|overflow|^error\.|\.warning$|confirm',k):
   text=str(v)
   if isinstance(v,list):
    text=' | '.join(str(z[1])[(0):220] if isinstance(z,list)and len(z)==2 else str(z)[:170] for z in v if not any(x in str(z) for x in ['No password set','REFRESHING','UNSAVED CHANGES','uci/get','enable JavaScript'])).replace('\n',' ')
   cases.append([i,c['fw'],sc,' '.join(c['args']),k,text[:700]])
   if i in sys.argv:print(i,k,text[:118])
sheet('interactions.csv','编号 固件 场景 参数 检查 实际反馈',cases)

