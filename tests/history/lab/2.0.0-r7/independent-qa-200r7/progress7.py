if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from verify7 import *
def load(code):
 root=files[code]; c=data(root/'case.json'); d=root/c['fw']/'evidence';b=root/'browser/evidence'
 return root,c,d,b
def show(code,keys=None,maxn=9,width=170):
 root,c,d,b=load(code)
 print(code,root.name,c['result'],c.get('error','')[:137])
 n=0
 for f in (d/'checks.jsonl',b/'ui.jsonl'):
  for x in lines(f):
   ident=str(x.get('key',x.get('id','?')))
   if (keys and re.search(keys,ident))or(not keys and (x.get('result') in ('review','fail')or ident in ('driver-error','at-error','delay.fault'))):
    desc=[ident,x.get('seen',x.get('value')),x.get('want',x.get('expected')),x.get('note',x.get('detail'))]
    print(simple(desc)[:width]);n+=1
    if n>=maxn:return
def fast():
 g=plans();c={k:data(f/'case.json')for k,f in files.items()}
 a=[k for k,v in c.items()if v['result']=='in-progress']
 incomplete=[k for k,v in c.items()if v['result']=='incomplete']
 rec=P('logs/progress.log').read_text().splitlines()
 print(epoch(time.time()),Counter(v['result']for v in c.values()),'of',len(g),a,'next',[k for k in g if k not in files][:3],'incomplete',incomplete[-9:])
 print('recent:',[(r.split()[1],r.split()[3])for r in rec[-5:] if len(r.split())>5])
 print('reviews:',[r.split()[1] for r in rec if ' done ' in r and r.split()[1] not in ('S03','S04','R03','R04')and not r.endswith(' []')][-15:])
 if P('plans/hold').exists():print(read(P('plans/hold')))
files=folderbycode()
if __name__=='__main__':
 fast()
 for code in sys.argv[1:]:
  if code.split('=')[0]in files:show(*code.split('=',1))

