if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,json,time,pathlib,re
w=P(os.environ['W']);o=P(os.environ['out'])
assert w==P.cwd() and o==w/'artifacts/v14'
name=sys.argv[1];duration=int(sys.argv[2])
assert name in ('trial','full','additional','reference')and 1<=duration<=12*3600
root=P('/proc')
def counters():
 with (root/'stat').open()as f:
  cpu=list(map(int,f.readline().split()[1:]))
 mem=int((root/'meminfo').read_text().split('MemAvailable:')[1].split()[0])
 pressure=[int((root/'pressure'/k).read_text().split('total=')[1].split()[0])for k in ['cpu','memory','io']]
 vmkeys=['pgmajfault','pswpin','pswpout','pgmigrate_success','numa_pages_migrated']
 t={k:int(v) for k,v in map(str.split,(root/'vmstat').read_text().splitlines())if k in vmkeys}
 return [cpu,mem,pressure,[t.get(k)for k in vmkeys]]
def names():
 guests={}
 for f in root.iterdir():
  if not f.name.isdigit():continue
  try:
   if not (f/'comm').read_text().startswith('qemu-system'):continue
   wd=(f/'cwd').resolve(strict=True)
   if w not in wd.parents and P(os.environ['SOLID']) not in wd.parents:continue
   argv=(f/'cmdline').read_bytes().split(b'\0')
   key=argv[argv.index(b'-name')+1].decode().split(',')[0]
   assert re.fullmatch(r'[a-zA-Z0-9._-]+',key)
   guests[f]=key.removeprefix('pglab-')
  except (FileNotFoundError,OSError,IndexError,ValueError):continue
 return guests
def ticks(guests):
 results={}
 for f,key in guests.items():
  try:
   stat=(f/'stat').read_text().rsplit(')',1)[1].split()
   threads=[]
   for d in (f/'task').iterdir():
    try:threads.append([int(d.name),*(int(v)//1000 for v in (d/'schedstat').read_text().split()[:2])])
    except (OSError,ValueError):continue
   results[key]=[int(f.name),*(int(stat[n-3])for n in [14,15,43,10,12]),threads]
  except (OSError,IndexError,ValueError):continue
 return results
events=w/'logs'/('host-'+name+'-v14.jsonl')
stop=w/'logs'/('stop-'+name+'-v14')
assert not stop.exists()
start=time.monotonic();n=0;slow=0.;last=start;seen=set()
with events.open('x')as sink:
 while time.monotonic()<start+duration and not stop.exists():
  sampled=time.monotonic();utc=time.time()
  if n%3==0:guests=names()
  a=counters()
  b=ticks(guests);seen.update(b)
  delay=time.monotonic()-sampled
  slow=max(slow,delay)
  sink.write(json.dumps([round(utc,4),round(sampled,4),round(delay*1000,2),a,b],separators=(',',':'))+'\n')
  if n%6==0:sink.flush()
  if n%600==0:print(n,len(b),len(seen),'read ms',round(delay*1000,1),'largest ms',round(slow*1000,1),flush=True)
  n+=1;last=max(last+1.0,sampled+.01)
  time.sleep(max(.01,last-time.monotonic()))
print('done',n,'guests',len(seen),'observer CPU sec',round(time.process_time(),2),'clock',round(time.monotonic()-start,2))
