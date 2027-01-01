if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,re,subprocess as sp,stat,hashlib,shutil
w=P(os.environ["W"]);o=P(os.environ["out"]);d=P(os.environ["v"])/'run'
assert w==P.cwd() and o==w/'artifacts/v12' and d==w/'vm/v12/run'
assert all(r['state'] in ('review','passed')for f in o.glob('campaigns/*/progress.json') for r in json.loads(f.read_bytes()))
known=set()
for f in o.glob('*/*/manifest.json'):
 m=json.loads(f.read_bytes());s=re.search(r'\d{8}T\d{6}Z-[0-9a-f]{6}$',f.parent.name)
 if not s: continue
 u=d/s[0]
 if not u.exists(): continue
 assert u.is_dir() and not u.is_symlink() and m.get('stopped'),f
 known.add(u)
assert all(u in known for u in d.iterdir()),[u.name for u in d.iterdir() if u not in known][:6]
def sha(f):
 h=hashlib.sha256()
 for b in iter(lambda:f.read(2**20),b''):h.update(b)
 return h.hexdigest()
def safe(p):
 a=p.lstat()
 assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_uid==os.getuid() and not p.is_symlink()
 return (a.st_dev,a.st_ino,a.st_mtime_ns,a.st_size,a.st_blocks,a.st_mode,a.st_ctime_ns)
rs=[]
for u in sorted(known):
 for k in ['evidence.raw','overlay.qcow2']:
  f=u/k
  if f.exists():
   st=safe(f)
   if st[4]>=8192:rs.append((f,st))
print('temporary images',len(rs),'MiB',sum(st[4]for _,st in rs)//2048)
if os.getenv('ARCHIVE_VERIFIED_IMAGES')!='yes':exit(0)
index=o/'closed-vm-images.jsonl'
done=saved=0
for f,st in rs:
 assert safe(f)==st and shutil.disk_usage(o).free>4*2**30
 path=f.with_suffix(f.suffix+'.zst');tmp=path.with_name(path.name+'.partial')
 assert not path.exists() and not path.is_symlink() and not tmp.exists() and not tmp.is_symlink()
 with f.open('rb')as inp:original=sha(inp)
 sp.run(['zstd','-q','--single-thread','-2','-o',str(tmp),str(f)],check=True)
 with sp.Popen(['zstd','-qd','-c',str(tmp)],stdout=sp.PIPE) as pr:
  assert sha(pr.stdout)==original and pr.wait()==0
 with tmp.open('rb') as h:
  compressed=sha(h)
  os.fsync(h.fileno())
 delta=(st[4]-tmp.stat().st_blocks)*512
 if delta<=0:
  tmp.unlink();continue
 assert safe(f)==st and not path.exists()
 tmp.rename(path)
 with index.open('a')as out:
  out.write(json.dumps(dict(name=f.relative_to(d).as_posix(),sha256=original,zst_sha256=compressed,mode=stat.S_IMODE(st[5]),mtime=st[2],size=st[3],saved=delta))+'\n')
  out.flush();os.fsync(out.fileno())
 assert safe(f)==st and path.is_file()
 f.unlink()
 saved+=delta;done+=1
 if done%100==0:print(done,saved//2**20,'MiB')
print('verified',done,'reclaimed MiB',saved//2**20)
