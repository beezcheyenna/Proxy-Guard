# Retain exact bytes of powered-off test disks from the earlier v7 lab.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,os,pathlib,hashlib,stat,sqlite3,subprocess as sp,time,json,fcntl,re,tempfile
from compression import zstd
P=pathlib.Path
w=P(os.environ['W'])
root=P(os.environ['PRIOR'])/'vm/v7/run'
out=P(os.environ['PRIOR'])/'artifacts/v7'
assert root.parent.parent.parent==out.parent.parent==P(os.environ['PRIOR'])
assert w==P.cwd()==P(os.environ['PRIOR'])/'opt/next17' and root.resolve()==root and out.resolve()==out
arc=w/'scratch-v7-archive'
arc.mkdir(mode=0o700,exist_ok=True)
assert arc.is_dir() and arc==arc.resolve()
guard=(arc/'lock').open('a')
fcntl.flock(guard.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
db=sqlite3.connect(arc/'blocks.db')
db.executescript("""PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA cache_size=-65536;
CREATE TABLE IF NOT EXISTS part (id BLOB PRIMARY KEY,contents BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS saved (name TEXT PRIMARY KEY,len INTEGER NOT NULL,mode INTEGER NOT NULL,digest TEXT NOT NULL,mtime INTEGER NOT NULL,parts BLOB NOT NULL,manifest TEXT NOT NULL,trace TEXT NOT NULL);""")
unit=8192
def sha(f):
 h=hashlib.sha256()
 with f.open('rb')as fd:
  for b in iter(lambda:fd.read(1<<20),b''): h.update(b)
 return h.hexdigest()
def info(f):
 s=f.lstat()
 assert s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_ISREG(s.st_mode) and f.resolve()==f and not f.is_symlink()
 return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_blocks)
def unused(f):
 return sp.run(['fuser','-s','--',str(f)],stdout=sp.PIPE,stderr=sp.PIPE).returncode==1
def record(f,rec):
 name=f.relative_to(root).as_posix()
 s=info(f)
 if not unused(f):return 0
 assert re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{6}/(overlay[.]qcow2|evidence[.]raw)',name)
 trace=sha(rec)
 key=rec.relative_to(out).as_posix()
 prior=db.execute("SELECT digest FROM saved WHERE name=?",(name,)).fetchone()
 if prior:
  assert prior[0]==sha(f)
 else:
  parts=[];h=hashlib.sha256();pos=0
  with f.open('rb')as fd,db:
   for data in iter(lambda:fd.read(1<<20),b''):
    h.update(data)
    if data.count(0)<len(data):
     staged=[]
     for i in range(0,len(data),unit):
      seg=data[i:i+unit]
      if seg.count(0)==len(seg):continue
      sig=hashlib.sha256(seg).digest()
      parts.append((pos+i,sig.hex()))
      if not db.execute('SELECT 1 FROM part WHERE id=?',(sig,)).fetchone():
       staged.append((sig,zstd.compress(seg,level=2)))
     db.executemany('INSERT OR IGNORE INTO part VALUES (?,?)',staged)
    pos+=len(data)
   assert pos==s[3]and info(f)==s
   db.execute('INSERT INTO saved VALUES (?,?,?,?,?,?,?,?)',(name,pos,s[2]&511,h.hexdigest(),s[4],zstd.compress(json.dumps(parts).encode()),key,trace))
 assert info(f)==s and sha(rec)==trace
 digest=restore(name)
 assert digest==sha(f) and info(f)==s
 if options=='--archive' and unused(f) and info(f)==s and sha(rec)==trace:
  f.unlink()
  return s[-1]*512
 return 0
def restore(name,target=None):
 size,mode,digest,mtime,seq,key,trace=db.execute('SELECT len,mode,digest,mtime,parts,manifest,trace FROM saved WHERE name=?',(name,)).fetchone()
 assert sha(out/key)==trace
 h=hashlib.sha256();pos=0
 zero=bytes(1<<20)
 def pad(n):
  assert n>=0
  while n>0:
   h.update(zero[:min(n,len(zero))]);n-=len(zero)
 for off,ident in json.loads(zstd.decompress(seq)):
  pad(off-pos)
  seg=zstd.decompress(db.execute('SELECT contents FROM part WHERE id=?',(bytes.fromhex(ident),)).fetchone()[0])
  assert len(seg)==min(size-off,unit) and hashlib.sha256(seg).hexdigest()==ident
  if target is not None:target.seek(off);target.write(seg)
  pos=off+len(seg);h.update(seg)
 pad(size-pos)
 if target is not None:target.truncate(size);target.flush()
 assert digest==h.hexdigest(),name
 return digest
def candidates():
 cutoff=time.time()-10*3600
 for f in sorted(out.glob('*/*/manifest.json')):
  group=f.parent.parent.name
  if group not in ('runs','ui','ui-cross','x86-reduced','monitor-memory','repairsub'):continue
  if f.stat().st_mtime>cutoff:continue
  m=json.loads(f.read_bytes())
  if m.get('id')!=f.parent.name or m.get('prior') or m.get('test') in ('cold_boot','checkpoint','abrupt_restart','preboot'):continue
  if not m.get('stopped')or not m.get('powered_off') or not m.get('ok') or m.get('status')!=0:continue
  if m.get('export_error') or m.get('capture_error') or not (f.parent/'evidence').is_dir():continue
  match=re.search(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{6}$',f.parent.name)
  if not match:continue
  u=root/match[0]
  if not u.is_dir() or u.resolve()!=u:continue
  disk=u/'overlay.qcow2'
  if not disk.is_file()or not unused(disk):continue
  base=json.loads(sp.check_output(['qemu-img','info','--output=json',str(disk)]))
  origin=P(base.get('full-backing-filename',''))
  if base.get('format')!='qcow2'or origin.parent!=root.parent/'prepared'or not origin.is_file():continue
  if (u/'evidence.raw').is_file():yield u/'evidence.raw',f
  yield disk,f
options=sys.argv[1]
if options=='--test-restore':
 for (name,) in db.execute('SELECT name FROM saved ORDER BY name'):
  with tempfile.NamedTemporaryFile(dir=w/'tmp')as f:
   digest=restore(name,f)
   assert sha(P(f.name))==digest
 print('successfully reconstructed files',db.execute('select count(*)from saved').fetchone()[0])
elif options in ('--archive','--copy','--check'):
 initial=(arc/'blocks.db').stat().st_size
 total=freed=seen=0
 for f,rec in candidates():
  total+=1;seen+=info(f)[-1]*512
  if options!='--check':freed+=record(f,rec)
  if total%40==0:print('n',total,'released MiB',freed//2**20,flush=True)
  if len(sys.argv)>2 and total>=int(sys.argv[2]):break
 print('eligible',total,'MiB',seen//2**20,'verified before removal MiB',freed//2**20,'database change MiB',((arc/'blocks.db').stat().st_size-initial)//2**20)
else:raise ValueError(options)
db.close()
