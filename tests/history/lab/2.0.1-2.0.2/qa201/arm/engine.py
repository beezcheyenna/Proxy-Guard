"""QA host runner. No bridges, forwards, external NICs or shared writable bases."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import os,sys,time,shutil,json,re,subprocess as sp,hashlib,struct,socket,secrets,select,threading,traceback,contextlib,fcntl,signal
from pathlib import Path as P
os.umask(0o077)
SRC=P(__file__).resolve().parent
Q=next(d for d in (SRC,*SRC.parents) if d.name=='2.0.1-2.0.2')
ROOT=P((_lab_root))
assert Q==ROOT/'projects/2.0.1-2.0.2' and Q.stat().st_dev==ROOT.stat().st_dev
LEG=ROOT/'tmp/lab-base'
LAB=LEG/'extended'
VM=ROOT/'vm/proxy-guard'
BROWSER=VM/'browser'
import vmguard
VER='r2'
CAND=Q/'candidate'
FW='is24 ow24 im24 is25 ow25 im25'.split()
CLIENTS='pwxr pwsr p2x p2s hpr ocr nkr'.split()
def save(p,d):
 t=p.with_suffix('.new');t.write_text(json.dumps(d,indent=1,ensure_ascii=False)+'\n');t.replace(p)
def sha(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def log(*a):print(time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),*a,flush=True)
def call(*args,**kw):return sp.run([str(x)for x in args],check=True,**kw)
def image(p,mb,folder=None):
 with p.open('xb') as f:f.truncate(mb*1024**2)
 call('mkfs.ext4','-Fq','-m','0',*(['-d',folder] if folder else []),p)
class Machine:
 def read(self,secs):
  if not select.select([self.sock],[],[],secs)[0]:return b''
  b=self.sock.recv(65536)
  if not b:raise EOFError('console')
  return b
 def command(self,cmd,timeout=85):
  assert len(cmd.encode())<750 and '\n' not in cmd
  k=secrets.token_hex(7)
  message="printf '\\n%s%s\\n' A "+k+"; ( "+cmd+" ); printf '\\n%s%s:%s\\n' Z "+k+" $?\r"
  self.sock.sendall(message.encode())
  end=time.monotonic()+timeout;buf=b''
  while time.monotonic()<end:
   buf+=self.read(.55)
   m=re.search(b'Z'+k.encode()+br':([0-9]+)\r*\n',buf)
   if m:
    output=buf[:m.start()].split(b'A'+k.encode())[-1].decode('utf8','replace').replace('\r','').strip()
    return int(m[1]),output
  raise TimeoutError('timeout on serial')
 def do(self,cmd,name='',timeout=85):
  t=time.time();rc,s=self.command(cmd,timeout)
  if name:(self.path/name).write_text(s+'\n')
  with (self.path/'steps.jsonl').open('a')as f:print(json.dumps([name,t,time.time(),rc]),file=f)
  if rc:raise RuntimeError((name,rc,s[-340:]))
  return s
 def stop(self):
  if not self.proc:return
  if self.proc.poll() is None:
   if self.started:
    try:
     self.command('sync',10);self.sock.sendall(b'poweroff\r');deadline=time.monotonic()+70
     while self.proc.poll()==None and time.monotonic()<deadline:
      try:self.read(.4)
      except (EOFError,ConnectionError):break
     self.proc.wait(timeout=12)
    except Exception as exc:self.rec['stop_note']=str(exc)[:100]
   if self.proc.poll() is None:
    self.proc.terminate()
    try:self.proc.wait(timeout=12)
    except sp.TimeoutExpired:self.proc.kill();self.proc.wait()
  if self.sock:self.sock.close()
  vmguard.note('exited',pid=self.proc.pid,rc=self.proc.returncode)
  self.rec.update(exit=self.proc.returncode,stopped=time.time())
  if self.export.exists():
   dest=self.path/'evidence';dest.mkdir()
   with (self.path/'export.log').open('wb')as out:call('debugfs','-R','rdump / '+str(dest),self.export,stdout=out,stderr=out)
   self.rec['extracted']=sum(1 for p in dest.iterdir() if p.is_file())
  self.case.record()

