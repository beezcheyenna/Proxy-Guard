if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,hashlib,sys,subprocess as sp,shutil
root=P.cwd()
assert str(root)==os.environ['R'] and root.name.startswith('pg-resume-')
n=str(int(sys.argv[1]));w=root/('c'+n);src=root/('src'+n);orig=P(os.environ['orig'])/'h04'
w.mkdir()
for s in ['vm/run','vm/base','logs','build','artifacts/full-retest-102/stability']:(w/s).mkdir(parents=True)
shutil.copytree('bin',w/'bin')
for p in P(os.environ['S']).glob('*.py'):shutil.copy(p,w/'artifacts/full-retest-102/stability')
def hashes(base):
 return {str(p.relative_to(base)):hashlib.sha256(p.read_bytes()).hexdigest()for d in ['package','tests'] for p in sorted((base/d).rglob('*')) if p.is_file()and p.name!='.DS_Store' and '__pycache__'not in p.parts}
old=hashes(orig/'src');new=hashes(src)
diff={f:v for f,v in new.items() if old.get(f)!=v}
assert old.keys()<=new.keys()
sha=hashlib.sha256(''.join(k+v for k,v in new.items()).encode()).hexdigest()
print('Candidate',sha,'files',len(new),list(diff))
(w/'source.json').write_text(json.dumps(dict(sha=sha,files=new,diff=diff),indent=2))
for ver in ['24','25']:
 dst=w/'build'/('media-'+ver)
 shutil.copytree(orig/'build'/('media-'+ver),dst)
 mf=dst/'runtime-manifest.json';m=json.loads(mf.read_text())
 cp=['test "$(uci -q get proxy_guard.main.enabled)" = 0']
 for f,h in diff.items():
  assert f.startswith(('tests/','package/root/usr/lib/proxy-guard/'))
  shutil.copyfile(src/f,dst/f)
  if f.startswith('tests/'):continue
  rel=f[len('package/root'):]
  assert m['files'][rel]==old[f],f
  m['files'][rel]=h
  cp.append(f'cp /mnt/pg-test/{f} {rel} && chmod 644 {rel}')
 mf.write_text(json.dumps(m,indent=1))
 sh=dst/'install.sh';sh.write_text(sh.read_text().replace('sh /mnt/pg-test/verify.sh','\n'.join(cp)+'\nsh /mnt/pg-test/verify.sh'))
 raw=w/'vm/base'/('driver-'+ver+'.raw')
 with raw.open('xb')as f:f.truncate(56*1024**2)
 sp.run(['mkfs.ext4','-qF','-m0','-d',dst,'-L','PGTEST',raw],check=True);raw.chmod(0o400)

