if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import pathlib,os,sys,subprocess as sp,hashlib
P=pathlib.Path
d=P('vm')/sys.argv[1]
assert d.name.startswith('case-') and d.resolve().parent==P('vm').resolve()
img=d/'router.raw'
src=P(os.environ['W'])/'src/package/root'
m=d/'media/installed.sha256'
expected={l.split()[1]:l.split()[0] for l in m.read_text().splitlines()}
cmd=[]; changed={}
for f in [*sorted((src/'usr/lib/proxy-guard').glob('*')),src/'usr/libexec/proxy-guard',*sorted((src/'etc/init.d').glob('proxy-guard*'))]:
 if not f.is_file():continue
 p='/'+str(f.relative_to(src))
 h=hashlib.sha256(f.read_bytes()).hexdigest()
 if expected.get(p)==h:continue
 perm='0100755' if p.startswith(('/etc/init.d','/usr/libexec/')) else '0100644'
 if p in expected or sp.check_output(['debugfs','-R','cat '+p,img],stderr=sp.DEVNULL):cmd.append('rm '+p)
 cmd.extend(['write '+str(f)+' '+p,'set_inode_field '+p+' mode '+perm,'set_inode_field '+p+' uid 0','set_inode_field '+p+' gid 0'])
 changed[p]=h
print('injecting',len(changed),'files',flush=True)
sp.run(['debugfs','-w','-f','-',img],input=('\n'.join(cmd)+'\n').encode(),check=True,stdout=(d/'inject.log').open('wb'))
for p,h in changed.items():assert hashlib.sha256(sp.check_output(['debugfs','-R','cat '+p,img],stderr=sp.DEVNULL)).hexdigest()==h,p
expected.update(changed)
m.write_text(''.join(h+'  '+p+'\n' for p,h in expected.items()))
