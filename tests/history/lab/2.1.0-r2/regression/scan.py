if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import concurrent.futures as CF
import sys,subprocess as sp,csv,json,hashlib,ast,os,re,collections
r=P.cwd();source=sys.argv[1];out=r/'scan'/source;out.mkdir(parents=True,exist_ok=True)
sdk=P(os.environ['R1'])/'sdk-24-x86_64'
inc=next(sdk.glob('staging_dir/target-*/usr/include'))
tls=next(sdk.glob('build_dir/target-*/luci-app*/.tls'))
os.chdir(source)
def exe(f,key,cmd):
 o=out/(str(f).replace('/','_')+'.'+key+'.log')
 z=sp.run(cmd,text=True,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=160)
 if z.stdout:o.write_text(z.stdout)
 return (key,z.returncode,len(z.stdout.splitlines()))
def check(f):
 s=f.suffix;b=f.read_bytes();first=b[:120].split(b'\n')[0];l=[]
 if f.parts[0]=='package' and s=='.c':
  cfg=['-D_GNU_SOURCE','-DPG_VERSION="2.1.0"','-std=gnu17','-I'+str(tls),'-I'+str(inc)]
  l.append(exe(f,'clang',['clang','--analyze','-Xanalyzer','-analyzer-output=text',*cfg,f]))
  l.append(exe(f,'gcc',['gcc','-Wall','-Wextra','-Wformat=2','-Wshadow','-Wduplicated-cond','-Wnull-dereference','-fsyntax-only',*cfg,f]))
  l.append(exe(f,'cppcheck',['cppcheck','--quiet','--language=c','--std=c17','--suppress=missingIncludeSystem','--suppress=missingInclude','--enable=warning,performance,portability','--inline-suppr','--template=gcc','-D_GNU_SOURCE','-DPG_VERSION="2.1.0"',f]))
 if s=='.py':ast.parse(b,filename=str(f));l.append(('ast',0,0))
 if s=='.json':json.loads(b);l.append(('json',0,0))
 if s=='.lua' or b'lua' in first[:25] and first.startswith(b'#!'):l.append(exe(f,'luac',['luac','-p',f]))
 if s=='.uc' or b'ucode' in first and first.startswith(b'#!'):
  l.append(exe(f,'ucode',['ucode','-cdynlink=uci,dynlink=ubus,dynlink=uloop,dynlink=proxy_guard_observe'+(',module'if b'export ' in b else ''),'-o','/dev/null',f]))
 if s=='.rb':l.append(exe(f,'ruby',['ruby','-c',f]))
 if s=='.js':l.append(exe(f,'node',['node','--check',f]))
 if s=='.sh' or first.startswith(b'#!')and b'sh' in first:
  shell='bash' if b'bash' in first else 'sh'
  l.append(exe(f,'parse',[shell,'-n',f]))
  l.append(exe(f,'shellcheck',['shellcheck','-s',shell if shell=='bash' else 'busybox','-S','warning',f]))
 return (str(f),s,len(b),hashlib.sha256(b).hexdigest(),','.join(k for k,x,n in l),','.join(k+'='+str(x)for k,x,n in l if x),sum(n for k,x,n in l))
files=sorted(x for x in P().rglob('*')if x.is_file())
with CF.ThreadPoolExecutor(4) as g:rows=list(g.map(check,files))
with (out/'checks.tsv').open('w')as fh:
 w=csv.writer(fh,delimiter='\t');w.writerow(['path','type','bytes','sha256','checks','nonzero','lines']);w.writerows(rows)
print(len(rows),collections.Counter(k for x in rows for k in x[4].split(',')if k))
print('nonzero:',[(x[0],x[5])for x in rows if x[5]][:15])
print('C diagnostics:',[(x[0],x[6])for x in rows if x[1]=='.c' and x[6]])
