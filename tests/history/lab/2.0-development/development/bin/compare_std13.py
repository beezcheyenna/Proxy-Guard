if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import subprocess as sp,os,hashlib,sys
w=P(os.environ['W']);label=sys.argv[1]
assert P.cwd()==w
source=w/'build'/('rebuild-'+label)/'src/package'
assert source.is_dir()
import shutil,json
mode=sys.argv[2]
assert mode in ('gnu17','c17')
root=w/'build'/('compare-std-'+label+'-'+mode);root.mkdir()
shutil.copytree(source,root/'package')
source=root/'package'
mf=source/'src/Makefile';t=mf.read_text()
assert t.count('-std=gnu11')==1
mf.write_text(t.replace('-std=gnu11','-std='+mode))
def digest(f):return hashlib.sha256(f.read_bytes()).hexdigest()
records=[]
(root/'include').mkdir()
(root/'include/package.mk').write_text("INSTALL_DIR:=install -d\nINSTALL_BIN:=install -m0755\nINSTALL_DATA:=install -m0644\n")
(root/'rules.mk').write_text("CP:=cp -fpR\nINCLUDE_DIR:=$(TOPDIR)/include\n")
make=root/'replay.mk'
make.write_text('TOPDIR:='+str(root)+"""
include Makefile
.PHONY: prepare compile
prepare:
	$(call Build/Prepare)
compile: prepare
	$(call Build/Compile)
""")
targets={'x86_64':('x86-64','-march=x86-64 -mtune=generic'),'aarch64_generic':('rockchip-armv8','-march=armv8-a'),'aarch64_cortex-a53':('mediatek-filogic','-mcpu=cortex-a53'),'aarch64_cortex-a72':('bcm27xx-bcm2711','-mcpu=cortex-a72'),'aarch64_cortex-a76':('bcm27xx-bcm2712','-mcpu=cortex-a76')}
for ver in ('24','25'):
 for arch,(target,flags) in targets.items():
  k=ver+'-'+arch
  sd=w/'builds'/(ver+'-'+target)
  if (sd/'staging_dir').exists():sd=sd/'staging_dir'
  cc,=sd.glob('toolchain-*/bin/*-openwrt-linux-musl-gcc')
  strip=str(cc)[:-3]+'strip'
  key='x86'if arch=='x86_64'else'armsr'
  d=root/k
  cmd=['make','--no-print-directory','-j3','-f',str(make),'PKG_BUILD_DIR='+str(d),
       'TARGET_CFLAGS='+flags+' -Werror -Wno-unused-parameter -Wno-missing-field-initializers -Os -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffile-prefix-map='+str(w)+'=/build',
       'TARGET_CPPFLAGS=-I'+str(w/'builds'/('uc'+ver)/'include')+' -I'+str(w/'builds/include'),
       'TARGET_LDFLAGS=-L'+str(w/'builds'/('link-'+ver+'-'+key)),
       'ARCH_PACKAGES='+arch,'TARGET_CONFIGURE_OPTS=CC='+str(cc),'compile']
  with (root/(k+'.log')).open('wb')as f:
   proc=sp.run(cmd,env=dict(os.environ,STAGING_DIR=str(sd)),cwd=source,stdout=f,stderr=sp.STDOUT)
  if proc.returncode:
   print(mode,k,"compilation failure",proc.returncode);records.append(dict(mode=mode,target=k,compiled=False));continue
  for item in ('proxy-guard-core','proxy_guard_native.so','proxy_guard_observe.so'):
   out=d/(item+'.stripped')
   sp.run([strip,'--strip-unneeded','-o',out,d/item],check=True)
   prev=w/'builds'/('C-'+k)/'stripped'/item
   assert digest(prev)==digest(w/'build'/('check-recipe-'+label)/k/(item+'.stripped'))
   records.append(dict(mode=mode,target=k,compiled=True,binary=item,baseline_sha256=digest(prev),rebuild_sha256=digest(out),identical=digest(prev)==digest(out)))
  print(mode,k,'identical',sum(r['identical']for r in records[-3:]))
(root/'comparisons.json').write_text(json.dumps(records,indent=1))
