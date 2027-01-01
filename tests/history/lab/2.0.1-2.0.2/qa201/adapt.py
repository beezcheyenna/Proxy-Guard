if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
def change(f,a,b):
 p=P(f);s=p.read_text();assert a in s,(f,a);p.write_text(s.replace(a,b))
for f in ['repeat/runtime.py','scripts/net/runner.py']:
 change(f,'def base(fw):',"def base(fw):\n if fw in ['ow25','is25']:return Q/'prepared'/(fw+'-deps.qcow2')")
 change(f,"if not grub and b'GRUB'","if self.started and b'Linux version' not in b and b'activate this console' not in b and now-start<35:continue\n   if not grub and b'GRUB'")
change('repeat/host.py','time.sleep(5);g.wait_ready()', 'time.sleep(12);g.wait_ready()')
change('repeat/host.py',"kit=c.tmp/'kit.raw';image(kit,32,stage)","kit=c.tmp/'kit.raw'\n  shutil.copytree(Q/'private/xui/py',stage/'py');shutil.copy2(SRC/'test-env.sh',stage/'test-env.sh');image(kit,75,stage)")
change('repeat/host.py','PG_TEST_TLS_STAGE_TRACE=1 python3 -Bu','PG_TEST_TLS_STAGE_TRACE=1 sh test-env.sh')
change('scripts/net/runner.py','  disk=base(fw)',"""  if fw in ['ow25','is25']:deps=Q/'lab/feeds'/('deps-'+fw+'.raw')
  disk=base(fw)
  mods=(Q if fw in ['ow25','is25']else LAB)/'media'/('mods-'+fw+'.raw')""")
change('scripts/net/runner.py',"LAB/'media'/('clients-'+typ+'.raw'),LAB/'media/service.raw',LAB/'media'/('mods-'+fw+'.raw')","Q/'media'/('clients-'+typ+'.raw'),Q/'media/peer.raw',mods")
change('scripts/net/runner.py',"str(LAB/'media'/('clients-'+typ+'.raw'))","str(Q/'media'/('clients-'+typ+'.raw'))")
change('scripts/net/runner.py','  machine.boot()',"""  self.info['disks']={str(p):sha(p) for p in machine.drives}
  machine.boot()""")
change('scripts/net/guest/init.sh',' sh /mnt/pg-clients/install.sh "$1" fixture',''' sh /mnt/pg-clients/install.sh "$1" fixture
 (cd /mnt/service && sha256sum -c media.check >/mnt/out/service.hash)
 if ! grep -qw stockcore /mnt/qa/opts; then
  case "$1" in
    pwxr|p2x) cp /mnt/service/bin/xray-linux-amd64 /usr/bin/xray; chmod 755 /usr/bin/xray ;;
    nkr|ocr) cp /mnt/service/mihomo /usr/libexec/mihomo;chmod 755 /usr/libexec/mihomo
      if [ "$1" = ocr ];then cp /mnt/service/mihomo /etc/openclash/core/clash_meta;chmod 755 /etc/openclash/core/clash_meta;fi ;;
  esac
 fi
 (uname -a; cat /etc/openwrt_release; openssl version; xray version; if command -v sing-box;then sing-box version;fi; if test -x /usr/libexec/mihomo; then /usr/libexec/mihomo -v;fi; /mnt/service/python -c 'import ssl;print("peer",ssl.OPENSSL_VERSION)';sha256sum /usr/bin/xray /usr/bin/sing-box /usr/libexec/mihomo /etc/openclash/core/clash_meta 2>/dev/null || :) >/mnt/out/versions''')
change('scripts/net/runner.py',"  self.info['kit']=", "  (work/'opts').write_text(' '.join(self.args)+'\\n')\n  self.info['kit']=")
change('scripts/net/guest/netlab.py',"'python3','-Bu','/mnt/qa/guest/wire.py','services'","'/mnt/service/python','/mnt/qa/guest/wire.py','services'")
change('scripts/net/guest/netlab.py',"'3.12.0'","'3.13.0'")
change('scripts/net/guest/suite.py'," snapshot('pre')",''' (O/'running.txt').write_text(run('sh','-c','for f in /proc/[0-9]*/exe; do n=$(readlink "$f") || continue;case "$n" in *xray*|*sing-box*|*mihomo*|*clash*|*hysteria*|*sslocal*|*shadow-tls*|*naive*) echo "$n";sha256sum "$f";;esac;done; ip rule; ip -6 rule; ip -d link show; nft list tables',strict=False))
 snapshot('pre')''')
