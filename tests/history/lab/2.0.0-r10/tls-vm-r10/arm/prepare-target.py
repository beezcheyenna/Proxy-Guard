if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
source=Path('upgrade.py').read_text().replace("Q/'arm'/'upgrades'","Q/'arm'/'target-upgrades'")
source=source.replace("assert chip=='g'","assert chip in ('a53','a72','a76') and (Q/'READY').is_file()")
source=source.replace("prior=next(old.glob('*_aarch64_generic.'+typ))","prior=next(old.glob('*_aarch64_cortex-'+chip+'.'+typ))")
source=source.replace("  self.do('set -e; sleep 5; test ! -e /usr/libexec/proxy-guard-core;","  self.do('set -e; sleep 5; test ! -e /usr/libexec/proxy-guard-core;")
source=source.replace("done; if ubus -t 5 list proxy_guard|grep -qx proxy_guard;","done; echo clean','remove-files.log',60)\n  self.do('set -e; if ubus -t 5 list proxy_guard|grep -qx proxy_guard;")
source=source.replace("  self.rec['removed']=True","  installed=self.do('opkg list-installed' if v=='24' else 'apk --no-network list --installed','removed-inventory.log')\n  assert 'luci-app-proxy-guard' not in installed and 'luci-base' in installed\n  self.rec['removed']=True")
compile(source,'target_upgrade.py','exec')
Path('target_upgrade.py').write_text(source)
matrix=Path('matrix-upgrade.py').read_text().replace("('g',)","('a53','a72','a76')").replace("'upgrade.py'","'target_upgrade.py'")
matrix=matrix.replace("max_workers=2","max_workers=int(os.environ.get('ARM_WORKERS','2'))")
matrix=matrix.replace("assert work","assert work and os.environ.get('ARM_WORKERS','2') in ('1','2')")
compile(matrix,'matrix-target.py','exec')
Path('matrix-target.py').write_text(matrix)
