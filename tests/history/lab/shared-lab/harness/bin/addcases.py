if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
p=Path('bin/case.py')
s=p.read_text().replace("'uninstall','upgrade'","'standard_install','upgrade'")
s=s.replace(" client=names[combo]\n step(g,'integrity'", """ client=names[combo]
 if test=='standard_install':
  step(g,'prepare','mkdir -p /tmp/pg-pack && cd /mnt/pg-test && cp *.apk *.ipk *.pem /tmp/pg-pack/ && python3 -c \\'import json;d=json.load(open("files.json")); g=d["luci-app-proxy-guard"]; g["version"]="1.0.2-1";g["files"]={k.lstrip("/"):v for k,v in g["files"].items()}; json.dump(d,open("/tmp/pg-pack/files.json","w"))\\'')
  step(g,'test','python3 -B -u native_standard_install.py /tmp/pg-pack /mnt/pg-evidence/install.json --reinstall-clean',620)
  return
 if test=='upgrade':
  step(g,'preinstall','cd /mnt/pg-test/old101 && if command -v apk >/dev/null; then cp *.pem /etc/apk/keys/ && apk --no-network --repositories-file /dev/null add "$PWD"/*.apk; else opkg install "$PWD"/*.ipk; fi',220)
  step(g,'configure','set -e; uci set proxy_guard.main.startup_grace=183; uci set proxy_guard.main.interval=37; uci set proxy_guard.main.diagnostics_interval=575; uci commit proxy_guard; cp /etc/config/proxy_guard /mnt/pg-evidence/before.uci; sha256sum /etc/config/proxy_guard')
  step(g,'upgrade','sh /mnt/pg-test/install.sh',250)
  step(g,'test','set -e; cp /etc/config/proxy_guard /mnt/pg-evidence/after.uci; cmp /mnt/pg-evidence/before.uci /mnt/pg-evidence/after.uci; echo PASS config-preserved; test "$(uci get proxy_guard.main.enabled)" = 0; ubus call proxy_guard status > /mnt/pg-evidence/status.json; python3 -c \\'import json;d=json.load(open("/mnt/pg-evidence/status.json"));assert d["enforcement"]=="off";print("PASS off",d.get("version"))\\'')
  return
 step(g,'integrity'""")
s=s.replace("role,PREP/(fw+'-guard.qcow2'),media(fw)","role,PREP/(fw+('-deps.qcow2' if test in ('upgrade','standard_install') else '-guard.qcow2')),media(fw)")
s=s.replace("cpu=3,mem=1536","cpu=2,mem=1280")
p.write_text(s)
