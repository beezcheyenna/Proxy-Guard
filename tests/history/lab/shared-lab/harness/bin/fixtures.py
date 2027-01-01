if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
p=Path('bin/case.py')
s=p.read_text().replace(" args={'client_pair':", """ if test in ('fault_lifecycle','clock_fault','procd_budget','policy_generation','exit_fallback'):
  step(g,'scope','set -e; for item in sources4:10.77.0.2/32 sources6:fd77:88::2/128 local4:10.77.0.0/24 local6:fd77:88::/64; do k=proxy_guard.main.${item%%:*}; uci del "$k"; uci add_list "$k=${item#*:}"; done; uci set proxy_guard.main.check_mode=web; uci set proxy_guard.main.mode=guard; uci set proxy_guard.main.proxy_client=passwall; uci set proxy_guard.main.startup_grace=0; uci set proxy_guard.main.exit_provider=text; uci commit proxy_guard; uci show proxy_guard')
 if test in ('monitor_resume','procd_budget'):
  step(g,'active','python3 -B -u native_log_recovery_setup.py '+client+' /mnt/pg-evidence/setup')
 if test in ('diagnostics_save_continuity','fast_heartbeat_snapshot'):
  step(g,'profile','ucode /usr/lib/proxy-guard/inspect-client.uc '+client+' > /mnt/pg-evidence/client-profile.json')
 args={'client_pair':""")
s=s.replace('/tmp/pg-native-* /tmp/pg-early-*','/tmp/pg-native-* /tmp/pg-monitor-resume /tmp/pg-early-*')
p.write_text(s)
