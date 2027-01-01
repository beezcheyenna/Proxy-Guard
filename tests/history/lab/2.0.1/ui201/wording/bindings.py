if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json
pkg=P('../src/package')
base=pkg/'i18n'
extras=[json.loads((base/(lang+'.json')).read_text())for lang in ('ru','fa')]
table={i:[zh,en,ja,extras[0][en],extras[1][en]]for i,line in enumerate((base/'messages.tsv').read_text().splitlines(),1) if line and not line.startswith('#') for zh,en,ja in [line.split('\t')]}
rows=[['语言','控件行','指引行','完整名称出现','控件','指引']]
for label,msg in [(3,894),(588,972),(853,976),(936,937),(865,931),(841,998),(663,991)]:
 for loc,a,b in zip(['zh-cn','en','ja','ru','fa'],table[label],table[msg]):
  rows.append([loc,label,msg,'Y' if a in b else 'N',a,b])
with open('控件与指引.tsv','w',encoding='utf-8-sig',newline='')as f:
 csv.writer(f,delimiter='\t',lineterminator='\n').writerows(rows)
print('Labels missing in exact form in explanatory text (manual review)',[r[:3]for r in rows if r[3]=='N'])
views=pkg/'root/www/luci-static/resources'
view=(views/'view/proxy-guard/overview.js').read_text().splitlines()
wizard=(views/'proxy_guard_setup.js').read_text().splitlines()
for n,fragment in [(846,'o.value(\'monitor\', _("Monitor only"))'),(847,'o.value(\'guard\', _("Protect Internet access"))'),(974,'o.value(\'public\', _("Official HTTPS"))'),(975,'o.value(\'web\', _("Third-party HTTPS"))'),(1039,'o.value(\'public\', _("Official HTTPS")); o.value(\'text\', _("Third-party HTTPS"))'),(1113,'o.value(\'0\', apiEndpointLabel(_("Standard heartbeat (%s)"), \'/\'))'),(1114,'o.value(\'1\', apiEndpointLabel(_("Detailed diagnostics (%s)"), \'/f\'))')]:
 assert fragment in view[n-1],(n,fragment)
for n,fragment in [(452,"if(this.mode.value==='boot')this.watch.checked=true;"),(455,"this.draft.boot_guard=this.mode.value==='boot'?'1':'0';"),(456,"this.draft.mode=this.mode.value==='monitor'?'monitor':'guard';"),(620,"const automatic=watching&&this.draft.client_auto_ports==='1';")]:
 assert fragment in wizard[n-1],(n,fragment)
print('PASS selected option bindings')
