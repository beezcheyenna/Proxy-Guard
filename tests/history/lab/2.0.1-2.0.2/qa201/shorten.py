if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json
base=P('final')
p=base/'package/i18n/messages.tsv'
row,=[r for r in p.read_text().splitlines()if '默认访问官方心跳服务 hb.pghb.app' in r];zh,en,ja=row.split('\t')
new=['默认访问官方心跳服务 hb.pghb.app，无需配置网址。','By default, checks use the official heartbeat service at hb.pghb.app. No URL is needed.','初期設定では公式ハートビートサービス hb.pghb.app を使います。URL の入力は不要です。']
assert all(x.startswith(y) for x,y in zip([zh,en,ja],new))
p.write_text(p.read_text().replace(row,'\t'.join(new)))
for lang,value in [('ru','По умолчанию связь проверяется через официальный сервис hb.pghb.app. Указывать URL не нужно.'),('fa','به‌طور پیش‌فرض، سرویس رسمی بررسی اتصال در hb.pghb.app به کار می‌رود و نیازی به وارد کردن نشانی نیست.')]:
 f=p.parent/(lang+'.json');s=f.read_text();orig=json.loads(s)[en];assert orig.startswith(value)
 updated=s.replace(en,new[1]).replace(orig,value)
 assert json.loads(updated)[new[1]]==value;f.write_text(updated)
f=base/'package/root/www/luci-static/resources/view/proxy-guard/overview.js';s=f.read_text();assert s.count(en)==1;f.write_text(s.replace(en,new[1]))
f=base/'tests/ui_test.js';s=f.read_text();a=s.index("    assert(heartbeatNote.textContent.includes('hb.pghb.app'))");b=s.index("    assert(!fields.find",a);f.write_text(s[:a]+"    assert.equal(heartbeatNote.textContent, '"+new[0]+"');\n"+s[b:])
