if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re, json
p=P('package/i18n')
t=p/'messages.tsv'
rows=t.read_text().splitlines()
extras={l:json.loads((p/(l+'.json')).read_text()) for l in ('ru','fa')}
ui=P('package/root/www/luci-static/resources')
v=ui/'view/proxy-guard/overview.js'
raw=ui/'view/proxy-guard/raw.js'
setup=ui/'proxy_guard_setup.js'
def replace(f,a,b,n=1):
 s=f.read_text()
 assert s.count(a)==n,(f,a,s.count(a))
 f.write_text(s.replace(a,b))
def change(i,en,zh,ja,ru,fa):
 old=rows[i-1].split('\t')[1]
 rows[i-1]='\t'.join([zh,en,ja])
 for l,tr in [('ru',ru),('fa',fa)]:
  d=extras[l]
  assert en not in d
  del d[old]
  d[en]=tr
 return old,en
a,b=change(821,'Waiting for the exit IPv4 check','等待校验代理出口 IPv4','出口 IPv4 の確認待ち',
 'Ожидание проверки выходного IPv4-адреса','در انتظار بررسی IPv4 خروجی')
replace(v,a,b)
a,b=change(941,'After you apply these settings, the schedule will be kept but will not block Internet access.',
 '应用设置后将保留定时规则，但不会按计划断网。','設定を適用するとスケジュールは保存されますが、通信は遮断されません。',
 'После применения настроек расписание сохранится, но доступ в Интернет по нему блокироваться не будет.',
 'پس از اعمال تنظیمات، زمان‌بندی حفظ می‌شود اما دسترسی به اینترنت را مسدود نمی‌کند.')
replace(setup,a,b)
replace(P('tests/setup_ui_test.js'),a,b,2)
a,b=change(998,'Remove hb.pghb.app/f from routine checks. On the Proxy Guard overview, select “Test proxy settings in this form”, then “Run official HTTPS diagnostics”. Official diagnostics use the applied proxy settings.',
 '请从日常检测地址中移除 hb.pghb.app/f。在 Proxy Guard 概览页点击“测试表单中的代理设置”，再在弹窗中点击“运行官方 HTTPS 详细诊断”。官方诊断使用已生效的代理设置。',
 '通常のチェック先から hb.pghb.app/f を削除してください。Proxy Guard の概要画面で「フォームのプロキシ設定をテスト」を選び、ダイアログで「公式 HTTPS の詳細診断を実行」を選びます。公式診断では適用済みのプロキシ設定を使います。',
 'Удалите hb.pghb.app/f из адресов регулярных проверок. На странице обзора Proxy Guard нажмите «Проверить настройки прокси из формы», затем в открывшемся окне выберите «Запустить подробную диагностику через официальный HTTPS-сервис». Официальная диагностика использует уже применённые настройки прокси.',
 'نشانی hb.pghb.app/f را از بررسی‌های عادی حذف کنید. در صفحهٔ نمای کلی Proxy Guard، «آزمایش تنظیمات پراکسی در فرم» و سپس در پنجرهٔ بازشده «اجرای عیب‌یابی کامل با سرویس رسمی HTTPS» را انتخاب کنید. عیب‌یابی رسمی از تنظیمات اعمال‌شدهٔ پراکسی استفاده می‌کند.')
replace(setup,a,b)
replace(raw,"case 'only':return _('"+a+"');","case 'only':return pgSetup.errorMessage('Official diagnostics are available through the authorized API only');")
replace(P('tests/i18n_test.js'),a,b)
change(707,'Standard heartbeat','普通心跳','標準ハートビート','Проверка связи','بررسی عادی اتصال')
change(708,'Detailed diagnostics','详细诊断','詳細診断','Подробная диагностика','عیب‌یابی کامل')
assert len({row.split('\t')[0] for row in rows})==len(rows)
t.write_text('\n'.join(rows)+'\n')
for l,d in extras.items():
 (p/(l+'.json')).write_text(json.dumps(d,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
s=v.read_text()
i=s.index("        o = s.taboption('api', form.ListValue, 'diagnostics_enabled'")
j=s.index("        o.default='0'",i)
s=s[:i]+r"""        const endpoints = [
            ['0', _("Standard heartbeat"), 'https://hb.pghb.app/'],
            ['1', _("Detailed diagnostics"), 'https://hb.pghb.app/f']
        ];
        // The native select clips long options. Keep the full URLs in the wrapping help text.
        const endpointHelp = endpoints.map(([, label, url]) => label + ' · ' + isolateLtr(url));
        endpointHelp.push(_("When an app requests diagnostics, the API returns the response from this endpoint. This choice does not affect routine checks or manual diagnostics in LuCI."));
        o = s.taboption('api', form.ListValue, 'diagnostics_enabled', _("Official endpoint for API diagnostics"), endpointHelp.join('\n'));
        for (const [value, label] of endpoints) o.value(value, label);
"""+s[j:]
s=s.replace('                    .pg-guard .pg-log-actions > button',"""                    #cbi-proxy_guard-main-diagnostics_enabled .cbi-value-description { white-space:pre-line; overflow-wrap:anywhere }
                    .pg-guard .pg-log-actions > button""")
s,n=re.subn(r"s.taboption\('(\w+)',\s*form.Flag,\s*'",r"flag('\1', '",s)
assert n==15
i=s.index("        let o = flag(")
s=s[:i]+"""        // LuCI forwards title clicks to the widget. Keep its handler and name the native
        // checkbox separately on every render, including after Save and Reset.
        const flag = (tab, name, title, description) => {
            const option = s.taboption(tab, form.Flag, name, title, description);
            const renderFrame = option.renderFrame;
            option.renderFrame = function(...args) {
                const frame = renderFrame.apply(this, args);
                const label = frame.querySelector('label.cbi-value-title');
                const input = frame.querySelector('input[type="checkbox"]');
                if (label && input) {
                    if (!label.id) label.id = 'pg-label-' + name;
                    input.setAttribute('aria-labelledby', label.id);
                }
                return frame;
            };
            return option;
        };
"""+s[i:]
v.write_text(s)
replace(v,"    return pgI18n.runtime(message);",r"""    const text = pgI18n.runtime(message);
    // Keep the start, end and time zone together, as in the schedule status row.
    return pgI18n.direction() === 'rtl'
        ? text.replace(/\d{2}:\d{2}:\d{2}–\d{2}:\d{2}:\d{2} \(UTC[+-]\d{2}:\d{2}\)/g, isolateLtr)
        : text;""")

