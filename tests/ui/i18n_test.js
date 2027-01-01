const fs=require('fs'), assert=require('assert');
const root=process.env.PG_SOURCE || require('path').resolve(__dirname,'../..');
const readRows=folder=>fs.readFileSync(root+'/'+folder+'/messages.tsv','utf8').split('\n').filter(line=>line&&!line.startsWith('#')).map(line=>line.split('\t'));
const rows=readRows('package/i18n');
const runtimeSource=fs.readFileSync(root+'/package/root/www/luci-static/resources/proxy_guard_i18n.js','utf8');
const keys=new Set(rows.map(row=>row[1]));
const basePath='package/root/www/luci-static/resources/';
for (const file of [
    basePath+'view/proxy-guard/raw.js',
    basePath+'proxy_guard_setup.js',
    basePath+'view/proxy-guard/overview.js'
]) {
    const source=fs.readFileSync(root+'/'+file,'utf8');
    for(const match of source.matchAll(/\b(?:_|t|pgI18n\.gettext)\(((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'))\)/g)) {
        const key=require('vm').runInNewContext(match[1]);
        assert(keys.has(key),file+': '+key);
    }
}
for(const [locale,index] of [['zh-CN',0],['en',1],['ja',2],['ru',null],['fa',null]]) {
    const extra=index===null?JSON.parse(fs.readFileSync(root+'/package/i18n/'+locale+'.json','utf8')):null;
    const catalog=Object.fromEntries(rows.map(row=>[row[1],index===null?extra[row[1]]:row[index]]));
    assert.equal(catalog['Apply unchecked'],{
        'zh-CN':'强制应用',en:'Apply unchecked',ja:'確認せずに適用',ru:'Применить без проверки',fa:'اعمال بدون بررسی'
    }[locale],locale+' LuCI apply menu');
    const formatTokens=value=>(value.match(/%(?:\d+\$)?[-+ #0]*\d*(?:\.\d+)?[sdifgeuxX]/g)||[]).sort();
    const ipTokens=value=>value.match(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?/g)||[];
    for(const row of rows){
        assert.deepStrictEqual(formatTokens(catalog[row[1]]),formatTokens(row[1]),locale+' format placeholders: '+row[1]);
        for(const ip of ipTokens(row[1]))assert(catalog[row[1]].includes(ip),locale+' technical address: '+ip);
        for(const token of row[1].match(/HH:MM:SS|±HH:MM|::\/0|\/tmp\/log\/passwall\.log|65535/g)||[])assert(catalog[row[1]].includes(token),locale+' technical format: '+row[1]);

    }
    const pg=new Function('baseclass','_',runtimeSource)({extend:x=>x},key=>catalog[key] || key);
    assert.equal(pg.runtime('代理检测正常'),catalog['Proxy check passed']);
    for (const original of ['无法核验 PassWall 防火墙事件订阅', '无法核验 PassWall2 防火墙事件订阅',
                            '等待 PassWall2 当前 nftables 转发规则就绪', '无法核验代理客户端转发方式']) {
        const entry = rows.find(row => row[0] === original);
        assert(entry, 'Missing runtime message: ' + original);
        assert.equal(pg.runtime(original), catalog[entry[1]], locale + ' ' + original);
    }

    const error=pg.runtime('/usr/lib/proxy-guard/worker.lua:68: 入口设备不存在：br-lan');
    assert(error.includes('worker.lua:68: ') && error.endsWith('br-lan'));
    assert(error.includes(catalog['Ingress device does not exist: ']));
    assert.equal(pg.runtime('<img onerror=bad()> curl=7 IP=203.0.113.7'),'<img onerror=bad()> curl=7 IP=203.0.113.7');
    assert(pg.runtime('定时保护窗口 23:00:00–01:00:00（UTC-03:30），局域网和 DNS 保留').includes('UTC-03:30'));
    const fast=fs.readFileSync(root+'/package/root/usr/lib/proxy-guard/fast-watch.uc','utf8');
    const eventBlock=fast.slice(fast.indexOf('let messages ='),fast.indexOf('let message = messages'));
    for(const match of eventBlock.matchAll(/'([^'\n]*[\u3400-\u9fff][^'\n]*)'/g)) {
        const row=rows.find(value=>value[0]===match[1]);
        assert(row,'Full runtime event has no translation: '+match[1]);
        assert.equal(pg.runtime(match[1]),catalog[row[1]],'full lifecycle event '+locale+': '+match[1]);
    }
    assert.equal(pg.runtime(null),null);
}
console.log('PASS translation coverage and Chinese/English/Japanese/Russian/Persian runtime diagnostics preserve technical details');
if (process.argv.includes('--catalog-only')) {
    console.log('Catalog only. The LuCI and LMO integration checks were not run.');
    process.exit(0);
}
{
    const vm=require('vm');
    const cbi=process.env.PG_LUCI_CBI;
    assert(cbi && fs.existsSync(cbi),'Actual LuCI cbi.js is required; set PG_LUCI_CBI to a matching LuCI file');
    const gettextSource=fs.readFileSync(cbi,'utf8').split('function cbi_d_add')[0];
    const viewChecks=[];
    for (const [locale,column] of [['zh-cn',0],['en',1],['ja',2],['ru',null],['fa',null]]) {
        function lmo(path) {
            const data=fs.readFileSync(root+'/'+path+'.'+locale+'.lmo');
            const offset=data.readUInt32BE(data.length-4), catalog={};
            for (let at=offset;at<data.length-4;at+=16) {
                const key=data.readUInt32BE(at).toString(16).padStart(8,'0');
                const start=data.readUInt32BE(at+8),length=data.readUInt32BE(at+12);
                catalog[key]=data.subarray(start,start+length).toString('utf8');
            }
            return catalog;
        }
        const catalog=lmo('package/root/usr/lib/lua/luci/i18n/proxy-guard');
        const context={window:{TR:catalog},TR:catalog};
        vm.createContext(context);vm.runInContext(gettextSource,context);
        const extra=column===null?JSON.parse(fs.readFileSync(root+'/package/i18n/'+locale+'.json','utf8')):null;
        for(const row of rows) assert.equal(context._(row[1]),column===null?extra[row[1]]:row[column],locale+': '+row[1]);
        viewChecks.push(checkLocalizedViews(locale,key=>context._(key)));
    }
    console.log('PASS all packaged LMO entries using actual LuCI gettext and hash implementation');
    Promise.all(viewChecks).then(locales=>console.log('PASS all localized settings groups, raw editor, wizard steps, RTL and technical inputs (actual LuCI gettext; form/RPC stubs): '+locales.join(', '))).catch(e=>{console.error(e);process.exitCode=1;});

}

async function checkLocalizedViews(locale, gettext) {
    const vm = require('vm');
    const tabs = [], sections = [], fields = [], rpcCalls = [];
    let modal;
    const lang = locale === 'zh-cn' ? 'zh-CN' : locale;
    const direction = locale === 'fa' ? 'rtl' : 'ltr';
    const draft = { enabled:'0', mode:'monitor', interfaces:['br-lan'], proxy_client:'auto', socks_port:'1080', exit_check:'0', passwall_watch:'0', schedule_enabled:'0' };
    function walk(node) {
        if (!node || typeof node !== 'object') return [];
        return [node, ...(node.children || []).flatMap(walk)];
    }
    function E(tag, attrs = {}, children = []) {
        if (!Array.isArray(children)) children = [children];
        const node = { tag, attrs, children, id:attrs.id, dir:attrs.dir, className:attrs.class || '',
            get childNodes(){return this.children;},
            get textContent(){return this.children.map(child=>child?.textContent ?? child).join('');},
            set textContent(value){this.children=value ? [String(value)] : [];},
            value:attrs.value == null ? '' : String(attrs.value), checked:attrs.checked != null,
            disabled:attrs.disabled != null, classList:{add(){}}, addEventListener(){},
            replaceChildren(...values){this.children=values;},
            removeChild(value){const index=this.children.indexOf(value);assert(index>=0);this.children.splice(index,1);},
            insertBefore(value,reference){
                if(this.children.includes(value))this.removeChild(value);
                const index=reference===null?this.children.length:this.children.indexOf(reference);
                assert(index>=0);this.children.splice(index,0,value);
            },
            appendChild(value){this.children.push(value);return value;},
            hasAttribute(name){return this.attrs[name]!=null;},
            querySelectorAll(selector){return walk(this).slice(1).filter(n => selector === 'input,textarea' && ['input','textarea'].includes(n.tag));} };
        if (tag === 'textarea') node.value = children.join('');
        if (tag === 'select') node.value = (children.find(n => n.attrs.selected != null) || children[0]).value;
        return node;
    }
    class FormMap {
        constructor(name, title, description){this.name=name;this.children=[];this.description=description;}
        section(kind,...args){
            const list = [];
            const option = (type,name,title,description) => {
                const item={option:name,name,title,description,choices:[],value(key,label){this.choices.push([key,label]);},depends(){},formvalue(){return this.default ?? null;}};
                list.push(item);fields.push(item);return item;
            };
            const section={children:list,option,getOption(name){return list.find(field=>field.name===name);},tab(id,title){tabs.push([id,title]);},taboption(id,...values){const field=option(...values);field.tab=id;return field;}};
            this.children.push(section);sections.push(args);return section;
        }
        async render(){return E('form',{},this.children.flatMap(s => s.children.map(f => E('label',{},[f.title || '',E('input',{id:f.name}),...f.choices.map(v=>E('option',{},[v[1]]))]))));}
    }
    const form={Map:FormMap,NamedSection:{},GridSection:{},Flag:{},Value:{},ListValue:{},DynamicList:{},MultiValue:{}};
    const discovery={ok:true,client:{available:true,client:'passwall2',socks_port:1080,proxy_ports:[1041],dns_ports:[15353]},
        interfaces:[{name:'lan',device:'br-lan',up:true,recommended:true,sources4:['192.0.2.0/24'],sources6:[],local4:['192.0.2.0/24'],local6:[]}]};
    const ui={showModal(title,body){modal={title,body};},hideModal(){},createHandlerFn:(self,fn)=>fn.bind(self),showIndicator(){},hideIndicator(){},addNotification(){},changes:{init:async()=>{}}};
    let applyReply;
    const rpc={declare:spec=>async()=>{rpcCalls.push(spec.method);
        if(spec.method==='apply')return applyReply;
        if(spec.method==='setup_discover')return discovery;
        if(spec.method==='raw_info')return {ok:true,text:"config proxy_guard 'main'\n",template:"config proxy_guard 'main'\n",token:'fixture',validation:{activation_parameters_valid:true}};
        if(spec.method==='status')return {phase:'disabled',enforcement:'off',enabled:false};
        return {ok:true,entries:[]};
    }};
    const ctx={view:{extend:x=>x},baseclass:{extend:x=>x},form,rpc,ui,poll:{add(){}},
        uci:{load:async()=>{},get:(config,section,key)=>key?draft[key]:draft},
        E,_:gettext,document:{documentElement:{lang},addEventListener(){}},window:{location:{pathname:'/admin/services/proxy-guard'}},
        Date,URL,Blob,TextEncoder,performance,setTimeout:()=>0,clearTimeout:()=>{},
        pgSetup:{attach:async()=>{}}};
    vm.createContext(ctx);
    const load = name => vm.runInContext('(function(){'+fs.readFileSync(root+'/'+name,'utf8')+'\n})()',ctx);
    ctx.pgI18n=load('package/root/www/luci-static/resources/proxy_guard_i18n.js');
    const overview=load('package/root/www/luci-static/resources/view/proxy-guard/overview.js');
    const page=await overview.render();await overview.statusRequest;
    assert.equal(page.dir,direction,locale+' main direction');
    overview.updateStatus({phase:'scheduled',enforcement:'blocked',mode:'guard',check_mode:'public',
        schedule:{enabled:true,active:true,start:'05:59:58',finish:'06:00:50',timezone:'UTC+08:00'}});
    const scheduleRow=overview.statusBox.children.find(n=>n.tag==='div' && n.children[0].textContent===gettext('Schedule'));
    assert(scheduleRow.children[1].textContent.includes('\u206605:59:58–06:00:50 (UTC+08:00)\u2069'),locale+' schedule time direction');
    overview.updateLogs({entries:[{level:'notice',time:1,message:'定时保护窗口 05:59:58–06:00:50（UTC+08:00），局域网和 DNS 保留'}]});
    if (direction==='rtl')
        assert(overview.logBox.textContent.includes('\u206605:59:58–06:00:50 (UTC+08:00)\u2069'),locale+' log time direction');
    overview.updateStatus({phase:'blocked',enforcement:'blocked',mode:'guard',exit_check:{enabled:true}});
    assert(overview.statusBox.textContent.includes(gettext('Waiting for the exit IPv4 check')),locale+' retry need not be the first check');
    const endpoint=fields.find(f=>f.name==='diagnostics_enabled');
    for (const [value,key,path] of [['0','Standard heartbeat','/'],['1','Detailed diagnostics','/f']]) {
        assert.equal(endpoint.choices.find(c=>c[0]===value)[1],gettext(key),locale+' short diagnostic label');
        assert(endpoint.description.includes(gettext(key)+' · \u2066https://hb.pghb.app'+path+'\u2069'),locale+' diagnostic endpoint help');
    }
    const labels=['General settings','Protection scope','Connection checks','Scheduled Internet blocking','Failure protection and recovery','Plugin health, logs and recovery','Local control API'];
    assert.deepStrictEqual(tabs.map(v=>v[1]),labels.map(gettext),locale+' all settings groups');
    assert(fields.some(f=>f.name==='expected_exit4')&&fields.some(f=>f.name==='schedule_utc_offset'));
    assert.equal(fields.find(f=>f.name==='schedule_utc_offset').default,'+00:00');
    const offsets=fields.find(f=>f.name==='schedule_utc_offset').choices;
    assert.equal(offsets.length,105,locale+' fixed time zone choices');
    assert.deepStrictEqual(offsets.find(([value])=>value==='+08:00'),['+08:00','UTC+08:00'],locale);
    assert(offsets.every(([value,label])=>label==='UTC'+value),locale+' UTC offsets only');
    assert.equal(fields.find(f=>f.name==='exit_check').default,'0');
    assert.equal(fields.find(f=>f.name==='check_mode').default,'public');
    assert(!fields.some(f=>f.name==='_official_notice'),locale+' no official heartbeat notice');
    const notice = fields.find(f=>f.tab==='connection' && f.name==='_third_party_notice');
    const warning = notice.renderWidget();
    assert.equal(warning.children[0].textContent,gettext('Risk warning and disclaimer'),locale+' third-party HTTPS heading');
    const disclosure = rows.find(row=>row[1].startsWith('With third-party HTTPS checks,'));
    assert.equal(warning.children[1].textContent,gettext(disclosure[1]),locale+' third-party HTTPS disclaimer');
    assert.deepStrictEqual(fields.filter(f=>f.tab==='connection'&&f.name.startsWith('_')&&f!==notice).map(f=>f.renderWidget().children[0]),
        ['Official HTTPS settings','Third-party HTTPS settings','Exit IPv4 verification'].map(gettext));
    const eventIndex = page.children.findIndex(n=>n.tag==='h3'&&n.children[0]===gettext('Event log'));
    assert(eventIndex >= 0,locale+' event heading');
    assert.strictEqual(page.children[eventIndex+1],overview.logWarning,locale+' no static event log notice');
    assert.strictEqual(page.children[eventIndex+2],overview.logBox,locale+' event log follows dynamic warning');
    assert.equal(page.children.at(-1).children[0].children[0],gettext('Clear logs and recovery history'));
    assert.equal(page.children.at(-2).children[0].children[0],gettext('Recovery history'),locale+' recovery history heading');
    assert.equal(walk(page).find(n=>n.id==='pg-tools').children[0].children[0],gettext('Configuration and diagnostics'));
    assert.equal(fields.find(f=>f.name==='_api_advanced').renderWidget().children[0].children[0],gettext('Advanced API diagnostics'));
    for (const name of ['log_kib','debug']) assert.equal(fields.find(f=>f.name===name).tab,'health');
    assert.equal(walk(page).find(n=>n.id==='expected_exit4').dir,'ltr',locale+' technical input direction');
    ctx.window.location.pathname='/admin/services/proxy-guard-raw';
    const raw=load(basePath+'view/proxy-guard/raw.js');
    const editor=raw.render(await raw.load());
    assert.equal(editor.dir,direction,locale+' raw direction');
    assert.equal(raw.editor.value,"config proxy_guard 'main'\n");
    assert(raw.editor.attrs.style.includes('direction:ltr'),locale+' UCI syntax remains LTR');
    assert.equal(raw.editor.dir,'ltr',locale+' decoration preserves the explicit raw editor direction');
    for(const key of ['Validate configuration','Load default template','Download editor contents']) {
        assert(walk(editor).some(n=>n.children.includes(gettext(key))),locale+' raw action '+key);
    }
    raw.editor.value+=' # edit';
    raw.editor.attrs.input();
    assert.equal(raw.validationFeedback.textContent,gettext('Not checked yet. Select “Validate configuration” to check this draft.'));
    raw.showTemplateWarning(true);
    assert.equal(raw.templateWarning.textContent,gettext('Could not read the current settings. The editor loaded the default template. Reload the page before saving to avoid replacing your settings.'));
    raw.showTemplateWarning(false);
    assert.equal(raw.templateWarning.textContent,'');
    const setup=load(basePath+'proxy_guard_setup.js');
    ctx.pgSetup=setup;
    let notification;
    ui.addNotification=(_,body)=>{notification=body;};
    for(const [code,label] of [
        ['raw_too_large','This editor accepts up to 64 KiB. Shorten the configuration and try again.'],
        ['raw_main_required',"The main section is missing or has the wrong type. Use config proxy_guard 'main'."],
        ['raw_secret_marker_invalid','A placeholder for a saved secret is in the wrong field. Reload the configuration and check the field.'],
        ['raw_storage_unavailable','Cannot store the draft. Check the available space on the router.'],
        ['switch','Set api_enabled and diagnostics_enabled to 0 or 1.'],
        ['maximum','Default API block duration must not exceed the maximum.'],
        ['public','Choose Official HTTPS or Third-party HTTPS for connection checks.'],
        ['provider','Select a valid exit IPv4 lookup method.'],
        ['only','Remove hb.pghb.app/f from routine checks. On the Proxy Guard overview, select “Test proxy settings in this form”, then “Run official HTTPS diagnostics”. Official diagnostics use the applied proxy settings.']
    ]){
        raw.showActionError(new Error(code));
        assert.equal(notification.textContent,gettext(label),locale+' '+code);
    }
    const failure='/usr/lib/proxy-guard/setup.lua:26: setup_preflight_failed: [private draft]';
    const advice=gettext('Settings or environment checks failed. On the Proxy Guard overview, select “Check current settings” and resolve any errors before trying again.');
    assert.equal(setup.errorMessage(failure),advice);
    assert.equal(setup.errorMessage('代理客户端类型无效'),gettext('Invalid proxy client type'));
    overview.showActionError(new Error(failure));
    assert(notification.textContent.startsWith(advice));
    assert(notification.textContent.includes('setup_preflight_failed'));
    assert(!notification.textContent.includes('private draft'));
    applyReply={ok:false,active_enabled:false,error:failure};
    raw.stage=async()=>{};
    raw.editor.value='staged edit';
    ctx.uci.unload=()=>{};
    await raw.handleSaveApply();
    assert.equal(raw.editor.value,"config proxy_guard 'main'\n");
    assert.equal(notification.textContent,gettext('Proxy Guard is still off. Review the pending settings before enabling it again.')+' '+advice);
    assert(!raw.editor.readOnly);
    overview.updateLogs({entries:[{level:'notice',time:1,message:'代理客户端日志显示服务或规则正在变更，已阻断并等待恢复（仅监测，未阻断）'}]});
    assert(overview.logBox.textContent.includes(gettext('Proxy client services or rules are changing. Waiting for recovery')+gettext(' (monitor only, no blocking)')));
    overview.updateStatus({phase:'down',enforcement:'off',mode:'monitor',fast_watch:{phase:'delay',wait_remaining:15}});
    assert(overview.statusBox.textContent.includes(gettext('Monitoring only. Proxy checks resume in %s seconds.').replace('%s','15')));
    setup.info={wizard_complete:true};setup.view={showActionError(e){throw e;}};
    const button=key=>{
        const result=modal.body.flatMap(walk).find(n=>n.tag==='button'&&n.children[0]===gettext(key));
        assert(result,locale+' wizard button '+key);return result;
    };
    const titles=['Networks to protect','Protection preset','Scope and exceptions','Review settings'];
    const before=rpcCalls.length;await setup.open(false);
    for(let step=0;step<4;step++){
        assert.equal(setup.step,step);
        assert.equal(modal.title,gettext('Protection setup wizard')+' · \u2066'+(step+1)+'\u00a0/\u00a04\u2069\u00a0· '+gettext(titles[step]));
        assert.equal(modal.body[0].dir,direction);
        assert(!button(step===3?'Save & Apply':'Next step').disabled);
        if(step===2){setup.ipv6Mode.value='none';setup.ipv6Acknowledge.checked=true;}
        if(step<3) await button('Next step').attrs.click();
    }
    assert(rpcCalls.slice(before).every(name=>name==='setup_discover'),locale+' wizard remains draft only');
    setup.setTransaction({id:'test',token:'test-token',owned:true,phase:'confirming',remaining_ms:30000,verification:'blocked'},performance.now());
    setup.showTransaction();
    assert.equal(modal.title,gettext('Confirm protection settings'));assert(!setup.confirmButton.disabled);
    assert(setup.transactionMessage.textContent.includes(gettext('Protection rules verified. Internet access is blocked.')));
    setup.active.verification='unverified';setup.renderTransaction();assert(setup.confirmButton.disabled);
    assert(setup.transactionMessage.textContent.includes(gettext('Protection status needs verification. You can keep these settings once the check passes.')));
    return locale;
}
