if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
// Only changed strings and the six corrected view behaviors. No network or saved state.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const root=__dirname+'/src',basePath='package/root/www/luci-static/resources/';
const file=p=>fs.readFileSync(root+'/'+p,'utf8');
const rows=file('package/i18n/messages.tsv').split('\n');
const edits=[707,708,821,941,998].map(n=>rows[n-1].split('\t'));
const data=[];
async function run(fw,locale,col){
 const buf=fs.readFileSync(root+'/package/root/usr/lib/lua/luci/i18n/proxy-guard.'+locale+'.lmo'),TR={};
 for(let i=buf.readUInt32BE(buf.length-4);i<buf.length-4;i+=16){
  const start=buf.readUInt32BE(i+8);
  TR[buf.readUInt32BE(i).toString(16).padStart(8,'0')]=buf.toString('utf8',start,start+buf.readUInt32BE(i+12));
 }
 const c=vm.createContext({window:{TR},TR});
 vm.runInContext(fs.readFileSync('gettext/'+fw+'.js','utf8').split('function cbi_d_add')[0],c);
 const _=key=>c._(key);
 const extra=col===null?JSON.parse(file('package/i18n/'+locale+'.json')):null;
 for(const r of edits)assert.equal(_(r[1]),extra?extra[r[1]]:r[col],fw+' '+locale+' '+r[1]);
 // Reuse the test file's small DOM/RPC stubs. Only exercise the new exit, time and select assertions.
 const spec=file('tests/i18n_test.js');
 const part=(a,b)=>{const i=spec.indexOf(a),j=spec.indexOf(b,i);assert(i>=0&&j>i);return spec.slice(i,j)};
 const fn=part('async function checkLocalizedViews','    assert.equal(page.dir,')+
   part("    overview.updateLogs({entries:[{level:'notice',time:1,message:'定时保护窗口","    const labels=['General settings'")+
   'return {fields,overview,ctx,load};}';
 // LuCI rerenders flags after a save/reset. Simulate its frame API, including hidden flags.
 const wrapper=fn.replace('const item={option:name,name,title,description,choices:[]',
  'const item={renderFrame(frame){return frame;},type,option:name,name,title,description,choices:[]');
 const {fields,overview,ctx,load}=await new Function('root','fs','require','assert','basePath','return ('+wrapper+')')(root,fs,require,assert,basePath)(locale,_);
 const flags=fields.filter(f=>f.type===ctx.form.Flag);
 assert.equal(flags.length,15);
 const ids=new Set();
 for(const f of flags){
  for(const previous of ['', 'existing-'+f.name]){
   const label={id:previous,textContent:f.title},input={setAttribute(k,v){this[k]=v;}};
   const frame={querySelector(sel){if(sel==='label.cbi-value-title')return label;if(sel==='input[type="checkbox"]')return input;}};
   assert.equal(f.renderFrame(frame),frame);
   assert(label.id&&label.textContent);
   if(previous)assert.equal(label.id,previous);
   assert.equal(input['aria-labelledby'],label.id);
   ids.add(label.id);
  }
 }
 assert.equal(ids.size,flags.length*2);
 const setup=ctx.pgSetup=load(basePath+'proxy_guard_setup.js');
 const raw=load(basePath+'view/proxy-guard/raw.js');
 let prompt;ctx.ui.addNotification=(_,el)=>{prompt=el.textContent;};
 for(const message of ['only','Official diagnostics are available through the authorized API only']){
  raw.showActionError(new Error(message));
  assert.equal(prompt,_(edits[4][1]));
  for (const k of ['Test proxy settings in this form','Run official HTTPS diagnostics'])assert(prompt.includes(_(k)),k);
 }
 const summary=vm.runInContext('(function(){'+file(basePath+'proxy_guard_setup.js').split('return baseclass.extend({')[0]+'\nreturn scheduleSummary})()',ctx);
 const pending=_(edits[3][1]);
 for(const [enabled,mode]of [['0','guard'],['1','monitor'],['1','guard']]){
  const result=summary({schedule_enabled:'1',schedule_start:'23:00:00',schedule_end:'01:00:00',enabled,mode});
  assert.equal(result.includes(pending),mode==='monitor'||enabled==='0');
 }
 for(const outcome of ['match','mismatch',undefined]){
  overview.updateStatus({phase:'blocked',enforcement:'blocked',mode:'guard',exit_check:{enabled:true,outcome}});
  assert.equal(overview.statusRows.get('exit').value.textContent,_(({match:'Passed',mismatch:'Exit IPv4 differs from the expected address'})[outcome]||edits[2][1]));
 }
 if(locale==='fa')for (const off of ['+08:00','-03:30','+05:45']){
  const interval='23:00:00–01:00:00 (UTC'+off+')';
  const log={level:'notice',time:1,message:'定时保护窗口 23:00:00–01:00:00（UTC'+off+'），局域网和 DNS 保留'};
  overview.updateLogs({entries:[log]});
  assert(overview.logBox.textContent.includes('\u2066'+interval+'\u2069'));
 }
 data.push({fw,locale,prompt,pending,exit:_(edits[2][1]),help:fields.find(f=>f.name==='diagnostics_enabled').description});
 console.log(fw,locale,'PASS updated LMO, #1 #2 #3 #4 #5 and RTL for fa');
}
(async()=>{for(const fw of ['ow25','is24'])for(const [locale,col]of [['zh-cn',0],['en',1],['ja',2],['ru',null],['fa',null]])await run(fw,locale,col);fs.writeFileSync('focused.json',JSON.stringify(data,null,2)+'\n')})().catch(e=>{console.error(e);process.exitCode=1});
