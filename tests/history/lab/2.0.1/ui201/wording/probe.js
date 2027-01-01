'use strict';
if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const read=(file)=>fs.readFileSync('../src/package/root/'+file,'utf8');
const source=f=>read('www/luci-static/resources/'+f+'.js');
const overview=source('view/proxy-guard/overview'),setup=source('proxy_guard_setup'),raw=source('view/proxy-guard/raw'),runtime=source('proxy_guard_i18n');
const fast=read('usr/lib/proxy-guard/fast-watch.uc'),worker=read('usr/lib/proxy-guard/worker.lua'),rpcd=read('usr/libexec/rpcd/proxy_guard');
const fmt=t=>String(t).replaceAll('\t',' ').replaceAll('\n','⏎');
let data=[['语言','场景','输入','输出','非中日语含汉字','中文字样']];let calls={};
const languages=['zh-cn','en','ja','ru','fa'];
const core=fs.readFileSync('cbi/ow25.js','utf8').split('function cbi_d_add')[0];
const cjk=/[\u3400-\u9fff]/, old=/快速保护|敏感观察|敏感检测|定时保护|健康许可/;
for (const lang of languages) {
 const buf=fs.readFileSync('../src/package/root/usr/lib/lua/luci/i18n/proxy-guard.'+lang+'.lmo');
 const catalog={};
 for(let i=buf.readUInt32BE(buf.length-4);i<buf.length-4;i+=16)catalog[buf.readUInt32BE(i).toString(16).padStart(8,'0')]=buf.toString('utf8',buf.readUInt32BE(i+8),buf.readUInt32BE(i+8)+buf.readUInt32BE(i+12));
 const ctx=vm.createContext({TR:catalog,window:{TR:catalog}});vm.runInContext(core,ctx);
 const _=s=>ctx._(s);
 const put=(step,k,x)=>{
  assert.equal('string',typeof x,lang+step+k);
  if (/%[sdi]/.test(x)) throw Error(lang+step+JSON.stringify(x));
  data.push([lang,step,fmt(k),fmt(x),(!['zh-cn','ja'].includes(lang)&&cjk.test(x))?'Y':'',(lang==='zh-cn'&&old.test(x))?'Y':'']);
  calls[step]=(calls[step]||0)+1;
 };
 const env={_,rpc:{declare:()=>null},baseclass:{extend:x=>x}};
 const run=(script)=>new Function(...Object.keys(env),script)(...Object.values(env));
 env.pgI18n=run(runtime);env.pgSetup=run(setup);
 const coreJS=run(overview.split('return view.extend({')[0]+';return {activityText,recoveryText,blockLabel,checkResultText,exitResultText,scheduleText,udpCheckText,eventText,incidentText};');
 const problem=run(raw.split('return view.extend({')[0]+';return diagnostic;');
 const wizard=run(setup.split('return baseclass.extend({')[0]+';return {scheduleSummary,presetHelp};');
 const event=(k,msg)=>put(k,msg,coreJS.eventText(msg));
 const section=fast.slice(fast.indexOf('let messages ='),fast.indexOf('let message = messages'));
 const actionLabels=fast.slice(fast.indexOf('let labels ='),fast.indexOf('if (source && labels'));
 const east=source=>[...source.matchAll(/'([^'\n]*[\u3400-\u9fff][^'\n]*)'/g)].map(m=>m[1]);
 for(const msg of east(section))event('原生日志',msg);
 for(const suffix of east(actionLabels)){
  event('原生日志扩展','代理客户端的服务或规则正在变更，等待恢复：'+suffix+' [2026-12-27 01:30:00]（仅监测，未阻断）');
  event('原生日志扩展','代理客户端日志显示服务或规则正在变更，已阻断并等待恢复：'+suffix+' [2026-12-27 01:30:00]');
 }
 for(const msg of [...new Set(east(worker).filter(t=>old.test(t)))]){
   const full=msg==='定时保护窗口 '?msg+'23:00:00–01:00:00（UTC-03:30），局域网和 DNS 保留':msg;
   event('工作线程',full);
   if(msg==='代理探测已通过，等待快速保护确认放行')event('工作线程',msg+'（仅监测，未阻断）');
 }
 for(const match of overview.split('const earlierEventText = {')[1].split('};')[0].matchAll(/'([^']+)'\s*:/g))event('兼容旧事件',match[1]);
 for(const code of [...new Set([...read('usr/lib/proxy-guard/raw.lua').matchAll(/'(raw_[a-z_]+)'/g)].map(m=>m[1])),'raw_staged_configuration_changed','raw_validation_failed','public','only','switch','maximum','provider'])put('原始配置',code,problem(new Error(code)));
 for(const mode of ['monitor','guard','boot'])for(const on of [true,false])put('向导预设',mode+' '+on,wizard.presetHelp(mode,on));
 for(const mode of ['monitor','guard']){
  const s={phase:'healthy',check_mode:'public',mode,enforcement:mode==='monitor'?'off':'allowing',heartbeat:{checked_at:100,connectivity_ok:true,last_ok:false}};
  for(const [k,patch] of [
   ['等待',{fast_watch:{phase:'delay',wait_remaining:13.2},enforcement:mode==='monitor'?'off':'blocked'}],
   ['加强验证',{fast_watch:{phase:'sensitive',holding:true},enforcement:mode==='monitor'?'off':'blocked'}],
   ['加强观察',{fast_watch:{phase:'sensitive',holding:false,stable_required:60,stable_elapsed:19}}],
   ['无加强',{fast_watch:{phase:'sensitive',holding:false,stable_required:0}}],
   ['无新记录',{stale:true}],
   ['按时阻断',{schedule:{active:true,finish:'01:00:00',timezone:'UTC-03:30'},block_reasons:mode==='monitor'?[]:['schedule','api','udp'],enforcement:mode==='monitor'?'off':'blocked'}],
   ['出口等待',{exit_check:{enabled:true,mismatch_pending:true,outcome:'timeout'},block_reasons:mode==='monitor'?[]:['exit_mismatch','api'],enforcement:mode==='monitor'?'off':'blocked'}],
   ['启动中',{probe_waiting:'startup',phase:'starting',fast_watch:{phase:'delay',holding:true,wait_remaining:2},enforcement:mode==='monitor'?'off':'blocked'}]
  ]){
   const t={...s,...patch};
   const label=[coreJS.activityText(t),coreJS.recoveryText(t),coreJS.checkResultText(t),...(t.block_reasons||[]).map(k=>coreJS.blockLabel(t,k))];
   if(t.exit_check)label.push(coreJS.exitResultText(t.exit_check));
   put('状态组合',mode+' '+k,label.join(' / '));
  }
  const d={schedule_enabled:'1',enabled:'1',mode,schedule_start:'23:00:00',schedule_end:'01:00:00',schedule_utc_offset:'-03:30',schedule_repeat:'weekdays',schedule_weekdays:['1','6']};
  put('向导日期',mode,wizard.scheduleSummary(d));
  put('概览日期',mode,coreJS.scheduleText({enabled:true,start:d.schedule_start,finish:d.schedule_end,timezone:'UTC-03:30',repeat_mode:'weekdays',weekdays:[1,6],active:true},mode));
 }
}
fs.writeFileSync('事件与状态输出.tsv','\ufeff'+data.map(r=>r.join('\t')).join('\n')+'\n');
console.log('per step',calls,'total',data.length-1,'non-JA/ZH CJK',data.filter(r=>r[4]==='Y').length,'prior expression',data.filter(r=>r[5]==='Y').length);
for(const r of data.filter(r=>r[4]==='Y'||r[5]==='Y'))console.log(r.slice(0,4).join('\t'));

