'use strict';
if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const src=f=>fs.readFileSync('../src/package/root/'+f,'utf8');
const runtime=fs.readFileSync('cbi/ow25.js','utf8').split('function cbi_d_add')[0];
const js=src('www/luci-static/resources/view/proxy-guard/overview.js');
const lua=src('usr/lib/proxy-guard/extensions.lua');
const fields=(s)=>[...s.matchAll(/(\w+)=response\.(\w+)/g)].map(m=>[m[1],m[2]]);
const api=fields(lua.split('local function diagnostic_result(response)')[1].split('\nend')[0]);
const form=fields(lua.split('local function add(response,host,passed)')[1].split('\n end')[0]);
const synthetic={rc:28,code:0,received_http_status:200,ok:false,reason:'timeout'};
const apply=(mapping)=>Object.fromEntries(mapping.map(([k,v])=>[k,synthetic[v]]));
assert.equal(apply(api).received_http_status,200);
assert(!Object.hasOwn(apply(form),'received_http_status'));
const out=[['语言','入口','模拟字段','界面文案']];
for(const lang of ['zh-cn','en','ja','ru','fa']){
 const buf=fs.readFileSync('../src/package/root/usr/lib/lua/luci/i18n/proxy-guard.'+lang+'.lmo');
 const catalog={};
 for(let i=buf.readUInt32BE(buf.length-4);i<buf.length-4;i+=16)catalog[buf.readUInt32BE(i).toString(16).padStart(8,'0')]=buf.toString('utf8',buf.readUInt32BE(i+8),buf.readUInt32BE(i+8)+buf.readUInt32BE(i+12));
 const ctx=vm.createContext({TR:catalog,window:{TR:catalog}});vm.runInContext(runtime,ctx);
 const _=s=>ctx._(s);
 const screen=new Function('_','rpc','view',js)(_,{declare:()=>null},{extend:x=>x});
 for (const [op,map,expected] of [['test_proxy',form,'The HTTPS request timed out. Try again later.'],['run_diagnostics',api,'The HTTPS response began before the request timed out.']]){
  const input=apply(map),display=screen.httpsError(input);
  assert.equal(display,_(expected));
  out.push([lang,op,JSON.stringify(input),display]);
 }
}
fs.writeFileSync('超时提示.tsv','\ufeff'+out.map(r=>r.join('\t')).join('\n')+'\n');
console.log('Observed independent timeout messages for form vs full diagnostics with synthetic response, '+(out.length-1)+' outputs.');

