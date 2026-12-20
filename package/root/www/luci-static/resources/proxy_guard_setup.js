'use strict';
'require baseclass';
'require ui';
'require rpc';
'require poll';
'require uci';
'require proxy_guard_i18n as pgI18n';

const infoCall=rpc.declare({object:'proxy_guard',method:'setup_info',expect:{'':{}},reject:true,nobatch:true});
const discoverCall=rpc.declare({object:'proxy_guard',method:'setup_discover',params:['proxy_client'],expect:{'':{}},reject:true});
const claimCall=rpc.declare({object:'proxy_guard',method:'setup_claim',expect:{'':{}},reject:true});
const previousCall=rpc.declare({object:'proxy_guard',method:'setup_previous',expect:{'':{}},reject:true});
const confirmCall=rpc.declare({object:'proxy_guard',method:'setup_confirm',params:['id','token'],expect:{'':{}},reject:true,nobatch:true});
const cancelCall=rpc.declare({object:'proxy_guard',method:'setup_cancel',params:['id','token'],expect:{'':{}},reject:true,nobatch:true});
const errorCode=value=>typeof value==='string' ? value.match(/[a-z_]+$/)?.[0] : undefined;
function errorMessage(value) {
 const labels={
  setup_transaction_busy:_('Another settings operation is still in progress.'),
  setup_no_pending_transaction:_('This settings operation has ended.'),
  setup_transaction_mismatch:_('This settings operation has ended.'),
  setup_transaction_owner_mismatch:_('Another session is checking configuration'),
  setup_confirmation_expired:_('The confirmation period expired.'),
  confirmation_timeout:_('The confirmation period expired.'),
  self_check_timeout:_('The router could not verify the applied settings in time.'),
  configuration_changed:_('Configuration changed elsewhere. Reload it before saving.'),
  restart_before_confirmation:_('The router restarted before confirmation.'),
  interrupted_commit:_('Applying the settings was interrupted.'),
  package_install_interrupted:_('The package operation was interrupted.'),
  service_stopped:_('The plugin service stopped before confirmation.'),
  runtime_self_check_failed:_('The applied protection settings could not be verified.')
 };
 const code=errorCode(value);
 return Object.prototype.hasOwnProperty.call(labels,code) ? labels[code] : pgI18n.runtime(value);
}
const errorText=e=>errorMessage(e && (e.message||e.error)) || _('Unable to complete setup');
const list=value=>Array.isArray(value)?value:value?[value]:[];
const lines=value=>Array.from(new Set(String(value||'').split(/[\s,]+/).filter(Boolean)));
const presetOf=d=>d.mode==='guard'&&d.passwall_watch==='1'&&d.boot_guard==='1'?'boot':d.mode||'monitor';
const hasSchedule=d=>!!(d.schedule_start&&d.schedule_end&&d.schedule_start!==d.schedule_end&&
 (!d.schedule_repeat||d.schedule_repeat==='daily'||d.schedule_repeat==='weekdays'&&list(d.schedule_weekdays).length));
const assertResult=r=>{if(!r||r.ok!==true)throw new Error(r&&r.error||_('Invalid setup response'));return r;};
function field(label,input) {
 return E('div',{class:'pg-setup-field'},[E('label',{for:input.id},[label]),input]);
}
function toggle(label,input,description) {
 return E('div',{class:'pg-setup-toggle'},[
  E('label',{class:'cbi-checkbox',for:input.id},[input,E('span',{},[label])]),
  ...(description ? [E('p',{class:'cbi-value-description'},[description])] : [])
 ]);
}
function select(id,options,value){return E('select',{id,class:'cbi-input-select'},options.map(row=>E('option',{value:row[0],selected:row[0]===value?true:null},[row[1]])));}
function presets() {
 return [['monitor',_('Monitor only')],['guard',_('Block Internet access on proxy failure')],
         ['boot',_('Block during startup and proxy failures')]];
}
const wizardStyles = [
 '.pg-setup-wizard{min-width:0;overflow-wrap:anywhere}',
 '.pg-setup-wizard .pg-setup-field{display:grid;grid-template-columns:minmax(0,38%) minmax(0,1fr);align-items:center;gap:.35em 1em;margin:.65em 0}',
 '.pg-setup-wizard .pg-setup-field[hidden]{display:none}',
 '.pg-setup-wizard .pg-setup-field>label{margin:0;text-align:start}',
 '.pg-setup-wizard .pg-setup-field>input,.pg-setup-wizard .pg-setup-field>select,.pg-setup-wizard .pg-setup-field>textarea{width:100%;min-width:0;max-width:100%;box-sizing:border-box;margin:0}',
 '.pg-setup-wizard textarea{resize:vertical}',
 '.pg-setup-wizard .pg-setup-toggle{margin:.65em 0}',
 '.pg-setup-wizard .pg-setup-toggle>label{display:flex;align-items:center;gap:.55em;margin:0}',
 '.pg-setup-wizard .pg-setup-toggle input{flex:none}',
 '.pg-setup-wizard .pg-setup-footer{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:.5em;margin-block-start:1em}',
 '.pg-setup-wizard .pg-setup-footer>button{margin:0;max-width:100%;white-space:normal}',
 '.pg-setup-wizard .pg-setup-review{width:100%;border-collapse:collapse;margin:.8em 0}',
 '.pg-setup-wizard .pg-setup-review th,.pg-setup-wizard .pg-setup-review td{padding:.28em .55em;text-align:start;vertical-align:top;overflow-wrap:anywhere}',
 '.pg-setup-wizard .pg-setup-review th{width:53%;font-weight:600}',
 '.pg-setup-wizard .pg-setup-review tr+tr{border-block-start:1px solid rgba(127,127,127,.25)}',
 '@media(max-width:560px){.pg-setup-wizard .pg-setup-field{grid-template-columns:minmax(0,1fr)}}'
].join('');
return baseclass.extend({
 errorMessage,
 attach:function(view,options){
  this.view=view;this.rawView=options&&options.raw===true;
  if(!this.pollRegistered){
   poll.add(()=>this.pollTransaction(),1);
   this.pollRegistered=true;
  }
  return this.pollTransaction(true);
 },
 dirty:function(){
  const v=this.view;
  return this.rawView ? v.editor && v.editor.value!==v.savedText :
   v.savedFormSnapshot!=null && v.formSnapshot()!==v.savedFormSnapshot;
 },
 settled:function(){
  // Retire samples requested before confirmation or rollback, even with a dirty form.
  const status=this.rawView ? null : this.view.refreshStatus?.(true);
  if(this.suspendedWizard||this.dirty()){
   this.view.updateDraftIndicator?.();
   this.view.showActionError(new Error('configuration_changed'));
   if(this.suspendedWizard){
    this.suspendedWizard=false;
    this.renderWizard();
   }
   return Promise.resolve(status);
  }
  return this.reloadForm(status);
 },
 reloadForm:async function(status){
  const view=this.view;
  if(this.rawView){
   await view.reloadRaw();
   return Promise.all([view.refresh(),ui.changes.init()]);
  }
  view.extraDraft={};view.removedDraft=[];
  const reload=async()=>{
   uci.unload('proxy_guard');
   await view.map.load();
   // A missing section would make LuCI replace the whole form with an empty tab group.
   if(!uci.get('proxy_guard','main'))throw new Error(_("Cannot read this session's plugin configuration"));
   await view.map.reset();
  };
  try{await reload();}
  catch{
   // The transaction is already settled. Retry only the read and render.
   await reload();
  }
  view.savedFormSnapshot=view.formSnapshot();view.updateDraftIndicator();
  return Promise.all([status ? Promise.all([status,view.refreshLogs()]) : view.refresh(true),
                      view.refreshApiCredentials(),ui.changes.init()]);
 },
 pollTransaction:function(initial=false){
  if(this.request)return this.request;
  if(!initial&&!this.active&&this.lastInfoAt!=null&&performance.now()-this.lastInfoAt<5000)return Promise.resolve();
  const requested=this.lastInfoAt=performance.now();const epoch=this.epoch||0;
  this.request=infoCall().then(assertResult).then(async info=>{
   if(epoch!==(this.epoch||0))return;
   const first=!this.info;
   this.info=info;
   if(info.transaction){
    if(!this.active||info.transaction.id!==this.active.id){
     // A second session can finish one transaction and start another between
     // polls. Follow the current transaction so its modal can also close.
     let since=requested;
     if(info.transaction.claimable){
      since=performance.now();
      const claimed=assertResult(await claimCall());
      if(epoch!==(this.epoch||0))return;
      info.transaction=claimed.transaction;
     }
     this.epoch=(this.epoch||0)+1;this.cancelTarget=null;this.setTransaction(info.transaction,since);this.showTransaction();return;
    }
    this.setTransaction(info.transaction,requested);this.renderTransaction();
    if(!this.finishing&&this.cancelTarget===this.active.id&&this.active.owned&&['checking','confirming'].includes(this.active.phase))
     return this.finish(true);
   }else if(this.active){
    const old=this.active,cancelledByPage=this.cancelTarget===old.id;
    this.active=null;this.cancelTarget=null;clearTimeout(this.transactionTimer);this.epoch=(this.epoch||0)+1;ui.hideModal();
    const result=info.last_result;
    await this.settled().catch(e=>this.view.showActionError(e));
    if(!result||result.id!==old.id)return;
    if(result.phase==='confirmed'){
     if(cancelledByPage)this.view.showActionError(new Error(_('These settings were already confirmed.')));
    }else if(result.phase==='rolled_back'){
     if(!cancelledByPage&&result.reason!=='user_cancelled')
      this.view.showActionError(new Error(_('Settings were restored: ')+(errorMessage(result.reason)||_('Unable to complete setup'))));
    }else this.view.showActionError(new Error(errorMessage(result.reason)||_('Unable to complete setup')));
   }else if((first||initial)&&!this.rawView&&!info.wizard_complete&&!this.shown){
    setTimeout(()=>{
     if(epoch===(this.epoch||0)&&!this.active&&!this.shown)this.open(false);
    },0);
   }
  }).catch(e=>{
   if(epoch!==(this.epoch||0))return;
   if(initial)this.view.showActionError(e);
   if(this.active){
    this.active.verification='unverified';this.renderTransaction();
   }
  }).finally(()=>{this.request=null;});
  return this.request;
 },
 setTransaction:function(transaction,requested){
  this.active=transaction;
  const remaining=Number(transaction.remaining_ms);
  const deadline=requested+(Number.isFinite(remaining)&&remaining>0?remaining:0);
  // Once the server starts the confirmation window, subsequent responses
  // may shorten our estimate but may not restart the same countdown.
  const previous=this.transactionDeadline;
  this.transactionDeadline=transaction.phase==='confirming'
   ? {id:transaction.id,at:previous&&previous.id===transaction.id?Math.min(previous.at,deadline):deadline} : null;
  // setup_info samples runtime immediately before replying. Let the latest
  // response remain usable while another poll is in progress.
  this.verificationUntil=performance.now()+3500;
 },
 begin:function(result){
  assertResult(result);this.epoch=(this.epoch||0)+1;this.cancelTarget=null;
  if(result.confirmation_required){this.setTransaction(Object.assign({owned:true},result.transaction),performance.now());this.showTransaction();}
 },
 showTransaction:function(){
  if(this.wizardOpen){
   this.suspendedWizard=true;this.wizardOpen=false;this.renderEpoch++;
   if(this.step!==0 || this.discovery.interfaces.some(row=>this.inputs[row.device]?.checked))this.capture(false);
  }
  this.transactionMessage=E('p',{role:'status','aria-live':'polite'});
  this.confirmButton=E('button',{type:'button',class:'cbi-button cbi-button-action',disabled:true,click:()=>this.finish(false)},[_('Keep these settings')]);
  this.cancelButton=E('button',{type:'button',class:'cbi-button cbi-button-neutral',click:()=>this.finish(true)},[_('Restore previous settings')]);
  pgI18n.modal(ui,_('Confirm protection settings'),[this.transactionMessage,E('p',{},[_('The router restores the previous configuration if you do not confirm. Closing this page does not stop the rollback timer.')]),E('div',{class:'right'},[this.cancelButton,' ',this.confirmButton])]);
  this.renderTransaction();
 },
 renderTransaction:function(){
  if(!this.active||!this.transactionMessage)return;
  clearTimeout(this.transactionTimer);
  const t=this.active,now=performance.now();
  const deadline=this.transactionDeadline?.at||0;
  const remaining=Math.max(0,Math.ceil((deadline-now)/1000));
  const fresh=now<this.verificationUntil;
  const labels={
   allowing:_('Protection rules verified. Internet access is allowed.'),
   blocked:_('Protection rules verified. Internet access is blocked.'),
   monitor:_('Monitoring configuration verified.')
  };
  const verified=fresh&&Object.prototype.hasOwnProperty.call(labels,t.verification);
  if(t.owned!==true)this.transactionMessage.textContent=_('Another session is checking configuration');
  else if(t.phase==='rollback_pending'||this.cancelTarget===t.id)this.transactionMessage.textContent=_('Restoring the previous configuration…');
  else if(t.phase==='confirming'){
   const message=verified?labels[t.verification]:_('Protection status needs verification. You can keep these settings once the check passes.');
   const warning=t.api_scope_changed?' '+_('Active timed API blocks apply to the updated protection scope until their original expiry.'):'';
   this.transactionMessage.textContent=message+warning+' '+_('Seconds remaining to confirm: %s').replace('%s',remaining);
   if(remaining>0){
    const nextTick=deadline-(remaining-1)*1000-now;
    this.transactionTimer=setTimeout(()=>this.renderTransaction(),Math.max(20,verified?Math.min(nextTick,this.verificationUntil-now):nextTick));
   }
  }
  else this.transactionMessage.textContent=_('Checking the applied configuration and protection rules...');
  this.confirmButton.disabled=this.finishing||this.cancelTarget===t.id||t.owned!==true||t.phase!=='confirming'||!verified||!remaining||!t.token;
  this.cancelButton.disabled=this.finishing||t.owned!==true||!['checking','confirming'].includes(t.phase)||!t.token;
 },
 finish:function(cancel){
  if(!this.active||this.finishing)return;
  this.renderTransaction();
  if((cancel?this.cancelButton:this.confirmButton).disabled)return;
  this.finishing=true;
  const epoch=this.epoch=(this.epoch||0)+1;
  this.confirmButton.disabled=true;this.cancelButton.disabled=true;
  const t=this.active;
  if(cancel)this.cancelTarget=t.id;
  return (cancel?cancelCall:confirmCall)(t.id,t.token).then(response=>{
   // A read can observe the durable outcome before the mutation's RPC reply.
   // Ignore late responses once the UI follows a newer transaction or result.
   if(epoch!==this.epoch||this.active?.id!==t.id)return;
   assertResult(response);
   if(cancel&&response.phase==='rollback_pending'){
    this.setTransaction(Object.assign({},t,{phase:'rollback_pending'}),performance.now());
    return;
   }
   this.active=null;this.cancelTarget=null;this.epoch++;clearTimeout(this.transactionTimer);ui.hideModal();
   if(cancel&&response.phase==='confirmed')this.view.showActionError(new Error(_('These settings were already confirmed.')));
   return this.settled().catch(e=>this.view.showActionError(e));
  }).catch(e=>{
   if(epoch!==this.epoch||this.active?.id!==t.id)return;
   this.active.verification='unverified';
   // A racing automatic rollback can hold the lock or finish before this
   // request. Poll the owning transaction and retry only if it is still open.
   if(cancel&&['setup_transaction_busy','setup_no_pending_transaction','setup_confirmation_expired','setup_transaction_mismatch'].includes(errorCode(e.message)))return;
   this.cancelTarget=null;
   this.view.showActionError(new Error(errorText(e)));
  }).finally(()=>{this.finishing=false;this.renderTransaction();});
 },
 fill:function(draft,replace){
  const view=this.view;
  if(replace){
   view.extraDraft={};
   view.removedDraft=Object.keys(uci.get('proxy_guard','main')||{}).filter(k=>k[0]!=='.'&&!(k in draft));
   draft=Object.assign({},draft);
   for(const option of view.formSection.children){
    const key=option.option;
    if(!key||key[0]==='.'||key[0]==='_'||key in draft)continue;
    const current=option.formvalue('main');
    draft[key]=key==='schedule_repeat'&&hasSchedule(draft)?'daily':
     option.default??(Array.isArray(current)?[]:key==='enabled'?'0':'');
   }
  }
  view.extraDraft=view.extraDraft||{};
  for(const key of Object.keys(draft)){
   if(key[0]==='.'||key[0]==='_')continue;
   const option=view.formSection.children.find(o=>o.option===key);
   const widget=option?.getUIElement('main');
   if(widget)widget.setValue(draft[key]);
   else if(!replace||!view.removedDraft.includes(key))view.extraDraft[key]=draft[key];
  }
  if(view.map.checkDepends)view.map.checkDepends();
  view.updateDraftIndicator();
 },
 restorePrevious:function(){
  if(this.active)return this.showTransaction();
  return previousCall().then(assertResult).then(r=>{
   this.fill(r.draft,true);
   pgI18n.modal(ui,_('Review restored settings'),[E('p',{},[_('The previous settings are loaded into the form. Review them and use Save & Apply to activate them.')]),E('button',{type:'button',class:'cbi-button',click:ui.hideModal},[_('Close')])]);
  }).catch(e=>this.view.showActionError(e));
 },
 open:function(reset){
  if(this.active)return this.showTransaction();
  this.step=0;this.scopeChosen=false;this.presetInitialized=false;this.portsKey=null;this.renderEpoch=(this.renderEpoch||0)+1;this.reset=reset;
  this.draft=Object.assign({},this.view.currentDraft?.()||uci.get('proxy_guard','main')||{});
  // A click can beat the first setup_info response. Only initialize from
  // discovery after the router positively identifies a new installation.
  this.shown=true;
  this.existing=!reset && (this.info?.wizard_complete!==false || this.draft.setup_complete==='1' || this.dirty());
  const epoch=this.renderEpoch;
  return discoverCall(this.draft.proxy_client||'auto').then(assertResult).then(data=>{
   if(epoch!==this.renderEpoch)return;
   this.discovery=Object.assign({},data,{interfaces:data.interfaces.slice()});
   this.ipv6Choice=null;this.ipv6Acknowledged=false;this.ipv6CustomSources=null;
   if(reset)this.draft=Object.assign({},data.defaults||{});
   else if(this.existing){
    this.portsKey=(this.draft.proxy_client||'auto')+':'+data.client.client;
    for(const device of list(this.draft.interfaces)){
     if(!this.discovery.interfaces.some(row=>row.device===device))
      this.discovery.interfaces.push({device,name:_('Unknown state'),saved:true,sources4:[],sources6:[]});
    }
   }
   this.renderWizard();
  }).catch(e=>this.view.showActionError(e));
 },
 capture:function(validate){
  if(this.step===0){
   const selected=this.discovery.interfaces.filter(row=>this.inputs[row.device].checked);
   if(!selected.length)throw new Error(_('Select at least one LAN ingress device'));
   const devices=selected.map(row=>row.device);
   const sameDevices=devices.slice().sort().join('\0')===list(this.draft.interfaces).slice().sort().join('\0');
   const initialize=!this.existing && (!this.scopeChosen || !sameDevices);
   this.draft.interfaces=devices;this.scopeChosen=true;
   if(!sameDevices){
    this.ipv6Acknowledged=false;
    if(this.ipv6Choice==='detected'||this.draft.ipv6_scope_mode==='detected')this.ipv6Choice='';
   }
   if(initialize){
    for(const key of ['sources4','sources6'])this.draft[key]=Array.from(new Set(selected.flatMap(row=>row[key]||[])));
    const local=this.discovery.interfaces.filter(row=>row.recommended||selected.includes(row));
    for(const key of ['local4','local6'])this.draft[key]=Array.from(new Set(local.flatMap(row=>row[key]||[])));
    // Preserve reported IPv6 prefixes; explicit scope selection follows.
    this.ipv6Choice='';this.ipv6Acknowledged=false;this.ipv6CustomSources=null;
   }
  }else if(this.step===1){
   if(this.mode.value==='boot')this.watch.checked=true;
   if(this.mode.value!==this.initialMode || !this.existing ||
      this.mode.value==='guard' && this.watch.checked && this.draft.passwall_watch!=='1')
    this.draft.boot_guard=this.mode.value==='boot'?'1':'0';
   this.draft.mode=this.mode.value==='monitor'?'monitor':'guard';
   this.draft.enabled=this.enable.checked?'1':'0';
   this.draft.socks_port=this.socks.value;
   this.draft.proxy_client=this.client.value;
   this.draft.passwall_watch=this.watch.checked?'1':'0';
   this.draft.passwall_log_watch=this.logWatch.checked?'1':'0';
   this.draft.client_auto_ports=this.autoPorts.checked?'1':'0';
   this.draft.schedule_enabled=this.schedule.checked&&hasSchedule(this.draft)?'1':'0';
   if(hasSchedule(this.draft)&&!this.draft.schedule_repeat)this.draft.schedule_repeat='daily';
   const portsKey=this.client.value+':'+this.discovery.client.client;
   if(this.portsKey!==portsKey&&this.discovery.client.available&&(this.client.value==='auto'||this.client.value===this.discovery.client.client)){
    this.draft.proxy_ports=list(this.discovery.client.proxy_ports).map(String);
    this.draft.dns_ports=Array.from(new Set(['53',...list(this.discovery.client.dns_ports).map(String)]));
    this.portsKey=portsKey;
   }
  }else if(this.step===2){
   for(const key of ['sources4','sources6','local4','local6','proxy_ports','dns_ports'])this.draft[key]=lines(this.inputs[key].value);
   const choice=this.ipv6Mode.value;
   if(validate!==false&&!choice)throw new Error(_('Choose an IPv6 protection scope explicitly.'));
   if(validate!==false&&!this.ipv6Acknowledge.checked)throw new Error(_('Confirm the IPv6 scope independently of IPv4.'));
   if (choice) {
    this.draft.ipv6_protect=choice==='none'?'0':'1';
    this.draft.ipv6_scope_mode=choice==='detected'?'detected':'manual';
   }
   if (choice==='none') this.draft.sources6=[];
   else if (validate!==false&&!this.draft.sources6.length) throw new Error(_('Enter IPv6 addresses or prefixes, or explicitly choose no IPv6 matching.'));
   if (choice==='custom') this.ipv6CustomSources=this.inputs.sources6.value;
   this.ipv6Choice=choice;this.ipv6Acknowledged=this.ipv6Acknowledge.checked;
   this.draft.exit_check=this.exitCheck.checked?'1':'0';
   this.draft.expected_exit4=this.expected.value;
  }
 },
 renderWizard:function(){
  this.renderEpoch=(this.renderEpoch||0)+1;this.nextPending=false;
  this.wizardOpen=true;
  this.inputs=Object.create(null);const body=[];
  const names=[_('LAN ingress devices'),_('Protection preset'),_('Scope and exceptions'),_('Review settings')];
  // Keep the step number and total in order inside right-to-left titles.
  const progress='\u2066'+(this.step+1)+' / '+names.length+'\u2069';
  const title=_('Protection setup wizard')+' · '+progress+' · '+names[this.step];
  body.push(E('p',{},[_('Only traffic passing through this router can be protected. Settings take effect only after Save & Apply.')]));
  if(this.step===0){
   for(const row of this.discovery.interfaces){
    const current=list(this.draft.interfaces);
    const checked=!this.scopeChosen&&!this.existing?row.recommended:current.includes(row.device);
    const input=E('input',{id:'pg-setup-if-'+row.device,type:'checkbox',checked:checked?true:null});
    this.inputs[row.device]=input;
    body.push(toggle(row.device+' ('+row.name+')',input,row.saved?'':(row.up?_('Interface is up'):_('Interface is down'))+' · '+row.sources4.concat(row.sources6).join(', ')));
   }
   if(!this.discovery.interfaces.length)body.push(E('p',{},[_('No eligible LAN device was found. Configure the existing network first; this wizard does not create interfaces.')]));
  }else if(this.step===1){
   const profile=this.discovery.client;
   if(!this.presetInitialized){
    if(!this.existing){
     this.draft.enabled='1';
     this.draft.passwall_watch=profile.available?'1':'0';
     this.draft.passwall_log_watch=this.draft.client_auto_ports=this.draft.passwall_watch;
     if(profile.available){this.draft.proxy_client=profile.client;this.draft.socks_port=String(profile.socks_port);}
    }
    this.presetInitialized=true;
   }
   this.initialMode=presetOf(this.draft);
   this.mode=select('pg-setup-mode',presets(),this.initialMode);
   this.enable=E('input',{id:'pg-setup-enabled',type:'checkbox',checked:this.draft.enabled==='1'?true:null});
   this.client=select('pg-setup-client',['auto','passwall','passwall2','openclash','nikki','homeproxy'].map(v=>[v,v==='auto'?_('Automatic detection'):v]),this.draft.proxy_client||'auto');
   this.socks=E('input',{id:'pg-setup-socks',type:'number',min:1,max:65535,value:this.draft.socks_port||'1070'});
   this.watch=E('input',{id:'pg-setup-watch',type:'checkbox',checked:this.draft.passwall_watch==='1'?true:null});
   this.logWatch=E('input',{id:'pg-setup-log',type:'checkbox',checked:this.draft.passwall_log_watch==='1'?true:null});
   this.autoPorts=E('input',{id:'pg-setup-auto',type:'checkbox',checked:this.draft.client_auto_ports==='1'?true:null});
   this.initialSocks=this.socks.value;
   const dependencies=()=>{
    if(this.mode.value==='boot')this.watch.checked=true;
    this.watch.disabled=this.mode.value==='boot';
    this.logWatch.disabled=this.autoPorts.disabled=!this.watch.checked;
   };
   this.socks.addEventListener('input',()=>{this.autoPorts.checked=false;});
   this.autoPorts.addEventListener('change',()=>{this.initialSocks=this.socks.value;});
   this.mode.addEventListener('change',dependencies);
   this.watch.addEventListener('change',dependencies);dependencies();
   const plan=hasSchedule(this.draft);
   this.schedule=E('input',{id:'pg-setup-schedule',type:'checkbox',disabled:plan?null:true,checked:plan&&this.draft.schedule_enabled==='1'?true:null});
   body.push(field(_('Preset'),this.mode),toggle(_('Enable after Save & Apply'),this.enable),
    field(_('Proxy client'),this.client),field(_('Local SOCKS port'),this.socks),
    toggle(_('Monitor proxy client services'),this.watch),toggle(_('Watch proxy client runtime log'),this.logWatch),
    toggle(_('Use detected client listener ports'),this.autoPorts),toggle(_('Keep scheduled protection enabled'),this.schedule));
   if(!profile.available){
    const errors={no_supported_client_installed:_('No supported proxy client found'),
     selected_client_not_installed:_('Selected proxy client is not installed'),
     multiple_clients_select_one:_('Multiple clients found; select one')};
    body.push(E('p',{},[errors[profile.error]||_('Automatic client detection is ambiguous or unavailable. Select the client and verify the listener ports.')]));
   }
  }else if(this.step===2){
   const scopeFields=[
    ['sources4',_('Protected IPv4 addresses')],['sources6',_('Protected IPv6 addresses')],
    ['local4',_('Allowed LAN IPv4 networks')],['local6',_('Allowed LAN IPv6 networks')],
    ['proxy_ports',_('Local proxy ingress ports')],['dns_ports',_('DNS redirect destination ports')]
   ];
   const rows={};
   for (const [key,label] of scopeFields) {
    const input=E('textarea',{id:'pg-setup-'+key,rows:2,dir:'ltr'},[list(this.draft[key]).join('\n')]);
    this.inputs[key]=input;
    rows[key]=field(label,input);
   }
   const existing=this.existing;
   const prefixes=list(this.draft.sources6);
   const existingScope=this.draft.ipv6_protect==='0' || !prefixes.length ? 'none' :
     this.draft.ipv6_scope_mode==='detected' ? 'detected' : prefixes.length===1 && prefixes[0]==='::/0' ? 'all' : 'custom';
   const scope=this.ipv6Choice ?? (existing ? existingScope : '');
   this.ipv6Mode=select('pg-setup-ipv6-scope',[
    ['',_('Choose IPv6 scope')],['detected',_('IPv6 prefixes reported by selected interfaces')],
    ['custom',_('Specify IPv6 addresses or prefixes')],['all',_('All IPv6 sources on selected ingress devices')],
    ['none',_('Do not match IPv6 sources')]],scope);
   this.ipv6Acknowledge=E('input',{id:'pg-setup-ipv6-confirm',type:'checkbox',checked:this.ipv6Acknowledged?true:null});
   const ipv6Input=this.inputs.sources6;
   const updateScope=(choice,initial=false)=>{
    rows.sources6.hidden=choice==='' || choice==='none';
    ipv6Input.readOnly=choice!=='custom';
    if (choice==='all') ipv6Input.value='::/0';
    else if (choice==='detected'&&!(existing&&initial)) {
     const selected=this.discovery.interfaces.filter(row=>list(this.draft.interfaces).includes(row.device));
     ipv6Input.value=Array.from(new Set(selected.flatMap(row=>row.sources6||[]))).join('\n');
    } else if (choice==='custom') ipv6Input.value=this.ipv6CustomSources ?? prefixes.join('\n');
   };
   this.ipv6Mode.addEventListener('change',()=>{
    if (!ipv6Input.readOnly) this.ipv6CustomSources=ipv6Input.value;
    updateScope(this.ipv6Mode.value);
    this.ipv6Acknowledge.checked=false;
   });
   ipv6Input.addEventListener('input',()=>{this.ipv6Acknowledge.checked=false;});
   updateScope(scope,true);
   body.push(rows.sources4,field(_('IPv6 protection scope'),this.ipv6Mode),rows.sources6,
    E('p',{class:'alert-message warning'},[_('IPv4 and IPv6 scopes are independent. Selecting one IPv4 device does not select the same device in IPv6. All-source IPv6 matching includes other devices routed through these ingress interfaces; no IPv6 matching leaves that traffic unprotected.')]),
    toggle(_('I have checked the IPv6 scope independently of IPv4'),this.ipv6Acknowledge),
    rows.local4,rows.local6,rows.proxy_ports,rows.dns_ports);
   this.exitCheck=E('input',{id:'pg-setup-exit-check',type:'checkbox',checked:this.draft.exit_check==='1'?true:null});
   this.expected=E('input',{id:'pg-setup-expected',type:'text',dir:'ltr',value:this.draft.expected_exit4||''});
   const expectedRow=field(_('Expected proxy exit IPv4'),this.expected);
   expectedRow.hidden=!this.exitCheck.checked;
   this.exitCheck.addEventListener('change',()=>{expectedRow.hidden=!this.exitCheck.checked;});
   body.push(toggle(_('Verify proxy exit IPv4'),this.exitCheck,
    _('Exit IPv4 verification uses the official HTTPS endpoint by default.')),expectedRow);
  }else{
   this.draft.setup_complete='1';
   const yes=value=>value==='1'?_('Enabled'):_('Disabled');
   const preset=presetOf(this.draft),watching=this.draft.passwall_watch==='1';
   const automatic=watching&&this.draft.client_auto_ports==='1';
   const detected=this.discovery.client;
   const ports=key=>Array.from(new Set([...list(this.draft[key]),...(automatic&&detected.available?list(detected[key]):[])].map(String))).join(', ');
   const mode=(presets().find(option=>option[0]===preset) || presets()[0])[1];
   const ipv6Scope=this.draft.ipv6_protect==='0' ? _('IPv6 traffic is outside this protection scope') :
      list(this.draft.sources6).join(', ');
   const summary=[
    [_('Enable protection'),yes(this.draft.enabled)],[_('Operating mode'),mode],
    [_('Ingress devices'),list(this.draft.interfaces).join(', ')],
    [_('Protected IPv4 addresses'),list(this.draft.sources4).join(', ')],
    [_('IPv6 protection scope'),ipv6Scope],
    [_('Allowed LAN IPv4 networks'),list(this.draft.local4).join(', ')],
    [_('Allowed LAN IPv6 networks'),list(this.draft.local6).join(', ')],
    [_('Proxy client'),this.draft.proxy_client==='auto'?_('Automatic detection'):this.draft.proxy_client],
    [_('Use detected client listener ports'),yes(automatic?'1':'0')],
    [_('Local SOCKS port'),automatic&&detected.available&&detected.socks_port?String(detected.socks_port):this.draft.socks_port],
    [_('Local proxy ingress ports'),ports('proxy_ports')],
    [_('DNS redirect destination ports'),ports('dns_ports')],
    [_('Monitor proxy client services'),yes(this.draft.passwall_watch)],
    [_('Watch proxy client runtime log'),yes(watching&&this.draft.passwall_log_watch)],
    [_('Block during startup and proxy failures'),yes(preset==='boot'?'1':'0')],
    [_('Scheduled protection'),yes(this.draft.schedule_enabled)+(this.draft.schedule_enabled==='1' ?
        ' · \u2066'+this.draft.schedule_start+'–'+this.draft.schedule_end+' UTC'+(this.draft.schedule_utc_offset||'+00:00')+'\u2069' : '')],
    [_('Verify proxy exit IPv4'),yes(this.draft.exit_check)+(this.draft.exit_check==='1'?' · '+this.draft.expected_exit4:'')]
   ];
   body.push(E('table',{class:'pg-setup-review','aria-label':_('Review settings')},
    summary.map(row=>E('tr',{},[E('th',{scope:'row'},[row[0]]),E('td',{dir:'auto'},[row[1]||'—'])]))));
   body.push(E('p',{},[_('Self-check validates configuration and real rule state. A proxy outage keeps protection blocked; it does not disable protection.')]));
  }
  this.wizardError=E('p',{class:'error',role:'alert'});body.push(this.wizardError);
  const next=async()=>{
   if(this.nextPending)return;
   const epoch=this.renderEpoch,button=this.nextButton,step=this.step;
   this.nextPending=true;button.disabled=true;
   if(step===1)this.client.disabled=true;
   try{
    if(step===1){
     if(!/^\d+$/.test(this.socks.value)||Number(this.socks.value)<1||Number(this.socks.value)>65535){
      this.socks.reportValidity?.();
      throw new Error(_('Local SOCKS port')+_(' is outside the allowed range')+' (1–65535)');
     }
     if(this.socks.value!==this.initialSocks)this.autoPorts.checked=false;
     const result=assertResult(await discoverCall(this.client.value));
     if(epoch!==this.renderEpoch)return;
     this.discovery.client=result.client;
     if(this.watch.checked&&this.autoPorts.checked&&result.client.available&&result.client.socks_port)
      this.socks.value=String(result.client.socks_port);
    }
    this.capture();this.step++;this.renderWizard();
   }catch(e){if(epoch===this.renderEpoch)this.wizardError.textContent=errorText(e);}
   finally{if(epoch===this.renderEpoch){this.nextPending=false;button.disabled=false;if(step===1)this.client.disabled=false;}}
  };
  const later=()=>{this.wizardOpen=false;this.renderEpoch++;this.nextPending=false;ui.hideModal();};
  const apply=()=>{this.wizardOpen=false;this.fill(this.draft,this.reset);ui.hideModal();return this.view.handleSaveApply();};
  body.push(E('div',{class:'pg-setup-footer'},[
   E('button',{type:'button',class:'cbi-button cbi-button-neutral',click:later},[_('Set up later')]),
   ...(this.step ? [E('button',{type:'button',class:'cbi-button cbi-button-neutral',
    click:()=>{try{this.capture(false);this.step--;this.renderWizard();}catch(e){this.wizardError.textContent=errorText(e);}}},[_('Previous step')])] : []),
   this.nextButton=E('button',{type:'button',class:'cbi-button cbi-button-action',disabled:this.step===0&&!this.discovery.interfaces.length?true:null,click:this.step===3?apply:next},[this.step===3?_('Save & Apply'):_('Next step')])
  ]));
  pgI18n.modal(ui,title,[E('div',{class:'pg-setup-wizard'},[E('style',{},[wizardStyles]),...body])]);
 }
});

