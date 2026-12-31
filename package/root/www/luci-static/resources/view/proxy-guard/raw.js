'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require proxy_guard_i18n as pgI18n';
'require proxy_guard_setup as pgSetup';
const name='proxy_guard';
const object='proxy_guard';
const infoCall=rpc.declare({object,method:'raw_info',expect:{'':{}},reject:true,nobatch:true});
const parseCall=rpc.declare({object,method:'raw_parse',params:['text','token'],expect:{'':{}},reject:true,nobatch:true});
const applyCall=rpc.declare({object,method:'apply',params:['confirm_flow','raw_token'],expect:{'':{}},reject:true,nobatch:true});
function result(r){if(!r||r.ok!==true)throw new Error(r&&r.error||'raw_validation_failed');return r;}
function diagnostic(error){
 const code=error&&error.message||'';
 if(code.includes('session_permissions_updated'))return _('Sign out of LuCI and sign in again to use updated permissions.');
 if(/access denied|permission denied/i.test(code))return _('Sign out and sign in again to load raw editor permissions.');
 // Older rpcd replies may contain only the final word of an English validation error.
 switch(code.match(/\braw_[a-z_]+\b/g)?.pop() || code){
  case 'public':return _('Choose Official HTTPS or Third-party HTTPS for connection checks.');
  case 'maximum':return _('Default API block duration must not exceed the maximum.');
  case 'provider':return _('Select a valid exit IPv4 lookup method.');
  case 'switch':return _('Set api_enabled and diagnostics_enabled to 0 or 1.');
  case 'only':return pgSetup.errorMessage('Official diagnostics are available through the authorized API only');
  case 'raw_configuration_changed':
  case 'raw_staged_configuration_changed':return _('Configuration changed elsewhere. Reload it before saving.');
  case 'raw_snapshot_expired':
  case 'raw_token_invalid':return _('Configuration snapshot expired. Reload the configuration.');
  case 'raw_session_invalid':return _('Sign out and sign in again to load raw editor permissions.');
  case 'raw_too_large':return _('This editor accepts up to 64 KiB. Shorten the configuration and try again.');
  case 'raw_main_required':return _("The main section is missing or has the wrong type. Use config proxy_guard 'main'.");
  case 'raw_section_invalid':
  case 'raw_too_many_sections':return _('Keep only the main section of type proxy_guard.');
  case 'raw_secret_marker_invalid':return _('A placeholder for a saved secret is in the wrong field. Reload the configuration and check the field.');
  case 'raw_storage_unavailable':return _('Cannot store the draft. Check the available space on the router.');
  case 'raw_session_unavailable':
  case 'raw_configuration_unavailable':return _('Cannot read the current configuration. Reload the page.');
  case 'raw_random_unavailable':
  case 'raw_target_invalid':return _('Cannot open the configuration editor. Reload the page and try again.');
  case 'raw_syntax_invalid':return _('Check the UCI syntax, including quotation marks and section names.');
  case 'raw_option_invalid':return _('Use up to 64 English letters, digits, hyphens or underscores for each option name.');
  case 'raw_list_invalid':return _('Each list can contain up to 256 entries.');
  case 'raw_text_invalid':
  case 'raw_value_invalid':
  case 'raw_validation_failed':return _('Cannot validate this draft. Check UCI syntax, required fields, addresses and ports.');
 }
 return pgSetup.errorMessage(code)||code||_('Apply failed');
}
return view.extend({
 load:function(){return infoCall().then(result).catch(e=>({error:diagnostic(e)}));},
 render:function(info){
  if(info.error){this.handleSave=null;this.handleSaveApply=null;this.handleReset=null;return pgI18n.decorate(E('div',{},[E('h2',{},[_('Raw UCI configuration')]),E('p',{class:'alert-message warning'},[info.error])]));}
  this.info=info;this.savedText=info.text;
  this.editor=E('textarea',{id:'pg-raw-editor','aria-label':_('Raw UCI configuration'),class:'cbi-input-textarea',rows:28,spellcheck:'false',autocomplete:'off',autocapitalize:'off',wrap:'off',dir:'ltr',style:'box-sizing:border-box;width:100%;min-height:28em;resize:vertical;direction:ltr;text-align:left;unicode-bidi:plaintext;font-family:monospace;',input:()=>{this.showValidation(null);this.updateDraftIndicator();}},[info.text]);
  this.templateWarning=E('div');this.showTemplateWarning(info.template_loaded);
  this.validationFeedback=E('div',{role:'status','aria-live':'polite'},[]);this.showValidation(info.validation);
  const template=()=>pgI18n.modal(ui,_('Default template'),[
   E('p',{},[_('Replace the current draft with the default template? Unsaved edits will be lost. Applying the unchanged template turns off Proxy Guard.')]),
   E('div',{class:'pg-dialog-actions'},[E('button',{type:'button',class:'cbi-button',click:ui.hideModal},[_('Cancel')]),E('button',{type:'button',class:'cbi-button cbi-button-action',click:()=>{this.editor.value=this.info.template;this.showValidation(null);this.updateDraftIndicator();ui.hideModal();}},[_('Use template')])])]);
  const download=()=>{const url=URL.createObjectURL(new Blob([this.editor.value],{type:'text/plain;charset=utf-8'}));const link=E('a',{href:url,download:name+'.uci'});document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);};
  const root=E('div',{class:'pg-guard pg-raw'},[
   E('style',{},[pgSetup.pageStyles,`
    .pg-raw > p, .pg-raw > [role="status"] > p {
      line-height:1.5; margin-block:.5rem; overflow-wrap:anywhere;
    }
    .pg-raw .pg-raw-back {
      display:inline-flex; align-items:center; gap:.45em; min-height:2.25rem;
      padding-inline:.25rem; border-radius:6px; text-decoration:underline; text-underline-offset:.2em;
    }
    .pg-raw .pg-raw-back::before {
      content:""; width:.45em; height:.45em; border:solid currentColor;
      border-width:0 0 2px 2px; transform:rotate(45deg);
    }
    .pg-raw[dir="rtl"] .pg-raw-back::before { transform:rotate(-135deg) }
    .pg-raw #pg-raw-editor {
      display:block; min-width:0; max-width:100%; margin-block:.75rem; padding:.75rem;
      border:1px solid rgba(123,145,175,.44); border-radius:6px; box-shadow:none;
      line-height:1.4; white-space:pre; overflow:auto; overflow-wrap:normal; word-break:normal;
    }
    .pg-raw #pg-raw-editor:focus, .pg-raw .pg-raw-back:focus-visible {
      outline:2px solid #5269e1; outline-offset:-2px;
    }
   `]),
   E('h2',{},[_('Proxy Guard')+' · '+_('Raw UCI configuration')]),
   E('p',{},[_('Save keeps changes pending. Save & Apply checks and applies them. Leave placeholders unchanged to keep saved secrets.')]),
   E('p',{},[E('a',{class:'pg-raw-back',href:'proxy-guard'},[_('Proxy Guard')])]),
   this.templateWarning,this.editor,this.validationFeedback,
   E('p',{class:'cbi-value-description'},[_('The download includes unsaved edits and any secrets you typed. Hidden values stay hidden, so the file may be incomplete for recovery.')]),
   E('div',{class:'cbi-page-actions'},[
    E('button',{type:'button',class:'cbi-button',click:()=>this.runAction(()=>this.validate())},[_('Validate configuration')]),' ',
    E('button',{type:'button',class:'cbi-button',click:template},[_('Load default template')]),' ',
    E('button',{type:'button',class:'cbi-button',click:download},[_('Download editor contents')])])]);
  setTimeout(()=>pgSetup.attach(this,{raw:true}),0);
  this.root=root;return pgI18n.decorate(root);
 },
 showTemplateWarning:function(loaded){
  this.templateWarning.replaceChildren();
  if(loaded)this.templateWarning.appendChild(E('p',{class:'alert-message warning'},[_('Could not read the current settings. The editor loaded the default template. Reload the page before saving to avoid replacing your settings.')]));
 },
 showValidation:function(value){
  if(!this.validationFeedback)return;
  const rows=[];
  if(!value){
   const prompt=_('Not checked yet. Select “Validate configuration” to check this draft.');
   if(this.validationFeedback.textContent===prompt)return;
   rows.push(E('p',{},[prompt]));
  }
  else {
   rows.push(E('p',{class:value.activation_parameters_valid?'':'alert-message warning'},[value.activation_parameters_valid?_('The settings passed validation. Proxy Guard checks the router environment when you enable it.'):_('UCI syntax is valid. To enable Proxy Guard, check required fields, numbers, source addresses and ports.')]));
   for(const [key,label]of [['unknown_fields',_('Unrecognized options are preserved but may have no effect: ')],['ignored_fields',_('These legacy options are ignored: ')]]){
    if(Array.isArray(value[key])&&value[key].length)rows.push(E('p',{class:'alert-message warning'},[label,E('code',{},[value[key].join(', ')])]));
   }
  }
  this.validationFeedback.replaceChildren(...rows);
 },
 updateDraftIndicator:function(){
  if(this.editor.value!==this.savedText)ui.showIndicator('pg-raw-draft',_('Unsaved changes'));else ui.hideIndicator('pg-raw-draft');
 },
 showActionError:function(error){
  ui.addNotification(null,E('p',{dir:pgI18n.direction(),style:'text-align:start'},[diagnostic(error)]),'error');
 },
 validate:function(){
  // Prior validation belongs to the previous draft, not this request.
  this.validationFeedback.replaceChildren();
  const text=this.editor.value;
  if(new TextEncoder().encode(text).length>65536)return Promise.reject(new Error('raw_too_large'));
  return parseCall(text,this.info.token).then(result).then(r=>{if(this.editor.value===text)this.showValidation(r.validation);return r;});
 },
 reloadRaw:function(){
  uci.unload(name);
  return infoCall().then(result).then(info=>{this.info=info;this.editor.value=info.text;this.savedText=info.text;this.showTemplateWarning(info.template_loaded);this.showValidation(info.validation);this.updateDraftIndicator();});
 },
 refresh:function(){return Promise.resolve();},
 stage:function(){
  let expected;const draft=this.editor.value;
  return this.validate().then(parsed=>{expected=parsed.text;return uci.load(name).then(()=>{
   const wanted=parsed.sections;
   const current=[];uci.sections(name,null,section=>current.push(section));
   for(const section of current){const next=wanted[section['.name']];if(!next||next.section_type!==section['.type'])uci.remove(name,section['.name']);}
   for(const [id,section]of Object.entries(wanted)){
    const previous=uci.get(name,id);
    if(!previous)uci.add(name,section.section_type,id);
    const old=uci.get(name,id)||{};
    for(const key of Object.keys(old))if(key[0]!=='.'&&!Object.prototype.hasOwnProperty.call(section.options,key))uci.unset(name,id,key);
    for(const [key,value]of Object.entries(section.options)){
     if(value===this.info.secret_marker||JSON.stringify(old[key])===JSON.stringify(value))continue;
     uci.set(name,id,key,value);
    }
   }
   return uci.save();
  });}).then(()=>this.reloadRaw()).then(()=>{if(this.info.text!==expected){this.editor.value=draft;this.showValidation(null);this.updateDraftIndicator();throw new Error('raw_staged_configuration_changed');}return ui.changes.init();});
 },
 runAction:function(action){
  if(this.busy)return this.busy;
  const controls=this.root?Array.from(this.root.querySelectorAll('button')):[];
  this.editor.readOnly=true;for(const button of controls)button.disabled=true;
  this.busy=Promise.resolve().then(action).catch(e=>this.showActionError(e)).finally(()=>{this.busy=null;this.editor.readOnly=false;for(const button of controls)button.disabled=false;});return this.busy;
 },
 handleSave:function(){return this.runAction(()=>this.stage());},
 handleReset:function(){return this.runAction(()=>this.reloadRaw().then(()=>ui.changes.init()));},
 handleSaveApply:function(){return this.runAction(()=>this.stage().then(()=>applyCall(true,this.info.token)).then(async r=>{
  if(r && !r.ok && r.active_enabled===false){
   // The router can reset the staged switch after an unsuccessful activation.
   await this.reloadRaw();
   await ui.changes.init();
   throw new Error(_('Proxy Guard is still off. Review the pending settings before enabling it again.')+' '+diagnostic(new Error(r.error||'raw_validation_failed')));
  }
  result(r);
  pgSetup.begin(r);
  return Promise.all([this.reloadRaw(),ui.changes.init()]);
 }));}
});
