"""Evidence cross-check for successful, canceled and expired changes, read-only against exported VM artifacts."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,re
def records(file):
 if not file.is_file():return []
 return [json.loads(x) for x in file.read_text().splitlines()]
table=[]
for s in json.loads(P('ui/index.json').read_text()):
 case=P('runs')/s['case'];meta=json.loads((case/'case.json').read_text());B=case/'browser/evidence';R=case/meta['fw'];name=s['id']
 def emit(check,value):table.append([name,check,'满足'if value else '需复核'])
 if not B.exists():emit('本轮进入浏览器',False);continue
 marks=records(B/'ui.jsonl');ui={r['id']:r.get('value') for r in marks}
 rpc=records(B/'rpc.jsonl');op=lambda fn:[r for r in rpc if r['svc']=='proxy_guard' and r['fn']==fn]
 cfgok=lambda fn: any(r.get('rc')==0 and r.get('x',{}).get('ok')for r in op(fn))
 if meta['scenario']!='ui-api':emit('包版本、UI 版本和最终服务版本',s['build']=='2.0.0 (r10)' and s['after']['ubus'].get('package_release')==10 and '2.0.0' in s['disks']['ipk'])
 if meta['scenario']!='ui-api':emit('插件数据读取正常',bool(op('status')) and all(r.get('rc')==0 for r in op('status')))
 emit('浏览器脚本执行到底',s['result']=='executed' and ui.get('complete') is True)
 emit('带预期的逐项网页测量无差异',bool(s['matched'])and not any(m.get('result')=='review' for m in marks))
 emit('登录和页面期间未记录 JS 错误',not any(m['id']=='js-error'for m in marks))
 if meta['scenario']=='ui-live':
  finish=meta['args'][0]
  emit('应用请求进入自检',any(r.get('trial',{}).get('phase')=='checking' and r['x'].get('ok') and r['x'].get('confirmation_required') for r in op('apply')))
  emit('自检中确认按钮不可用',ui.get('keep.initial.disabled') is True)
  if finish!='cancel':
   emit('核验后可确认',any(r['trial'].get('phase')=='confirming' and r['trial'].get('verification') in ('blocked','allowing') and 0<r['trial'].get('remaining_ms',0)<=30000 for r in op('setup_info')))
  if finish=='keep':
   emit('保留请求成功且重载后启用',cfgok('setup_confirm') and ui.get('wizard.finish.keep') is True and s['after']['uci'].get('enabled')=='1')
   emit('保护运行并放行',s['after']['ubus'].get('enforcement')=='allowing' and s['after']['ubus'].get('last_probe_ok') and s['after']['ubus'].get('firewall_present'))
  else:
   why='user_cancelled' if finish=='cancel' else 'confirmation_timeout'
   emit('主动撤销或无任何保留请求',not op('setup_confirm') and (cfgok('setup_cancel') if finish=='cancel' else not op('setup_cancel')))
   emit('回滚原因正确 '+why,any(r['trial'].get('phase')=='rolled_back' and r['trial'].get('reason')==why for r in op('setup_info')))
   emit('前后配置一致且已回滚到关闭状态',s.get('uci_match') and ui.get('wizard.finish.'+finish) is False and s['after']['ubus'].get('enforcement')=='off' and not s['after']['ubus'].get('firewall_present'))
   recordsfile=R/'evidence/timeline/revisions'
   trace=[x.split()[2] for x in recordsfile.read_text().splitlines()]if recordsfile.is_file()else []
   emit('磁盘配置发生过变化且哈希还原',len(set(trace))>=2 and trace[0]==trace[-1])
 elif meta['scenario']=='ui-api':
  emit('API 在本地测试环境启用，LuCI 可读到授权状态',ui.get('api.configured') is True and s['after']['ubus'].get('package_release')==10)
  for api_id,desired in [('start','allowing'),('held','blocked'),('secondstill','blocked'),('afterchange','blocked'),('released','allowing'),('timed','blocked'),('expired','allowing')]:
   emit('API '+api_id+' 状态与预期一致',ui.get('api.'+api_id+'.enforced')==desired)
 elif meta['scenario']=='ui-current':
  emit('代理测试三次按预期',all(ui.get('test.expected.'+key)for key in ['configured','closed','repaired-input']) and len(op('test_proxy'))>=3)
  emit('详细诊断使用已应用设置',ui.get('test.applied-result') and cfgok('run_diagnostics'))
  emit('已下载有效诊断格式',ui.get('test.document')=='proxy-guard-diagnostic-v1' and ui.get('test.version')=='2.0.0')
  emit('无保存草稿，刷新端口仍 1070',ui.get('test.unmodified')=='1070')
  emit('展开及清除日志成功',cfgok('clear_logs') and ui.get('opened.pg-check-details') and ui.get('opened.pg-recovery-history'))
  for mode,want in [('monitor','off'),('guard','allowing')]:
   emit(mode+' 切换已启用并重载',ui.get('toggle.reload.'+mode)==[mode,True] and any(r['x'].get('mode')==mode and r['x'].get('enabled') and r['x'].get('enforcement')==want for r in op('status')))
  emit('两次确认模式变更',sum(r.get('rc')==0 and r.get('x',{}).get('ok')==True and r.get('x',{}).get('phase')=='confirmed' for r in op('setup_confirm'))==2)
 elif meta['scenario']=='ui-edge':
  for reg in ('border','center'):
   emit('可见标签 '+reg+' 点击',all(ui.get('edge.'+tab+'.'+reg)==tab for tab in ('scope','general','connection')))
 elif meta['scenario']=='ui-prior':
  emit('确认后编辑为另一份草稿',ui.get('prior.applied')==['guard','12070'] and ui.get('prior.draft')==['monitor','13070'])
  emit('RPC 读取最新确认设置',any(r.get('draft',{}).get('socks_port')=='12070' and r.get('draft',{}).get('mode')=='guard' for r in op('setup_previous')))
  emit('最新确认草稿与重置读回',ui.get('prior.restored')==ui.get('prior.reset')==['guard','12070'])
  emit('两个标签底边热区实际点击正确',all(ui.get('edge.click.'+a)==a for a in ('scope','general')))
 elif meta['scenario']=='ui-all':
  emit('向导、七页设置、工具、原始编辑器和保存组全部完成',all(ui.get('action.'+k)for k in ['wizard','forms','tools','raw','save-only']))
  emit('向导端口与 IPv6 拦截',ui.get('wizard.port0.next')is False and ui.get('ipv6.stopped')and ui.get('ipv6.recheck')is False)
  emit('七个标签可用',all(ui.get('action.show-'+k)for k in ['general','scope','connection','schedule','fast','health','api']))
  emit('原始配置下载与编辑器一致',ui.get('raw.download'))
  emit('仅保存后原会话仍保留草稿',ui.get('save.session-reloaded')==[False,'guard','12070','Protection is turned off'])
  emit('应用后新会话、路由端口与模式一致',ui.get('save.fresh-session')==[False,'guard','12070','Protection is turned off'] and s['after']['uci'].get('socks_port')=='12070' and s['after']['uci'].get('mode')=='guard')
  emit('总开关保持关闭',not s['after']['ubus'].get('enabled') and s['after']['ubus'].get('enforcement')=='off')
with P('ui/交叉检查.tsv').open('w') as f:
 w=csv.writer(f,delimiter='\t');w.writerow(['组','检查','结果']);w.writerows(table)
for row in table:
 if row[-1]=='需复核':print(*row)
