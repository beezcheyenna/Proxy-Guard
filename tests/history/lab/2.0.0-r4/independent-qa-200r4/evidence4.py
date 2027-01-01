if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inventory4 import *
def extras(a,ready=False):
 idx={key(x):x for x in a}
 m=obj(P('inventory/mapping.json'))
 variants=[]
 for k,x in sorted(idx.items()):
  if k in m or x['outcome']=='in-progress':continue
  variants.append([k,x['run'],' '.join(task(x)),x['outcome'],x['note'],','.join(x['deviations'])])
 sheet('extra-runs.csv','编号 证据目录 任务 脚本状态 复核意见 原始差异'.split(),variants)
 history=[]
 for z in obj(P('inventory/development-conditions.json')):
  assert not z['final_package']
  found=[x for x in a if ' '.join(task(x))==z['task'] and x['outcome']!='in-progress']
  if z['review']:assert any(x['outcome']=='executed' for x in found)
  history.append([z['index'],z['label'],z['task'],z['result'],','.join(z['review']),','.join(key(x)for x in found)or '升级排除',','.join(key(x)for x in found if x['outcome']=='executed'and not x['review'])or '见具体断言'])
 sheet('dev-conditions.csv','历史序号从0开始 历史批次 开发中间包条件 运行状态 历史差异 独立验收同参数 无脚本差异轮次'.split(),history)
 boards=[]
 for k in ('screen/000','screen/001','screen/016','browser/011','browser/013','browser/022'):
  x=idx[k]
  for z in browser(x):
   if not z['id'].startswith('panel.'): continue
   s=z['value']
   if not ('阻断'in s[0]or 'blocked'in s[0]):continue
   msg=s[1][1][1];tag='失败'if re.search('Failed|失败',msg)else '通过'if re.search('Passed|通过',msg)else '未显示'
   boards.append([k,x['args'][0],'第三方'if 'website'in x['args']else'官方',z['id'],z['t'],tag,msg,s[1][2][1]])
 sheet('board-readback.csv','编号 语言 模式 帧号 UTC 状态 文字 原因'.split(),boards)
 assert Counter(r[5]for r in boards if r[2]=='官方')=={'通过':3,'失败':61}
 keyboard=[]
 for k in ['listtypes/00'+str(n)for n in range(4)]:
  x=idx[k];z=browser(x);first=lambda name:next(y['value']for y in z if y['id']==name)
  field,bad,method=x['args'];raw=(row(x)[0]/x['fw']/'ui-after.txt').read_text()
  assert re.search('list '+field+" '"+re.escape(bad)+"'",raw)
  assert first('act.fast')==first('act.clipboard')==False
  assert first('act.roll')==first('lp.persisted')==True
  assert not first('lp.confirm') and not first('lp.checked')
  keyboard.append([k,x['fw'],field,bad,first('act.fast'),first('act.clipboard'),first('act.roll'),first('act.text'),first('lp.persisted'),first('lp.errors')[0].splitlines()[0]])
 sheet('keyboard.csv','编号 固件 列表 测试值 松开后回车 粘贴后回车 按键重叠 文本插入 刷新后仍在 启用反馈'.split(),keyboard)
 packages=Counter()
 for x in a:
  if x['outcome']=='executed':
   for row_pkg in (row(x)[1]/'packages-after').read_text().splitlines():
    if re.match(r'^(luci-app-(passwall2?|nikki|openclash|homeproxy|proxy-guard)|xray-core|sing-box)(-| |$)',row_pkg):packages[row_pkg]+=1
 sheet('versions.csv',['来宾安装包记录','出现轮次'],sorted(packages.items()))
 marks=[]
 for k,x in idx.items():
  if x['outcome']!='executed' or x['scene']not in ('house','houseweb','ui-flicker','schedule4','watch','observe','exitext'):continue
  st=evidence(x,'milestones');start=next((z['t']for z in st if z['step']=='natural:start'),None);end=next((z['t']for z in st if z['step']=='natural:end'),None)
  launcher=[y for y in a if y.get('finish') and x['start']<y['finish']and x['finish']>y['start']]
  peak=max(sum(y['start']<=t<y['finish']for y in launcher)for t in [x['start']]+[y['start']for y in launcher if y['start']>=x['start']])
  marks.append([k,x['run'],peak,round(x['finish']-x['start']),start,end,x['checks'],x['review']])
 sheet('overlap.csv','编号 目录 同期任务峰值 脚本时长秒 流量起点 流量终点 路由断言 原始差异'.split(),marks)
 print('boards',len(boards),'variants',len(variants),'dev',len(history),'keyboard',len(keyboard))
if __name__=='__main__':extras(obj(P('report/runs.json')),'--ready'in sys.argv)

