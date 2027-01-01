if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inventory4 import *
def classify(a):
 notes={}
 ix={key(x):x for x in a}
 def record(keys,message):
  for k in keys.split():
   if k in ix:notes[k]=message
 def group(g,message):
  for x in a:
   if x['group']==g:notes[key(x)]=message
 record('edge/000','夹具缺少接口前提，未完成。更正后见 edge2/000')
 record('edge2/000','在来宾上调用已装模块，受控输入与时间下 77 项断言符合预期')
 record('edge/001 edgefast/000','短等待及超时撤回，按等待起点、许可及稳态收包核对')
 record('edge/002','共享锁导致写入受限。按集合元素、原期限和收包交叉核验，事件流有缺口')
 group('transition','分解停服、再启动、重载、站点失败、再恢复。详见 transition.csv')
 for j,k in enumerate(['browser/005','browser/008','browser/009','screen/002','screen/003','screen/015']):
  record(k,'旧脚本遇到新的保存校验弹窗，未完成。保留首次材料并复查 adapter/'+str(j if j<5 else 9).zfill(3))
 group('adapter','适配保存校验反馈，再读界面和配置')
 record('screen/011 screen/012 screen/013 screen/014','旧断言预期保存无效输入，新版提前拦下。预置旧值另见 ui4 与 uicheck')
 record('screen/000 screen/001 screen/016 browser/011','UI-02 原条件。官方 HTTPS 已失败后未见空白旧占位')
 record('browser/013','第三方 HTTPS 对照。初次校准与界面观察完整')
 record('browser/022','第三方 UI 预备第 1 组已抵达但响应超时，下一组恢复。相同参数见 browser/013')
 record('ui4/000 ui4/001 ui4/002 ui4/003','UI-04 表单填值后回车，非法列表值实际持久化。键盘复现见 listtypes')
 record('ui4/004 ui4/005','向导拒绝无效端口继续，边界合法值可继续')
 record('ui4/006 ui4/007','UI-03 分别预置隐藏旧值，启用成功，重新激活字段会重新验证')
 record('ui4/010','UI-05 官方切第三方后短暂沿用旧失败，切回未见旧成功')
 group('listtypes','UI-04 最后一位数字与回车按键重叠，保存后启用失败')
 group('listproof','边界 1 和 65535 可用，先松开数字键再回车以及点加号时能拒绝越界输入')
 record('functions/004','编辑配置时长连接有 2 次超时，标记已抵达。复测见 low-extra/001')
 record('functions/009','重载后过渡读数与流量不同步，连续两组无抵达。复测见 after/000')
 record('functions/012','主备出口查询同时超时，查询不可用时两组无抵达。按许可到期观察，复测见 low-extra/002')
 record('functions/018 functions/019 functions/029 functions/038','双查询长期超时，旧许可到期后阻断，查询恢复后放行。分项见 exit-check.json')
 record('functions/020','故障重启后首读为待核验，外部流量未放行。复测见 first-return/002 与 pairedcheck/000')
 record('functions/021','敏感期先遇失败目标，第二目标未请求。交换顺序见 functions/041，同参数另见 pairedcheck/002')
 record('functions/024','第 109.1 秒已出现第 3 次失败，109.246 秒取样已到阈值。复测见 pairedcheck/001')
 record('functions/034','临时监测模式且取消开机保护的重启试用，24 个四路标记和 18 个长连接标记直接抵达。已回退到确认配置')
 record('functions/037','仅主查询超时。4 个响应未及时返回，标记均抵达，未采到阻断。相同条件见 functions/042')
 record('matrix/026','VLESS WS TLS 初次健康组双 IPv4 响应超时，外侧收到。复测见 first-return/000')
 record('matrix/030','Shadowsocks 健康首组两个 UDP 标记未抵达，下一组恢复。复测见 first-return/001')
 record('home/000','长连接超时 3 次且四路标记中有 2 个缺收，见 low-extra/000')
 record('home/005','修改间隔时两个应答及一次长连接超时，标记均抵达')
 for x in a:
  k=key(x)
  if x['outcome']=='in-progress':continue
  if x['group']in ['ui4','uitime','uicheck']and x['scene']in ['ui-retain4','ui-swap4']:
   if x['outcome']=='incomplete':
    notes[k]='点击保留后等待按钮隐藏超时，未跑完。见 uicheck 的主页面交互复查' if x['group']!='uicheck'else'主页面交互复查仍未结束，需独立核对'
   elif x['scene']=='ui-swap4':notes[k]='检测模式双向切换。以切换记录、RPC 和页面文本为准'
   else:notes[k]='同时预置两处隐藏旧值。复核启用、旧值和重新启用时校验'
  if x['scene']=='schedule4':
   notes[k]='定时组合。保留首次准备期、地址池和应答偏差，延长准备时间后复查' if x['group']=='schedule'else '固定 DNS 回答 IP 对照，地址池不更新属预期。按实际收发与许可归类' if x['group']=='timerfixed' else '定时组合独立复查。分开统计窗口前、内、结束边界与稳定期'
  if x['group']in ['home','priority','browser','low-controls','low-paired','low-browse','low-extra']and x['scene']in ['house','houseweb','ui-flicker','watch','interval','observe']:
   z=inspect_stream(x)
   if z:
    c=z['counts']
    base='四路抵达 %s/%s，及时应答 %s，长连接及时 %s/%s'%(c['arrivals'],c['tx'],c['echo'],c['keep_ok'],c['keep'])
    if 'wan4'in z['ping']:base+='，外侧双栈丢包 %d 和 %d'%(z['ping']['wan4'][0],z['ping']['wan6'][0])
    if z['pages']:base+='，页面成功 %d/%d'%(z['pages'].get('204',0),sum(z['pages'].values()))
    notes.setdefault(k,base)
  if x['group']=='pairedcheck':
   notes[k]=('同参数重复保留差异，详见断言和探测时间' if x['review'] else '追加对照，已完成且没有脚本差异')
  if k=='pairedcheck/001':notes[k]='第 109.249 秒已经是第 3 次 503，109.413 秒采样时已达到阈值。仅两次故障的控制段放行'
  if k=='pairedcheck/002':notes[k]='敏感期第一个目标已失败，第二目标未请求。恢复与阻断符合预期'
  if k=='low-extra/002':notes[k]='主备出口查询超时，许可到期后重新阻断。两组四路静默，取得匹配地址后恢复'
 leftovers=[key(x) for x in a if (x['review']or x['outcome']=='incomplete')and key(x) not in notes]
 print('remaining',leftovers)
 dump(P('inventory/notes.json'),notes)
 if '--ready'in sys.argv:assert not leftovers
if __name__=='__main__':classify(collect())

