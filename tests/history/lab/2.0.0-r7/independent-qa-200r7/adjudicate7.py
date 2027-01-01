if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from sum7 import *
def summarize():
 flags=table('flags')
 issues={};rows=[]
 def include(keys,category,others,decision):
  for code in keys.split():
   assert code in files and code not in issues
   issues[code]=(category,others,decision)
 include('S03 S04','注入未触发','S07 S08','改按实际请求路径匹配后，确认真实失败、重试以及旧响应晚到。')
 include('R03 R04','观察方法','R07 R08','按监听对象和计时器重新核对文件操作、周期轮询和恢复。')
 include('D05','定位错误','D07 D08','按标题定位 UDP 行，超时、显示和下载一致。')
 include('V08 V09 V11','自动化中断','U08 U09 U11 U12','确认框关闭后元素仍留在 DOM。改按实际可见性、操作和生效结果复核。')
 include('U11','视口采样','U12','将目标标签滚动到视口内后再进行点击和读数。')
 include('J01 J02 J03 J04','测试入口','J05 J06 J07 J08','独立入口补足 Lua 加载路径后复核原模块轮转。')
 include('F009 X009','NET-OBS-01','Y009 Y019','重载后短暂允许，接着重新核验并阻断。低并发和停用保护对照见问题清单。')
 include('F012 X012 F018 F019 F029 F038','NET-OBS-02','Y012 F027 F037 F042 F047','主备查址持续超时后旧许可到期。一次超时与备用正常的对照未见相同断流。')
 include('F021','严格检测顺序','F041','第一项目标已失败时提前结束。反转顺序后先见健康响应，再见失败。')
 include('F024','采样跨过阈值','Y024','原探测晚于第三次失败。复测第二次失败后四路均通，第三次后阻断。')
 include('Z022 Z045','采集进程异常','Q022 Q045','延迟回包记录程序异常退出，不能用于确认已有连接恢复。接收端时间单独保留。')
 include('Q022 Q045','延迟抵达','Q022 Q045','被标记的 TCP 消息均在故障解除且恢复允许之后送达。在阻断段内没有到达记录。')
 for k in ['T00','T01']:
  if any(row[0]==k for row in flags) and all(row[1:]==['assertion','timer.address-updates']for row in flags if row[0]==k):
   include(k,'固定解析条件','T00 T01','固定地址配置不要求地址集合反复变化。独立核对实际地址、定时边界和收发结果。')
 for idx,(code,kind,item)in enumerate(flags,2):
  reason,related,brief=issues[code]
  rows.append([idx,code,kind,item if kind=='assertion'else '详见原始标记表',reason,related,brief,str(files[code])])
 sheet('review.csv','原始标记表行号 编号 来源 检查项 复核分类 关联轮次 复核结论 证据目录',rows)
 assert len(rows)==len(flags)
 print('reviewed rows',len(rows),'rounds',len(set(x[1]for x in rows)))
if __name__=='__main__':summarize()
