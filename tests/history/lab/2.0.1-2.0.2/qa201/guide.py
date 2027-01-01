if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from analyse import *
refs={
'仓库自动化，离线语法和差异检查':('automation.log','未触发线上工作流'),
'文档链接、五语与版本一致性':('fix-verify.log / docs-retest.log','17 组文档。另见 guide-fix.patch，未对每句话做人工翻译验收'),
'许可清单与安装内容':('sdk.tsv / fresh.tsv / automation.log','清单一致性和载荷，不含法律意见'),
'第三方声明与安装内容':('sdk.tsv / fresh.tsv / fix-verify.log','声明和随包文件存在性'),
'编译、依赖、符号与安装钩子':('sdk.tsv / arm.tsv / fresh.tsv','独立重建，IPK 全包对比，APK 载荷和签名分别核对'),
'五语资源生成与浏览器':('ui.tsv / viewport.tsv / fix-verify.log','实际 LuCI gettext 与浏览器，按环境区分'),
'服务监视、状态与参数':('assertions.tsv / life.tsv / streams.tsv','配置与服务分支，未声明代码覆盖率'),
'诊断与 HTTPS 结果':('fresh.tsv / assertions.tsv / exit-deadline.tsv','本地 HTTPS 服务和正常 API 流程'),
'许可、日志、节点与计时':('assertions.tsv / streams.tsv / traffic.tsv','虚拟网络和本地日志语料'),
'故障、重试与恢复':('matrix.tsv / assertions.tsv / exit-deadline.tsv','逐阶段抽样和专项时序'),
'向导、键盘与布局':('ui.tsv / viewport.tsv / life.tsv','浏览器与配置事务对照'),
'应用、回滚与五语布局':('ui.tsv / viewport.tsv / notices.tsv / edits.tsv','正式包和改后覆盖测试分列'),
'诊断和配置交互':('ui.tsv / viewport.tsv / fix-verify.log','原始 UCI 编辑与提示'),
'PGHB、CA、IPv4 与备用查询':('fresh.tsv / arm.tsv / exit-deadline.tsv','本地证书链和模拟服务，不含公网服务'),
'打包、架构与生命周期':('sdk.tsv / fresh.tsv / arm.tsv / life.tsv','两套包管理器，5 个目标')}
c=list(csv.reader(open('coverage.tsv',encoding='utf-8-sig'),delimiter='\t'))[1:]
s={r[0]:r[1]for r in csv.reader(open('source.tsv'),delimiter='\t')}
assert len(c)==142 and sum(x[3]=='PR11'for x in c)==126
sheet('coverage-map','状态 文件 测试项目 范围 文件SHA256 证据入口 边界',[[*x,s.get(x[1],''),*refs[x[2]]]for x in c])
