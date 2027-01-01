#!/usr/bin/env python3
"""Native regression for generation-bound fast leases in a disconnected VM.
Requires the marked two-namespace traffic fixture and a running proxy client.
Does not start a remote job or contact Cloudflare.
"""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from pathlib import Path
import subprocess,json,time,fcntl,uuid,traceback
from native_heartbeat_api import call, uuid_value, wait as wait_until
assert Path("/etc/pgvm-fixture").exists() and Path("/.proxy-guard-test-root").exists()
checks=[];started=time.monotonic();marker="policy-generation-"+str(uuid.uuid4())
def command(*args,timeout=75):
 p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
 assert p.returncode==0,(args,p.returncode,p.stdout,p.stderr)
 return p.stdout
def rpc(obj,method,values):
 return json.loads(command("ubus","-t","60","call",obj,method,json.dumps(values)) or "{}")
def ok(condition,message):
 assert condition,message
 checks.append(message);print("PASS "+message,flush=True)
def status():return rpc("proxy_guard","status",{})
def wait(predicate,message,timeout=90):
 deadline=time.monotonic()+timeout;last=None
 while time.monotonic()<deadline:
  last=status()
  if predicate(last):ok(True,message);return last
  time.sleep(.4)
 raise AssertionError((message,last))
def apply(values):
 rpc("uci","set",{"ubus_rpc_session":sid,"config":"proxy_guard","section":"main","values":values})
 result=rpc("proxy_guard","apply",{"ubus_rpc_session":sid,"confirm_flow":True})
 assert result.get("ok") is True,result
 if result.get("confirmation_required"):
  tx=result["transaction"];deadline=time.monotonic()+105
  while time.monotonic()<deadline:
   if rpc("proxy_guard","setup_info",{"ubus_rpc_session":sid}).get("transaction",{}).get("phase")=="confirming":break
   time.sleep(.4)
  else:raise AssertionError("configuration self-check did not finish")
  result=rpc("proxy_guard","setup_confirm",{"ubus_rpc_session":sid,"id":tx["id"],"token":tx["token"]})
  assert result.get("ok") is True,result
 return result
def logs():return command("logread").rsplit(marker,1)[-1]
def layout():
 data=json.loads(command("nft","-a","-j","list","table","inet","proxy_guard"))["nftables"]
 hooks={v["chain"]["name"]:v["chain"]["handle"] for v in data if v.get("chain",{}).get("hook")}
 assert hooks,"expected base chains"
 return hooks,{v[k]["name"] for v in data for k in ("chain","set") if k in v}
def no_gate_error():
 text=logs()
 return not ("fast-transaction.nft" in text and ("No such file" in text or "Error:" in text))
try:
 auth=json.loads(Path("/tmp/pg-latest-login.json").read_text())
 sid=rpc("session","login",{"username":"root","password":auth["password"]})["ubus_rpc_session"]
 profile=json.loads(command("ucode","/usr/lib/proxy-guard/inspect-client.uc",command("uci","get","proxy_guard.main.proxy_client").strip()))
 assert profile.get("available") and profile.get("socks_port"),profile
 # Explicit manual endpoint keeps the generation-only test independent of auto-binding.
 apply({"enabled":"1","socks_port":str(profile["socks_port"]),"passwall_watch":"1","passwall_log_watch":"0","client_auto_ports":"1","boot_guard":"0","fast_wait_enabled":"0","fast_stable_enabled":"0"})
 wait(lambda s:s.get("enforcement")=="allowing","watched configuration permits real traffic before regression")
 hooks,original_layout=layout()
 assert "service_ifaces" in original_layout
 command("logger","-t","PG_REGRESSION",marker)
 apply({"passwall_watch":"0","passwall_log_watch":"0","boot_guard":"0","api_enabled":"1"})
 wait(lambda s:s.get("enforcement")=="allowing","public service-monitor disable finishes without losing connectivity")
 time.sleep(5)
 ok(no_gate_error(),"no stale service-set write during the public configuration change")
 native=command("nft","-j","list","table","inet","proxy_guard")
 ok("service_ifaces" not in native,"service-disabled rules do not contain the optional service gate")
 # Exercise the supported API block without creating an optional service gate.
 rejected=subprocess.run(["/usr/libexec/proxy-guard","maintenance"],timeout=10,capture_output=True)
 ok(rejected.returncode==2,"the removed maintenance action cannot issue a block or change policy")
 request_id=str(uuid.uuid4())
 credential=wait_until(uuid_value,25)
 response=call(credential,"block",{"request_id":request_id,"seconds":30})
 ok(response.get("ok") is True,"API accepts a timed block with service monitoring disabled")
 wait(lambda s:s.get("enforcement")=="blocked" and "api" in s.get("block_reasons",[]),"API block is independently enforced",15)
 time.sleep(6)
 config=json.loads(Path("/var/run/proxy-guard/status.json").read_text())["fast_config"]
 ok(not config["services_watch"] and not config["enabled"],"a timed block leaves the service monitor disabled")
 table=command("nft","-j","list","table","inet","proxy_guard")
 ok("service_ifaces" not in table and no_gate_error(),"API hold never creates or writes an absent service set")
 wait(lambda s:s.get("enforcement")=="allowing","the expired block recovers after successful local probes",85)
 # Enable, then retire the other optional gates. Use a future UTC window.
 now=time.time()
 apply({"check_mode":"public","public_hb_recover":"1","schedule_enabled":"1","schedule_repeat":"daily",
        "schedule_start":time.strftime("%H:%M:%S",time.gmtime(now+7200)),
        "schedule_end":time.strftime("%H:%M:%S",time.gmtime(now+10800)),"schedule_utc_offset":"+00:00"})
 wait(lambda s:s.get("enforcement")=="allowing","the public probe and future daily schedule permit verified traffic")
 keep,enabled=layout()
 gates={"schedule_gate","healthy_times","heartbeat_ifaces","api_blocks"}
 ok(gates<=enabled and keep==hooks,"all optional gates installed while preserving registered hooks")
 apply({"check_mode":"web","passwall_watch":"1","client_auto_ports":"1","schedule_enabled":"0","api_enabled":"0"})
 wait(lambda s:s.get("enforcement")=="allowing","service gate is recreated after enabling monitoring")
 keep,remaining=layout()
 ok(keep==hooks and gates.isdisjoint(remaining) and "service_ifaces" in remaining,
    "configuration change retires stale sets and the schedule chain without replacing base hooks")
 fast_path=Path("/var/run/proxy-guard/fast.json")
 first=json.loads(fast_path.read_text())["updated_uptime"]
 with open("/var/run/fw4.lock","a") as lock:
  deadline=time.monotonic()+15
  while True:
   try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);break
   except BlockingIOError:
    assert time.monotonic()<deadline,"fw4 lock acquisition deadline"
    time.sleep(.1)
  time.sleep(6)
  latest=json.loads(fast_path.read_text())
  ok(latest["updated_uptime"]>first+3,"busy firewall does not stall independent service monitoring")
  ok(latest.get("gate_ok") is False,"busy firewall cannot be represented as a renewed permit")
  rules=json.loads(command("nft","-j","list","set","inet","proxy_guard","service_ifaces"))
  values=[x["set"].get("elem",[]) for x in rules["nftables"] if "set" in x]
  ok(values==[[]],"service permit expires in the kernel while fw4 lock is busy")
  probe="import socket;s=socket.socket();s.settimeout(2);r=s.connect_ex(('9.9.9.9',23456));print(r)"
  ok(command("ip","netns","exec","pglan","python3","-c",probe).strip()!="0","real client connection is blocked by the expired permit")
  fcntl.flock(lock,fcntl.LOCK_UN)
 wait(lambda s:s.get("enforcement")=="allowing","permit renews only after firewall becomes available",30)
 command("/etc/init.d/firewall","reload")
 wait(lambda s:s.get("enforcement")=="allowing","native firewall4 reload retains and reconciles protection",45)
 ok(no_gate_error(),"configuration changes and firewall reload produce no stale-gate errors")
 apply({"enabled":"0"})
 wait(lambda s:s.get("enforcement")=="off","public emergency off removes only the owned policy",30)
 result={"ok":True,"checks":checks,"seconds":time.monotonic()-started}
except Exception:
 result={"ok":False,"checks":checks,"error":traceback.format_exc(),"seconds":time.monotonic()-started}
 print(result["error"],flush=True)
finally:
 result["log_after_marker"]=logs()
 Path("/tmp/pg-policy-generation-result.json").write_text(json.dumps(result,indent=2))
raise SystemExit(0 if result["ok"] else 1)
