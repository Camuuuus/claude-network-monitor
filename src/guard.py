"""State, local observations and controlled desktop launch for version 2."""
from pathlib import Path
from datetime import datetime
import json, os, threading, time, ipaddress, subprocess, socket, re
import ssl
import http.client
import policy, route, activation, shield

import locations
ROOT=locations.ROOT
SETTINGS=ROOT/"settings.json"
JOURNAL=ROOT/"events.jsonl"
CASES=("正常连接","启动前断线","运行中断线","专用代理退出","切换网络","重启恢复","DNS 无绕行","IPv4 / IPv6 无旁路")
LOCK=threading.RLock()

def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")

def log(event,detail=""):
    with LOCK:
        ROOT.mkdir(parents=True,exist_ok=True)
        if JOURNAL.exists() and JOURNAL.stat().st_size>2_000_000:
            JOURNAL.replace(ROOT/"previous.jsonl")
        with JOURNAL.open("a",encoding="utf-8") as f:
            f.write(json.dumps({"time":now(),"event":event,"detail":detail},ensure_ascii=False)+"\n")

def settings():
    try:
        d=json.loads(SETTINGS.read_text(encoding="utf8"))
        if isinstance(d,dict) and d.get("files") and d["files"]==locations.load(): return d
    except (OSError,ValueError): pass
    return {}

def save(data):
    with LOCK:
        ROOT.mkdir(parents=True,exist_ok=True)
        tmp=SETTINGS.with_suffix(".tmp")
        tmp.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf8")
        tmp.replace(SETTINGS)

def valid_ip(raw):
    try:
        ip=ipaddress.IPv4Address(raw.strip())
        if ip.is_global and not ip.is_multicast and not ip.is_reserved: return str(ip)
    except ValueError: pass
    raise RuntimeError("请填写一个准确的允许出口公网 IPv4")

def selected(name,expected,allow_blank=False):
    if not name: raise RuntimeError("请先选择一个具体节点")
    node=route.nodes().get(name)
    if not node: raise RuntimeError("所选节点已失效，请重新选择")
    ip=valid_ip(expected) if expected or not allow_blank else ""
    return node,ip

def saved_config(name,expected,path):
    node,ip=selected(name,expected)
    if not path: raise RuntimeError("无法确认客户端路径")
    return dict(name=name,ip=ip,exe=path,digest=route.fingerprint(node),files=locations.load())

def fixed(data):
    if not all(data.get(x) for x in ("exe","name","ip","digest")): raise RuntimeError("请先保存节点与允许的 IP")
    if data!=saved_config(data["name"],data["ip"],policy.target()):
        raise RuntimeError("客户端版本或节点参数已变化，需重新确认")
    node=route.nodes().get(data["name"])
    if not node or route.fingerprint(node)!=data["digest"]: raise RuntimeError("节点内容已变化")
    return node

OBSERVE=r"""
$clients=@(Get-Process -Name Claude -ErrorAction SilentlyContinue)
$ids=@($clients | ForEach-Object {$_.Id})
$paths=@()
$code_pids=@()
foreach($client in $clients){
  try {$full=[string]$client.Path} catch {$full=''}
  $paths+=$full
  if($full -like '*\claude-code\*'){$code_pids+=$client.Id}
}
$tcp_pids=@()
$dns='关闭'
$n=0
$sent=@()
$starts=@{}
foreach($proc in $clients){try{$starts[$proc.Id]=$proc.StartTime}catch{}}
try {
  $l=Get-WinEvent -ListLog 'Microsoft-Windows-DNS-Client/Operational'
  if($l.IsEnabled) {
    $dns='已启用'
    if($ids.Count) {
      try {
        $events=@(Get-WinEvent -FilterHashtable @{LogName=$l.LogName;Id=3006,3008,3010;StartTime=(Get-Date).AddSeconds(-30)} -MaxEvents 500 -ErrorAction Stop)
      } catch {
        if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}
        $events=@()
      }
      foreach($evt in $events){
        $clientId=[int]$evt.ProcessId
        if($evt.Id -eq 3010){
          $values=@{}
          foreach($v in ([xml]$evt.ToXml()).Event.EventData.Data){
            if($v.Name -in 'ClientPID','DnsServerIpAddress'){$values[$v.Name]=$v.'#text'}
          }
          if($values.ClientPID){$clientId=[int]$values.ClientPID}
        }
        if(!$starts.ContainsKey($clientId) -or $evt.TimeCreated -lt $starts[$clientId]){continue}
        if($evt.Id -ne 3010){$n++}
        if($evt.Id -eq 3010){
          $scope='未知目标'
          try {
            $addr=[ipaddress]$values.DnsServerIpAddress
            if($addr.IsIPv4MappedToIPv6){$addr=$addr.MapToIPv4()}
            if([ipaddress]::IsLoopback($addr)){$scope='回环解析器'}
            elseif($addr -and $addr.ToString() -notin '0.0.0.0','::'){$scope='非回环解析器'}
          } catch {}
          $sent+=@{rid=[long]$evt.RecordId;client=$clientId;scope=$scope}
        }
      }
    }
  }
} catch {$dns='不可读'}
$udp=$null
if($ids.Count) {
  try{
    $u=0
    foreach($family in 'UDP','UDPv6'){
      $lines=& "$env:SystemRoot\System32\netstat.exe" -ano -p $family
      if($LASTEXITCODE -ne 0){throw "netstat"}
      foreach($line in $lines){
        $fields=$line.Trim() -split '\s+'
        if($fields.Length -ge 4 -and $fields[0] -eq 'UDP' -and $ids -contains [int]$fields[-1]){$u++}
      }
    }
    $udp=$u
  } catch {$udp=$null}
}
$tcp=0;$other=0
if($ids.Count) {
  foreach($line in (& "$env:SystemRoot\System32\netstat.exe" -ano -p TCP) + (& "$env:SystemRoot\System32\netstat.exe" -ano -p TCPv6)) {
    $a=$line.Trim() -split '\s+'
    if($a.Length -ge 5 -and $a[0] -eq 'TCP' -and $a[3] -in 'ESTABLISHED','SYN_SENT' -and $ids -contains [int]$a[4]){
      if($a[2] -eq '127.0.0.1:18672'){$tcp++;$tcp_pids+=[int]$a[4]}
      elseif($a[1] -notlike '127.*' -or $a[2] -notlike '127.*'){$other++}
    }
  }
}
@{pids=$ids;udp=$udp;paths=$paths;code_pids=$code_pids;tcp_pids=$tcp_pids;dns=$dns;queries=$n;dns_sends=$sent;tcp=$tcp;other=$other}|ConvertTo-Json -Compress
"""
def observe():
    return json.loads(policy.ps(OBSERVE))

def ensure_stopped():
    if observe()["pids"]:
        raise RuntimeError("请先从 Claude 自己的托盘菜单彻底退出客户端，再重试")

def probe_once(t):
    code,raw=route.request(t.port,t.headers,"api.ipify.org")
    if code!=200: raise RuntimeError(f"出口查询服务返回 HTTP {code}，未放行。")
    try:
        return valid_ip(raw.decode("ascii").strip())
    except (ValueError,RuntimeError):
        raise RuntimeError("查询结果不是有效的公网 IPv4，未放行。") from None

def test(node,ip,progress=None):
    """Retry only an explicit, read-only probe, on the same running transport."""
    t=route.Transport(node,ip)
    try:
        t.start()
        for attempt,delay in enumerate((0,.8,1.8),1):
            if delay:
                if progress: progress(f"连接中断，正在同一节点重试  ·  第 {attempt}/3 次")
                time.sleep(delay)
            if not t.alive(): raise RuntimeError("专用代理已停止，未切换节点。请重试。")
            try:
                candidate=probe_once(t)
                break
            except ssl.SSLCertVerificationError:
                raise RuntimeError("查询服务的 TLS 证书验证失败，已停止。请检查系统时间和证书。") from None
            except (ssl.SSLEOFError,ssl.SSLZeroReturnError,ConnectionResetError,
                    ConnectionAbortedError,TimeoutError,http.client.RemoteDisconnected,
                    http.client.IncompleteRead,BrokenPipeError) as e:
                log("试查连接中断",dict(attempt=attempt,reason=type(e).__name__))
                if attempt==3:
                    raise RuntimeError("同一节点试查 3 次仍未完成。请稍后重试。没有切换节点或放行。") from None
            except ssl.SSLError:
                raise RuntimeError("无法建立安全的 TLS 连接，已停止试查。") from None
        if not t.alive(): raise RuntimeError("专用代理已退出，结果已作废。")
        if not ip:
            log("试查出口，未授权",{"node":node["name"],"attempt":attempt})
            return candidate
        log("线路探测",dict(node=node["name"],allowed=ip,observed=candidate,attempt=attempt))
        if candidate!=ip: raise RuntimeError("实测出口和允许的 IPv4 不同。未更改允许值，未放行。")
        return f"出口 {candidate} 一致 · 未访问 Claude"
    finally: t.close()

def policy_result(code):
    if code!=0:
        raise RuntimeError({1:"规则未部署",2:"现有规则未覆盖全部程序，请点击「更新保护规则」",3:"读取规则需要管理员权限",
                4:"桌面客户端版本不匹配",5:"Claude 仍在运行，请先彻底退出",6:"规则标识冲突或提交前验证失败，请核验规则",
                7:"WFP 管理员操作未成功，请检查 BFE 服务及权限"}.get(code,"无法核实 WFP 规则"))

RECEIPT=ROOT/"protected-paths.json"

def receipt():
    try:
        paths=json.loads(RECEIPT.read_text(encoding="utf8"))
        if isinstance(paths,list) and all(isinstance(p,str) for p in paths): return tuple(paths)
    except (OSError,ValueError): pass
    return ()

def deploy(data,paths):
    if not paths or data!=settings(): raise RuntimeError("保存的配置发生变化，请重新核对。")
    updated=dict(data,exe=paths[0])
    if policy.images(policy.target())!=paths: raise RuntimeError("程序路径发生变化，请刷新后重新确认。")
    locations.core()
    fixed(updated)
    ensure_stopped()
    # Install blocking filters even when offline. Opening a session is separate.
    with route.exclusive(policy.PORT):
        outcome=policy.elevated("apply",paths[0],paths)
    log("部署及回读",{"target":paths[0],"scope":policy.summary(paths),"count":4*len(paths),"result":outcome})
    policy_result(outcome)
    if settings()!=data or policy.images(policy.target())!=paths:
        raise RuntimeError("规则已写入，但配置或程序已变化，请重新核验。")
    fixed(updated)
    if data!=updated: save(updated)
    tmp=RECEIPT.with_suffix(".tmp")
    tmp.write_text(json.dumps(paths,ensure_ascii=False),encoding="utf8")
    tmp.replace(RECEIPT)
    return updated,paths

def rollback():
    ensure_stopped()
    outcome=policy.elevated("rollback",None)
    log("回退规则",{"result":outcome})
    policy_result(outcome)
    RECEIPT.unlink(missing_ok=True)

# A single-use choice returned only by the confirmation dialog. Never persist it.
COMPAT_ONCE=object()

def start_client(exe,g,expires,*,compat=False):
    """One activation only, via the registered app identity and exact checked image."""
    proxy=f"http://127.0.0.1:{policy.PORT}"
    args=["--proxy-server="+proxy]
    if not compat:
        args.extend(["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                     "--disable-quic","--dns-prefetch-disable","--disable-async-dns"])
        if g.enhanced:
            args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
    activation.registered(exe)
    with activation.manager(exe) as manager:
        if time.monotonic()>=expires: raise RuntimeError("本次启动确认已过期，未启动。")
        if not g.allowed(): raise RuntimeError("通道未就绪")
        if isinstance(g.images,tuple) and policy.images(exe)!=g.images:
            raise RuntimeError("程序版本变化，未启动。")
        g.started_at=time.monotonic()
        pid=manager.activate(subprocess.list2cmdline(args))
        try: proc=activation.Client(pid,exe)
        except OSError as exc:
            code=getattr(exc,"winerror",None) or exc.errno
            raise RuntimeError(f"Windows 返回进程 {pid}，无法确认其状态（错误码 {code}）。可能已退出，通道关闭。") from None
        g.client=proc
    log("已创建受控进程",dict(pid=pid,mode="MSIX" if policy.packaged(exe) else "Win32",version="2.9.0",
                                profile="仅本次兼容" if compat else "标准"))
    if g.stop.is_set():
        raise RuntimeError("进程创建时通道已关闭，请检查断连记录。未自动重试。")

def launch(data,confirm=None,*,monitor=None):
    """Prepare a fresh session; an explicit positive decision is required for each start."""
    data=dict(data)
    log("受控启动检查",{"version":"2.9.0","mode":"本机已核验入口"})
    node=fixed(data)
    activation.registered(data["exe"])
    ensure_stopped()
    paths=policy.images(data["exe"])
    rc=policy.verify(data["exe"],True,paths)
    log("启动前规则回读",{"target":data["exe"],"result":rc})
    policy_result(rc)
    t=route.Transport(node,data["ip"])
    g=route.Gate(t,log)
    g.images=paths
    try:
        t.start()
        g.arm()
        t.verify(True)
        log("专用节点已验证",dict(node=data["name"],exit=t.last_ip))
        ensure_stopped()
        if policy.target()!=data["exe"]: raise RuntimeError("客户端已更新")
        if not callable(confirm): raise RuntimeError("缺少本次启动确认，未启动 Claude")
        g.reserve()
        checked=time.monotonic()
        log("等待启动确认",dict(node=data["name"],exit=t.last_ip))
        answer=confirm(data.copy(),g,checked+45)
        if answer is not True and answer is not COMPAT_ONCE:
            g.close("取消启动或确认已失效")
            return None
        g.compat=answer is COMPAT_ONCE
        if g.enhanced:
            shield.selftest()
            log("专用入口","V2.8 增强 · 本机协议自测通过")
        else: log("专用入口","仅本次采用 V2.7 规则")
        log("本次启动模式","兼容 · 仅专用代理参数" if g.compat else "标准")
        if time.monotonic()-checked>=45 or g.stop.is_set() or g.events.changed or not t.alive():
            raise RuntimeError("本次确认已失效，未启动 Claude。请重新检查。")
        if settings()!=data or fixed(data)!=node:
            raise RuntimeError("配置发生变化，请重新检查")
        ensure_stopped()
        # A non-admin engine read may be unavailable. An elevated read is then
        # required again, rather than relying on a previous authorization.
        if policy.images(policy.target())!=paths: raise RuntimeError("程序已更新，需重新核验保护范围。")
        policy_result(policy.verify(data["exe"],True,paths))
        if g.stop.is_set() or g.events.changed:
            raise RuntimeError("等待期间网络已变化，请重新检查")
        t.verify(True)
        if policy.images(policy.target())!=paths or settings()!=data:
            raise RuntimeError("客户端或配置发生变化，未启动 Claude")
        ensure_stopped()
        if monitor is not None:
            g.monitor=monitor
            monitor.track(paths,g)
        g.start()
        start_client(data["exe"],g,checked+45,compat=g.compat)
        return g
    except Exception:
        g.close("受控启动失败")
        raise

def records():
    if not JOURNAL.exists(): return []
    with LOCK:
        result=[]
        for line in JOURNAL.read_text(encoding="utf8",errors="replace").splitlines():
            try: result.append(json.loads(line))
            except ValueError: pass
        return result

def scope(data):
    import hashlib
    return hashlib.sha256(json.dumps([data,receipt()],sort_keys=True).encode()).hexdigest()[:16]

def report(data):
    stamp=scope(data)
    cases={case:("未验证","缺少对应实测证据") for case in CASES}
    entries=records()
    for item in entries:
        d=item["detail"]
        if item["event"]=="人工验收" and d.get("scope")==stamp and d.get("case") in cases:
            cases[d["case"]]=(d["result"],item["time"]+" "+d["note"])
    return cases

def export(data):
    ROOT.mkdir(parents=True,exist_ok=True)
    path=ROOT/("验收记录-"+datetime.now().strftime("%Y%m%d-%H%M%S")+".txt")
    lines=["Claude 桌面端网络限制 · 验收记录",now(),"目标 "+data.get("exe","未确认"),
           "节点 "+data.get("name","未选择"),"允许出口 "+data.get("ip","未填写"),
           "验收项按当前配置及人工证据记录。下方原始事件可能包括其他配置。",""]
    for name,(status,note) in report(data).items():
        lines.append(f"{name}　{status}　{note}")
    lines.extend(["","事件日志（本机时间）"])
    lines.extend(json.dumps(x,ensure_ascii=False) for x in records())
    path.write_text("\n".join(lines),encoding="utf-8-sig")
    return path
