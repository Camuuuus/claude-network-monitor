"""Local-only WebRTC probe and read-only per-image Windows event hints."""
import ctypes as c
import ipaddress
import json
import os
from pathlib import Path
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import struct
import subprocess
import tempfile
import threading
import time

import policy
import route

LOOP="127.0.0.1"
PAGE="""<!doctype html><meta charset="utf-8"><title>Local ICE check</title>
<script>
(async()=>{
  let pc, done=false;
  const found=[];
  function send(state){
    if(done)return;
    done=true;
    if(pc) pc.close();
    fetch(location.pathname,{method:"POST",headers:{"Content-Type":"application/json"},
          body:JSON.stringify({state,found})});
  }
  try{
    pc=new RTCPeerConnection({iceServers:[{urls:"stun:127.0.0.1:__PORT__"}]});
    pc.onicecandidate=e=>{
      const x=e.candidate;
      if(!x){send("complete");return}
      const a=x.candidate.split(" ");
      found.push([x.type||a[7],x.address||a[4],x.relatedAddress||""]);
    };
    pc.createDataChannel("local");
    setTimeout(()=>send("timeout"),4500);
    await pc.setLocalDescription(await pc.createOffer());
  }catch(e){send("unavailable")}
})();
</script>"""


def browser():
    for var,rel,label in (("ProgramFiles(x86)","Microsoft/Edge/Application/msedge.exe","Edge"),
                          ("ProgramFiles","Microsoft/Edge/Application/msedge.exe","Edge"),
                          ("ProgramFiles","Google/Chrome/Application/chrome.exe","Chrome"),
                          ("ProgramFiles(x86)","Google/Chrome/Application/chrome.exe","Chrome")):
        if os.environ.get(var):
            file=Path(os.environ[var])/rel
            if file.is_file(): return file,label
    raise RuntimeError("未找到本机 Edge 或 Chrome，浏览器测试未执行。")


def stun_reply(data,peer):
    # Accept only a local STUN binding request. Echo its loopback mapping.
    if peer[0]!=LOOP or len(data)<20: return None
    kind,length,cookie=struct.unpack_from("!HHI",data)
    if kind!=1 or cookie!=0x2112A442 or len(data)!=20+length or length%4: return None
    attr=struct.pack("!HHHHI",0x20,8,1,peer[1]^0x2112,0x7f000001^cookie)
    return struct.pack("!HH",0x101,len(attr))+data[4:20]+attr


def capture():
    exe,label=browser()
    state={}
    path="/"+secrets.token_urlsafe(24)
    stop=threading.Event()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def setup(self):
            super().setup()
            self.connection.settimeout(1)
        def do_GET(self):
            if self.path!=path or self.headers.get("Host")!=host:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(page)
        def do_POST(self):
            if self.path!=path or self.headers.get("Host")!=host or self.headers.get("Origin")!="http://"+host:
                return self.send_error(403)
            try:
                size=int(self.headers.get("Content-Length",0))
                if not 0<size<=32768: raise ValueError()
                result=json.loads(self.rfile.read(size))
                if result["state"] not in ("complete","timeout","unavailable") or type(result["found"])!=list:
                    raise ValueError()
                state["report"]=result
            except (TypeError,KeyError,ValueError): return self.send_error(400)
            self.send_response(204)
            self.end_headers()

    def listen():
        while not stop.is_set():
            try:
                data,peer=udp.recvfrom(4096)
                answer=stun_reply(data,peer)
                if answer:
                    state["stun"]=True
                    udp.sendto(answer,peer)
            except socket.timeout: continue
            except OSError: break

    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp, HTTPServer((LOOP,0),Handler) as http, route.exclusive(0) as sink, tempfile.TemporaryDirectory(prefix="MonitorRTC-",ignore_cleanup_errors=True) as tmp:
        udp.bind((LOOP,0))
        udp.settimeout(.15)
        page=PAGE.replace("__PORT__",str(udp.getsockname()[1])).encode()
        host=LOOP+":"+str(http.server_port)
        http.timeout=.2
        flags=[str(exe),"--headless=new","--user-data-dir="+tmp,"--no-first-run","--no-default-browser-check",
               "--disable-background-networking","--disable-component-update","--disable-sync","--disable-extensions",
               "--disable-default-apps","--disable-gpu","--disable-breakpad","--disable-quic",
               "--proxy-server=http://127.0.0.1:"+str(sink.getsockname()[1]),
               "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
               "--disable-features=Translate,MediaRouter,OptimizationHints",
               "http://"+host+path]
        proc=subprocess.Popen(flags,cwd=tmp,creationflags=subprocess.CREATE_NO_WINDOW,
                              stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        job=None
        watcher=threading.Thread(target=listen,daemon=True)
        try:
            job=route.own_core(proc)
            watcher.start()
            end=time.monotonic()+12
            while time.monotonic()<end and proc.poll() is None and "report" not in state:
                http.handle_request()
        finally:
            stop.set()
            if job: c.windll.kernel32.CloseHandle(job)
            elif proc.poll() is None: proc.terminate()
            if watcher.is_alive(): watcher.join(1)
            proc.wait(timeout=4)
        if "report" not in state: raise RuntimeError("本机浏览器未返回候选地址，可能超时或受策略限制。")
        return label,state["report"],bool(state.get("stun"))


def classify(report):
    counts=dict(public=0,local=0,mdns=0,loop=0,unknown=0)
    seen=set()
    for kind,addr,related in report["found"]:
        for raw in (addr,related):
            if not raw or raw in seen: continue
            seen.add(raw)
            if raw.lower().rstrip(".").endswith(".local"):
                counts["mdns"]+=1
                continue
            try: ip=ipaddress.ip_address(raw.split("%")[0])
            except ValueError:
                counts["unknown"]+=1
                continue
            if ip.version==6 and ip.ipv4_mapped: ip=ip.ipv4_mapped
            if ip.is_unspecified or ip.is_loopback: key="loop"
            elif ip.is_global and not ip.is_multicast: key="public"
            else: key="local"
            counts[key]+=1
    return counts

# Security log is optional. Filter locally to the protected image paths and
# common STUN/TURN destination ports. Never change the audit policy.
AUDIT=r"""
$ids=@(__IDS__)
$events=@()
try {
  $events=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=5156,5157;StartTime=(Get-Date).AddMinutes(-5)} -MaxEvents 2000 -ErrorAction Stop)
} catch {
  if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}
}
$n=0;$blocked=0
foreach($e in $events){
  $d=@{}
  foreach($v in ([xml]$e.ToXml()).Event.EventData.Data){$d[$v.Name]=$v.'#text'}
  if($d.Application -notin $ids -or $d.Direction -ne '%%14593'){continue}
  if($d.Protocol -notin '6','17' -or $d.DestPort -notin '3478','5349','19302','19303','19304','19305','19306','19307','19308','19309'){continue}
  if($d.DestAddress -like '127.*' -or $d.DestAddress -eq '::1'){continue}
  if($e.Id -eq 5156){$n++}else{$blocked++}
}
@{allowed=$n;blocked=$blocked;total=$events.Count}|ConvertTo-Json -Compress
"""


def audit(paths):
    if not paths: return None
    ids=[]
    for path in paths:
        ptr=policy.P()
        policy.check(policy.get_id(path,c.byref(ptr)))
        try: item=policy.contents(ptr).decode("utf-16-le").rstrip(chr(0))
        finally: policy.free(c.byref(ptr))
        ids.append("'"+item.replace("'","''")+"'")
    return json.loads(policy.ps(AUDIT.replace("__IDS__",",".join(ids)),timeout=9))


def assess(sample,events,obs,reason=""):
    text=[]
    level,tag="idle","未验证"
    if sample:
        label,report,stun=sample
        counts=classify(report)
        text.append(f"{label} 临时环境 · 回环 STUN "+("收到绑定请求" if stun else "未收到绑定请求"))
        text.append("候选地址去重后，公网 {public} 个，内网或非公网 {local} 个，mDNS 隐藏 {mdns} 个，回环或占位 {loop} 个。".format(**counts))
        if counts["public"] or counts["local"]:
            level,tag="warn","发现风险"
            text.append("测试页面读到了数字地址，请查看浏览器隐私设置。该结果不能说明 Claude 已泄露。")
        elif report["state"]=="complete" and stun and counts["mdns"] and not counts["unknown"]:
            level,tag="ok","本机通过"
            text.append("本轮浏览器样本未显示公网或内网数字地址。")
        else:
            text.append("采集不完整、未观察到有效主机候选或回环请求，证据不足。")
    else: text.append(reason or "浏览器测试未完成。")
    if obs and obs.get("pids"):
        n=obs.get("udp")
        text.append("当前 Claude 同名进程的 UDP 端点"+(f"有 {n} 个，仅表示端口绑定。" if n is not None else "不可读。"))
    elif obs: text.append("本次采样时 Claude 未运行。")
    else: text.append("本次未取得客户端进程快照。")
    if events is None: text.append("未能读取关联的 Windows 审计记录，实际 STUN 请求未验证。")
    elif not events["total"]: text.append("近 5 分钟未取得连接审计事件，无法确认客户端 STUN 活动。")
    else:
        text.append(f"近 5 分钟抽查 {events['total']} 条系统连接事件，受保护路径的常见 STUN/TURN 端口记录中，允许 {events['allowed']} 条，阻止 {events['blocked']} 条。")
        if events["allowed"]:
            level,tag="warn","发现风险"
            text.append("发现允许连接的端口线索，请复查。端口记录不能证明协议或实际泄露。")
        elif events["blocked"]: text.append("阻止记录仅说明连接尝试被过滤，不能认定已泄露。")
    text.append("仅用本机回环 STUN。未测公网映射，未读取 Claude 内部候选。端口采样不能排除其他端口或加密连接。")
    return dict(level=level,tag=tag,time=time.strftime("%H:%M:%S"),detail="\n".join(text))


def run(paths,obs):
    try: events=audit(paths)
    except Exception: events=None
    try: return assess(capture(),events,obs)
    except Exception as exc:
        msg=str(exc) if isinstance(exc,RuntimeError) else "本机浏览器检测未完成（"+type(exc).__name__+"）。"
        return assess(None,events,obs,msg)


def standalone():
    try: paths=policy.images(policy.target())
    except Exception: paths=()
    try:
        import guard
        obs=guard.observe()
    except Exception: obs={}
    return run(paths,obs)
