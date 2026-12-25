"""Dedicated single-node transport and a local CONNECT-only gate."""
import ctypes as c
import hashlib, http.client, ipaddress, json, os, re, select, socket, subprocess
import tempfile, threading, time, uuid
from pathlib import Path
from policy import PORT
from disconnect import Interrupter
from live import Prefix
import shield

import locations
LOCAL="127.0.0.1"
FIELDS=set("client-fingerprint encryption flow name network port reality-opts server servername tls type udp uuid sni password alpn".split())
HOSTS=("claude.ai","claude.com","anthropic.com","claudeusercontent.com","claudeassets.com","claudeusercontent.net")

def parse(block):
    # FlClash emits quoted scalars. Reject tags, providers, dialers and unknown fields.
    node={}
    parent=""
    for line in block.splitlines():
        if not line.strip(): continue
        if line.startswith("  ") and not line.startswith("    "):
            if parent=="alpn" and line.startswith("  - "):
                node[parent].append(json.loads(line[4:]))
            elif parent=="reality-opts":
                key,value=line.strip().split(":",1)
                if key not in ("public-key","short-id"): raise ValueError()
                node[parent][key]=json.loads(value)
            else: raise ValueError()
        else:
            key,value=line.strip().split(":",1)
            if key not in FIELDS or key in node: raise ValueError()
            parent=key
            if key in ("alpn","reality-opts") and not value.strip():
                node[key]=[] if key=="alpn" else {}
            else:
                node[key]=json.loads(value)
                if type(node[key]) not in (int,str,bool): raise ValueError()
    if node["type"] not in ("vless","anytls","hysteria2"): raise ValueError()
    if node.get("network","tcp")!="tcp" or not node["name"]: raise ValueError()
    if not ipaddress.IPv4Address(node["server"]).is_global or not 0<int(node["port"])<65536: raise ValueError()
    if node["type"]=="vless" and (node.get("tls") is not True or not node.get("uuid")): raise ValueError()
    if node["type"]!="vless" and not node.get("password"): raise ValueError()
    node["udp"]=False
    return node

def nodes():
    paths=locations.load()
    if not paths: return {}
    return read_nodes(locations.local_file(paths["config"],(".yaml",".yml")))

def read_nodes(config):
    text=config.read_text(encoding="utf-8-sig")
    blocks=re.split(r"^proxies:\s*$",text,maxsplit=1,flags=re.M)
    if len(blocks)<2: return {}
    section=re.split(r"^\S",blocks[1].lstrip("\r\n"),maxsplit=1,flags=re.M)[0]
    result={}
    duplicate=set()
    for block in re.split(r"^  - ",section,flags=re.M)[1:]:
        try:
            node=parse(re.sub(r"\n    ","\n",block))
            name=node["name"]
            if name in result: duplicate.add(name)
            result[name]=node
        except (KeyError,ValueError,TypeError): pass
    return {k:v for k,v in result.items() if k not in duplicate}

def fingerprint(node):
    return hashlib.sha256(json.dumps(node,sort_keys=True).encode()).hexdigest()

def configuration(node,port,secret):
    return {"port":port,"bind-address":LOCAL,"allow-lan":False,"ipv6":False,
            "authentication":["guard:"+secret],"mode":"rule","log-level":"silent",
            "dns":{"enable":False},"tun":{"enable":False},"sniffer":{"enable":False},
            "proxies":[dict(node,name="Pinned")],"rules":["MATCH,Pinned"]}

def request(port,headers,host,method="GET"):
    conn=http.client.HTTPSConnection(LOCAL,port,timeout=8)
    try:
        conn.set_tunnel(host,443,headers=headers)
        conn.request(method,"/",headers={"Connection":"close"})
        response=conn.getresponse()
        return response.status,response.read(256) if method=="GET" else b""
    finally:
        conn.close()

def exclusive(port):
    s=socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        s.bind((LOCAL,port))
        return s
    except Exception:
        s.close()
        raise

def own_core(process):
    # Restrict cleanup to the private child. Do not touch any existing proxy.
    k=c.WinDLL("kernel32",use_last_error=True)
    k.CreateJobObjectW.restype=c.c_void_p
    job=c.c_void_p(k.CreateJobObjectW(None,None))
    if not job: raise c.WinError(c.get_last_error())
    try:
        if c.sizeof(c.c_void_p)!=8: raise RuntimeError("需使用 64 位 Python")
        limits=c.create_string_buffer(144) # JOBOBJECT_EXTENDED_LIMIT_INFORMATION x64
        c.c_uint32.from_buffer(limits,16).value=0x2000 # KILL_ON_JOB_CLOSE
        if not k.SetInformationJobObject(job,9,limits,c.sizeof(limits)):
            raise c.WinError(c.get_last_error())
        if not k.AssignProcessToJobObject(job,c.c_void_p(int(process._handle))):
            raise c.WinError(c.get_last_error())
        return job
    except Exception:
        k.CloseHandle(job)
        raise

class Transport:
    def __init__(self,node,expected):
        self.node=node
        self.expected=expected
        self.process=self.temp=self.job=None
        self.verified=0
        self.last_ip=""
        self.mutex=threading.Lock()

    def start(self):
        import base64
        core=locations.core()
        with exclusive(0) as s: self.port=s.getsockname()[1]
        secret=uuid.uuid4().hex
        self.headers={"Proxy-Authorization":"Basic "+base64.b64encode(("guard:"+secret).encode()).decode()}
        self.temp=tempfile.TemporaryDirectory(prefix="ClaudeRoute-",ignore_cleanup_errors=True)
        file=Path(self.temp.name)/"session.json"
        file.write_text(json.dumps(configuration(self.node,self.port,secret),ensure_ascii=False),encoding="utf-8")
        try:
            self.process=subprocess.Popen([str(core),"-d",self.temp.name,"-f",str(file)],
              cwd=self.temp.name,creationflags=subprocess.CREATE_NO_WINDOW,stdin=subprocess.DEVNULL,
              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.job=own_core(self.process)
            for _ in range(80):
                if self.process.poll() is not None: break
                try:
                    with socket.create_connection((LOCAL,self.port),.2): return
                except OSError: time.sleep(.08)
            raise RuntimeError("专用内核未能启动，未放行")
        finally:
            file.unlink(missing_ok=True)

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def verify(self,full=False):
        requested=time.monotonic()
        with self.mutex:
            if not self.alive(): raise RuntimeError("专用代理已退出")
            if not full and self.verified>=requested: return
            code,body=request(self.port,self.headers,"api.ipify.org")
            if code!=200: raise RuntimeError("出口查询失败")
            self.last_ip=str(ipaddress.ip_address(body.decode().strip()))
            if self.last_ip!=self.expected: raise RuntimeError("出口 IP 与准入值不符")
            if not self.alive(): raise RuntimeError("专用代理已退出")
            self.verified=time.monotonic()

    def close(self):
        try:
            if self.job:
                c.windll.kernel32.CloseHandle(self.job)
                self.job=None
            elif self.alive(): self.process.terminate()
            if self.process: self.process.wait(timeout=4)
        finally:
            if self.temp: self.temp.cleanup()

def header(s,inspector=None):
    buf=b""
    while b"\r\n\r\n" not in buf:
        piece=s.recv(4096)
        if not piece or len(buf)>16384: raise ValueError()
        if inspector: piece=inspector.check(piece)
        buf+=piece
    return buf.split(b"\r\n\r\n",1)

def destination(data):
    match=re.fullmatch(rb"CONNECT ([A-Za-z0-9.-]+):443 HTTP/1\.[01]",data.split(b"\r\n")[0])
    if not match: raise ValueError()
    name=match[1].decode("ascii").lower()
    if not any(name==d or name.endswith("."+d) for d in HOSTS): raise ValueError()
    if len(name)>253 or any(not label or len(label)>63 for label in name.split(".")): raise ValueError()
    return name

class Gate:
    RECHECK=10
    DEADLINE=18
    def __init__(self,transport,log,*,selftest=False):
        self.t=transport
        self.log=log
        self.stop=threading.Event()
        self.socket=None
        self.peers=set()
        self.lock=threading.Lock()
        self.reason=""
        self.count=0
        self.accepted=0
        self.monitor=None
        self.enhanced=True
        self.compat=False
        self.client=None
        self.started_at=None
        self.exit_code=None
        self.exit_seconds=None
        self.limit=threading.BoundedSemaphore(48)
        self.selftest=selftest
        self.events=None
        self.closing=threading.Event()
        self.closed=threading.Event()

    def arm(self):
        if self.events is not None or self.stop.is_set():
            raise RuntimeError("通道已锁定，请重新核验后启动")
        self.events=Interrupter(self,with_flclash=not self.selftest)
        self.events.start()

    def allowed(self):
        return (not self.stop.is_set() and self.events and not self.events.changed and
                self.t.alive() and self.t.verified>0 and
                time.monotonic()-self.t.verified<self.DEADLINE)

    def reserve(self):
        """Hold the exclusive local address without accepting any client yet."""
        with self.lock:
            if not self.allowed(): raise RuntimeError("专用通道未就绪")
            if self.socket is None:
                self.socket=exclusive(0 if self.selftest else PORT)

    def start(self):
        if self.events is None: self.arm()
        try:
            self.reserve()
            with self.lock:
                if not self.allowed(): raise RuntimeError("保护未就绪，拒绝放行")
                self.socket.listen(32)
                self.socket.settimeout(.4)
            for job in (self.accept,self.watch,self.deadline):
                threading.Thread(target=job,daemon=True).start()
        except Exception:
            self.close("通道未就绪")
            raise

    def close(self,reason="已手动断开"):
        with self.lock:
            if self.stop.is_set(): return
            self.reason=reason
            self.stop.set()
            if self.events: self.events.signal(reason)
            if self.socket: self.socket.close()
            for s in list(self.peers):
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass
                s.close()
        try:
            self.t.close()
        finally:
            try:
                if not self.selftest and self.started_at is not None:
                    self.log("专用入口统计",{"接入次数":self.accepted,"已建隧道":self.count})
                self.log("通道关闭",reason)
            finally: self.closed.set()

    def client_exit(self):
        proc=self.client
        if proc is None: return ""
        try: code=proc.poll()
        except OSError: return "无法核实客户端状态，已关闭通道"
        if code is None: return ""
        self.exit_code=code & 0xffffffff
        self.exit_seconds=max(0,time.monotonic()-self.started_at)
        label="启动后很快退出" if self.exit_seconds<15 else "客户端已退出"
        return f"{label} · {self.exit_seconds:.1f} 秒 · 0x{self.exit_code:08X}"

    def deadline(self):
        # Independent of the IP test's blocking HTTPS request.
        while not self.stop.wait(.15):
            if self.events.changed: return self.close(self.events.changed)
            if not self.t.alive(): return self.close("专用代理已退出")
            if time.monotonic()-self.t.verified>=self.DEADLINE:
                return self.close("出口验证已超时，已锁定")
            reason=self.client_exit()
            if reason: return self.close(reason)

    def watch(self):
        try:
            while not self.stop.wait(.35):
                if not self.t.alive(): return self.close("专用代理已退出")
                if time.monotonic()-self.t.verified>=self.RECHECK:
                    self.t.verify()
                    if self.stop.is_set(): return
                    self.log("出口复验",self.t.last_ip)
        except Exception:
            self.close("出口复验失败，等待手动复验")

    def accept(self):
        while not self.stop.is_set():
            try: client,_=self.socket.accept()
            except socket.timeout: continue
            except OSError: return self.close("本机入口关闭")
            self.accepted+=1
            if not self.allowed():
                client.close()
                return self.close("断连保护已触发")
            if self.limit.acquire(False):
                with self.lock:
                    if self.stop.is_set():
                        client.close()
                        self.limit.release()
                        return
                    self.peers.add(client)
                threading.Thread(target=self.relay,args=(client,),daemon=True).start()
            else: client.close()

    def relay(self,client):
        upstream=None
        established=False
        pending=False
        who=None
        try:
            client.settimeout(10)
            if self.enhanced and not self.selftest:
                who=shield.owner(client,self.images)
            inspector=Prefix(self.monitor,client) if self.monitor else None
            raw,extra=header(client,inspector)
            if self.enhanced: shield.target(raw)
            host=destination(raw)
            pending=True
            if not self.allowed(): return self.close("出口授权已失效")
            self.t.verify()
            if not self.allowed(): return self.close("出口复验未通过")
            upstream=socket.create_connection((LOCAL,self.t.port),8)
            with self.lock:
                if not self.allowed(): return
                self.peers.add(upstream)
            auth=self.t.headers["Proxy-Authorization"]
            upstream.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: {auth}\r\n\r\n".encode())
            response,rest=header(upstream)
            if not response.startswith((b"HTTP/1.1 200 ",b"HTTP/1.0 200 ")): raise ValueError()
            with self.lock:
                if not self.allowed(): return
                self.count+=1
            established=True
            self.log("CONNECT 已建立",{"host":host,"probe_ip":self.t.last_ip})
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n"+rest)
            stream=None
            if self.enhanced:
                extra=shield.initial(client,extra,host)
                if self.monitor: self.monitor.handshake()
            elif self.monitor: stream=Prefix(self.monitor,client)
            if extra and stream: extra=stream.check(extra)
            if extra and self.allowed(): upstream.sendall(extra)
            while not self.stop.is_set():
                sockets,_,_=select.select([client,upstream],[],[],1)
                for src in sockets:
                    data=src.recv(65536)
                    if not data: return
                    if stream and src is client:
                        data=stream.check(data)
                        if not data: continue
                    if not self.allowed(): return self.close("断连保护已触发")
                    (client if src is upstream else upstream).sendall(data)
        except shield.Refused as err:
            if self.monitor: self.monitor.refused(who,err.category,err.reason)
            if not established:
                try: client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                except OSError: pass
        except Exception:
            if pending and not established:
                self.close("上游连接或出口验证失败")
            elif not established:
                try: client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                except OSError: pass
        finally:
            with self.lock:
                self.peers.discard(client)
                self.peers.discard(upstream)
            client.close()
            if upstream: upstream.close()
            self.limit.release()
