"""Claude-only live monitor. No network probes and no packet capture driver."""
import threading, time, struct
from collections import Counter, deque
from datetime import datetime
import flow, policy

DNS_PORTS={53,853,5353,5355,784,8853}
COMMON={3478,5349,*range(19302,19310)}
METHODS={1:'STUN Binding',3:'TURN Allocate',4:'TURN Refresh',6:'TURN Send',
         7:'TURN Data',8:'TURN CreatePermission',9:'TURN ChannelBind',
         10:'TURN Connect',11:'TURN ConnectionBind',12:'TURN ConnectionAttempt'}

def signature(prefix):
    if len(prefix)<20: return ''
    kind,length,cookie=struct.unpack_from('!HHI',prefix)
    if kind&0xc000 or length%4 or cookie!=0x2112A442: return ''
    method=(kind&15)|((kind&0xe0)>>1)|((kind&0x3e00)>>2)
    return METHODS.get(method,'')

class Prefix:
    """Inspect only a potential plaintext STUN header on the existing local gate."""
    def __init__(self,monitor,client):
        self.monitor=monitor
        self.client=client
        self.prefix=b''
        self.done=False

    def check(self,data):
        if self.done: return data
        if not self.prefix and data[:1] not in (b'\0',b'\1'):
            self.done=True
            return data
        data=self.prefix+data
        if len(data)<20:
            self.prefix=data
            return b''
        self.prefix=b''
        self.done=True
        kind=signature(data[:20])
        if kind:
            self.monitor.reject(self.client,kind)
            raise ValueError('local STUN/TURN refused')
        return data

def clock():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def hint(port):
    if port in DNS_PORTS: return ' · 名称解析常用端口'
    return ' · STUN/TURN 常用端口' if port in COMMON else ''

def describe(ident):
    return f'{ident[0]} PID {ident[1]}'

class Monitor:
    def __init__(self,log):
        self.log=log
        self.lock=threading.RLock()
        self.wake=threading.Event()
        self.finished=threading.Event()
        self.paths=()
        self.gate=None
        self.worker=None
        self.history=deque(maxlen=200)
        self.totals=Counter()
        self.prev_ids=set()
        self.prev=set()
        self.last=''
        self.start=clock()
        self.audit='等待路径'
        self.problem=''
        self.running=self.udp=self.entry=self.outside=0
        self.write_error=False
        self.risk=''
        self.seq=0
        self.dns_state='待采样'
        self.dns_seen=deque(maxlen=1200)
        self.good=0

    def track(self,paths,gate=None):
        with self.lock:
            if self.finished.is_set(): return
            if gate is not None: self.gate=gate
            if self.gate and not self.gate.stop.is_set(): paths=self.gate.images
            paths=tuple(paths)
            if paths!=self.paths or gate is not None:
                self.paths=paths
                self.seq+=1
                self.prev=set()
                self.problem=''
                self.audit='正在订阅' if paths else '等待路径'
                self.last=''
                self.running=self.udp=self.entry=self.outside=0
                self.wake.set()
            if paths and not self.worker:
                self.worker=threading.Thread(target=self.run,daemon=True,name='ClaudeLive')
                self.worker.start()

    def stop(self):
        self.finished.set()
        self.wake.set()
        if self.worker: self.worker.join(timeout=1)

    def record(self,key,msg):
        with self.lock:
            self.totals[key]+=1
            stamp=clock()
            self.history.appendleft((stamp,key,msg))
            try: self.log('实时监测 · '+key,msg)
            except Exception: self.write_error=True

    def reject(self,client,kind):
        try: who=flow.peer_owner(self.paths,client.getpeername(),client.getsockname())
        except Exception: who=None
        if who:
            with self.lock: self.totals[kind.split()[0]]+=1
            self.record('入口拒绝',describe(who)+' · '+kind+' 明文头 · 未转发')
        else:
            self.record('来源未核实','专用入口拒绝 '+kind+' 明文头 · 未归因到 Claude')

    def handshake(self):
        with self.lock: self.good+=1

    def refused(self,who,category,reason):
        source=describe(who) if who else '来源未确认'
        self.record(category+'拒绝',source+' · '+reason+' · 未转发此请求数据')

    def dns_sample(self,obs,paths):
        with self.lock:
            self.dns_state=obs.get('dns','不可读')
            if not obs.get('pids') or policy.path_issue(paths,obs): return
            for item in reversed(obs.get('dns_sends',[])):
                pid=item['client']
                key=(item['rid'],pid)
                if pid not in obs['pids'] or key in self.dns_seen: continue
                self.dns_seen.append(key)
                label='内置 Code' if pid in obs.get('code_pids',[]) else '桌面端'
                self.record('DNS 发送事件',f'{label} PID {pid} · '+item['scope']+' · 3010，未确认到达')

    def audit_event(self,label,pid,decision,proto,port,version):
        status='系统阻断' if decision=='blocked' else '系统允许'
        if port in COMMON: self.totals['端口线索']+=1
        if port in DNS_PORTS: self.totals['解析端口线索']+=1
        self.record(status,f'{label} PID {pid} · IPv{version} {proto}/{port}'+hint(port))
        if decision=='allowed':
            self.risk='外连获准，未确认送达'
            g=self.gate
            if g and g.enhanced and not g.stop.is_set() and (proto=='UDP' or port in COMMON or port in DNS_PORTS):
                g.close('受保护路径出现获准的 UDP 或解析、音视频端口外连，需复查')
                self.record('通道锁定',f'{label} PID {pid} · 5156 允许记录，未确认送达')

    def update(self,snapshot,gate):
        valid,unknown,found,missing=snapshot
        problems=[]
        if unknown: problems.append(f'{unknown} 个同名进程未核实')
        if missing: problems.append('/'.join(missing)+' 读取失败')
        self.problem='，'.join(problems)
        self.running=len(valid)
        if valid and not self.prev_ids: self.record('开始观察',f'已核实 {len(valid)} 个进程 · 连接审计{self.audit}')
        self.udp=self.entry=self.outside=0
        current=set()
        for pid,kind,local,lp,dest,rp in found:
            if pid not in valid: continue
            name=describe((valid[pid],pid))
            key=(pid,kind,local,lp,dest,rp)
            if kind=='udp':
                self.udp+=1
                current.add(key)
                if key not in self.prev:
                    self.record('UDP 绑定',name+' · IPv'+('4' if len(local)==4 else '6')+' 本地端点 · 无目的地址证据')
                continue
            if dest.is_loopback:
                if rp in DNS_PORTS or rp in COMMON:
                    current.add(key)
                    if key not in self.prev:
                        self.record('本机端口线索',name+f' · TCP/{rp}'+hint(rp)+' · 未确认协议与方向')
                if str(dest)=='127.0.0.1' and rp==policy.PORT and kind=='open':
                    self.entry+=1
                    current.add(key)
                    if key not in self.prev: self.record('专用入口',name+' · 本机 TCP 已建立')
                continue
            if dest.is_unspecified: continue
            current.add(key)
            if kind=='open':
                self.outside+=1
                self.risk='发现非回环 TCP 已建立'
                if gate and not gate.stop.is_set():
                    gate.close('实时监测发现受保护进程已建立非回环 TCP，需复查')
                    self.record('通道锁定',name+' · 非回环 TCP 已建立，已关闭专用通道')
            if key not in self.prev:
                if rp in DNS_PORTS: self.totals['解析端口线索']+=1
                if rp in COMMON: self.totals['端口线索']+=1
                self.record('非回环已连接' if kind=='open' else '连接尝试',
                            f'{name} · IPv{dest.version} TCP/{rp}'+hint(rp))
        if not valid and self.prev_ids and not unknown: self.record('结束观察','当前未发现受保护进程')
        self.prev_ids=set(valid)
        self.prev=current
        self.last=clock()

    def run(self):
        sub=None
        seq=-1
        next_sample=retry=0
        try:
            while not self.finished.is_set():
                self.wake.clear()
                with self.lock:
                    generation,paths,gate=self.seq,self.paths,self.gate
                if seq!=generation:
                    if sub: sub.close()
                    sub=None
                    seq=generation
                    next_sample=retry=0
                if not paths:
                    self.wake.wait(2)
                    continue
                if not sub and time.monotonic()>=retry:
                    try:
                        sub=flow.Events(paths)
                        self.audit='已订阅 · 记录覆盖未知'
                    except Exception as exc:
                        self.audit='无权读取' if getattr(exc,'winerror',0)==5 else '订阅不可用'
                        retry=time.monotonic()+60
                if time.monotonic()>=next_sample:
                    try:
                        result=flow.sample(paths)
                        with self.lock:
                            if seq!=self.seq: continue
                            self.update(result,gate)
                    except Exception:
                        with self.lock:
                            self.problem='连接表采样失败'
                            self.last=''
                            self.running=self.entry=self.udp=self.outside=0
                    next_sample=time.monotonic()+(.5 if self.running or (gate and not gate.stop.is_set()) else 1.5)
                if sub:
                    try:
                        events=sub.read()
                        with self.lock:
                            if seq==self.seq:
                                for event in events: self.audit_event(*event)
                    except Exception:
                        sub.close()
                        sub=None
                        self.audit='订阅中断 · 存在缺口'
                        retry=time.monotonic()+10
                self.wake.wait(max(.05,min(.25 if sub else 1.5,next_sample-time.monotonic())))
        finally:
            if sub: sub.close()

    def summary(self):
        with self.lock:
            if self.paths and self.worker and not self.worker.is_alive(): return 'bad','监测中断','后台采样已停止，请重新打开工具'
            if self.outside: return 'bad','非回环连接','已建立 TCP · 请核查实时报告'
            if self.problem: return 'warn','监测受限',self.problem
            if not self.paths: return 'idle','待识别','等待核实 Claude 路径'
            if not self.last: return 'idle','准备中','正在读取系统连接表'
            if self.risk: return 'warn','有风险记录',self.risk+' · 查看时间线'
            if self.totals['入口拒绝']: return 'info','入口已拒绝','观察到明文 STUN/TURN 特征 · 查看时间线'
            limited=not self.audit.startswith('已订阅')
            suffix=' · 审计受限' if limited else ' · 审计已订阅'
            if not self.running: return 'idle','待运行','Claude 启动后自动观察'+suffix
            return ('warn' if limited else 'info','监测受限' if limited else '观察中',
                    f'{self.running} 个进程 · 入口 {self.entry} · UDP 绑定 {self.udp}'+suffix)

    def report(self):
        with self.lock:
            t=self.totals
            active=bool(self.gate and not self.gate.stop.is_set())
            mode=('增强已启用' if self.gate.enhanced else '本次使用 V2.7') if active else '等待受控启动'
            lines=['Claude 实时监测  ·  V2.9.0',f'工具启动  {self.start}    最近采样  {self.last or "尚无"}',
                   '当前状态  '+'   '.join(self.summary()[1:]),
                   f'核实进程 {self.running}    入口 TCP {self.entry}    UDP 绑定 {self.udp}    非回环 TCP 已建立 {self.outside}',
                   'Windows 连接审计  '+self.audit+'（5156 / 5157）',
                   '', '专用入口 · DNS 与 WebRTC 防护    '+mode,
                   f'来源未核实拒绝 {t["来源拒绝"]}    首次握手通过 {self.good}    格式或协议拒绝 {t["协议拒绝"]}',
                   f'DNS 相关拒绝 {t["DNS拒绝"]}    解析端口线索 {t["解析端口线索"]}    发送事件 {t["DNS 发送事件"]}',
                   'DNS 客户端日志  '+self.dns_state+' · 系统代查是否绕行仍未验证',
                   f'WebRTC 目标或协议拒绝 {t["WebRTC拒绝"]}    入口明文 STUN/TURN 拒绝 {t["入口拒绝"]}',
                   '', '本次打开工具以来 · 累计观察次数',
                   f'连接尝试 {t["连接尝试"]}    非回环已连接 {t["非回环已连接"]}    通道锁定 {t["通道锁定"]}',
                   f'系统阻断 {t["系统阻断"]}    系统允许 {t["系统允许"]}    入口拒绝 {t["入口拒绝"]}',
                   f'入口明文头    STUN {t["STUN"]}    TURN {t["TURN"]}    常用端口线索 {t["端口线索"]}    来源未核实 {t["来源未核实"]}',
                   '', '如何判断',
                   '• 端点绑定、端口号和系统允许记录都无法证明数据已送达。系统阻断仅代表该次请求。',
                   '• 非回环已连接表示观察到已建立的 TCP，可能是入站或出站。受控运行时锁定专用通道。',
                   '• 增强模式核对入口来源、握手域名和协议声明。无法检查加密的 DoH、TURN 内容或应用内部候选。',
                   '• 采样可能漏过短连接。无审计证据时无法判断 UDP 目的地和系统拦截。计数为零不能排除泄露。',
                   '', '时间线 · 最新 200 条，按本机观察时间倒序']
            if self.write_error: lines.append('本地日志写入异常，部分记录仅保留在当前窗口。')
            lines.extend(f'{stamp}    {key}    {msg}' for stamp,key,msg in self.history)
            if not self.history: lines.append('等待进程活动。')
            return '\n'.join(lines)
