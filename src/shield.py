"""V2.8. Restrict this monitor's private CONNECT gateway only.

No resolver override, system hook, certificate installation or application
payload decryption. Only read the public metadata in the first TLS handshake.
"""
import re
import time
from live import signature, COMMON, DNS_PORTS
import flow

DNS_NAMES={'dns','dns-query','dnsresolver','resolver','doh','dot','doq','mdns'}
RTC_NAMES={'stun','stuns','turn','turns','webrtc'}
LIMIT=65536

class Refused(ValueError):
    def __init__(self,category,reason):
        self.category=category
        self.reason=reason
        super().__init__(reason)

def deny(reason='握手格式无效',category='协议'):
    raise Refused(category,reason)

def owner(client,paths):
    try: peer=flow.peer_owner(paths,client.getpeername(),client.getsockname())
    except Exception: peer=None
    if not peer: deny('无法确认受保护进程，已拒绝此连接','来源')
    return peer

def target(raw):
    # No new destinations are permitted here. route.destination still enforces
    # the original allowlist and CONNECT :443, even in V2.7 compatibility mode.
    first=raw.split(b'\r\n',1)[0]
    m=re.fullmatch(rb'CONNECT ([a-zA-Z0-9.-]+):([0-9]{1,5}) HTTP/1\.[01]',first)
    if not m: deny('仅接受标准 CONNECT')
    port=int(m[2])
    host=m[1].decode('ascii').lower()
    labels=host.split('.')
    if port in DNS_PORTS or any(x in DNS_NAMES for x in labels):
        deny('拒绝解析服务目标或端口','DNS')
    if port in COMMON or any(x in RTC_NAMES or re.fullmatch(r'(stun|turn)[0-9]+',x) for x in labels):
        deny('拒绝 STUN/TURN 目标或端口','WebRTC')
    if port!=443 or any(not re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in labels):
        deny('域名格式或端口不符合要求')

class Fields:
    def __init__(self,data):
        self.b=data
        self.i=0
    def take(self,n):
        if self.i+n>len(self.b): deny()
        b=self.b[self.i:self.i+n]
        self.i+=n
        return b
    def num(self,n): return int.from_bytes(self.take(n),'big')
    def vector(self,n): return self.take(self.num(n))
    def more(self): return self.i<len(self.b)
    def end(self):
        if self.more(): deny()

def validate(body,host):
    hello=Fields(body)
    hello.take(34)
    if len(hello.vector(1))>32: deny()
    suites=hello.vector(2)
    if not suites or len(suites)%2 or not hello.vector(1): deny()
    exts=Fields(hello.vector(2))
    hello.end()
    seen=set()
    while exts.more():
        key=exts.num(2)
        if key in seen: deny()
        seen.add(key)
        value=Fields(exts.vector(2))
        if key==0:
            names=Fields(value.vector(2))
            value.end()
            if names.num(1)!=0 or names.vector(2).lower()!=host.encode('ascii'):
                deny('握手域名与 CONNECT 不一致')
            names.end()
        elif key==16:
            protocols=Fields(value.vector(2))
            value.end()
            if not protocols.more(): deny()
            while protocols.more():
                token=protocols.vector(1)
                if token in (b'dot',b'doq',b'dns',b'doh'):
                    deny('拒绝 DNS 协议声明','DNS')
                if token.startswith((b'stun.',b'turn',b'webrtc')):
                    deny('拒绝 STUN/TURN 协议声明','WebRTC')
                if token not in (b'h2',b'http/1.1'): deny('仅接受 HTTP 协议声明')
    if 0 not in seen: deny('缺少可核对的握手域名')

def initial(client,extra,host):
    """Buffer split records until checked. Return unchanged bytes or none on failure."""
    raw=bytearray(extra)
    hello=bytearray()
    pos=0
    until=time.monotonic()+8
    def need(n):
        if n>LIMIT: deny('握手过大')
        while len(raw)<n:
            remaining=until-time.monotonic()
            if remaining<=0: deny('握手超时')
            client.settimeout(remaining)
            piece=client.recv(min(8192,LIMIT-len(raw)))
            if not piece: deny('握手未完成')
            raw.extend(piece)
    need(1)
    if raw[0]!=22:
        if raw[0] in (0,1):
            need(20)
            kind=signature(raw[:20])
            if kind: deny('拒绝 '+kind+' 明文头','WebRTC')
            # Possible DNS-over-TCP length, query flags and one question.
            # Only a header hint; malformed non-TLS input is refused regardless.
            if (int.from_bytes(raw[:2],'big')>=17 and not raw[4]&0xf8
                    and raw[6:12]==b'\0\1\0\0\0\0'):
                deny('疑似明文 DNS 查询头','DNS')
        deny('拒绝非 TLS 流量')
    for _ in range(32):
        need(pos+5)
        if raw[pos]!=22 or raw[pos+1]!=3 or raw[pos+2] not in (1,2,3): deny()
        size=int.from_bytes(raw[pos+3:pos+5],'big')
        if not 0<size<=16384: deny()
        need(pos+5+size)
        hello.extend(raw[pos+5:pos+5+size])
        pos+=5+size
        if hello[0]!=1: deny()
        if len(hello)<4: continue
        end=int.from_bytes(hello[1:4],'big')+4
        if end>LIMIT: deny()
        if len(hello)>=end:
            if len(hello)!=end: deny()
            validate(bytes(hello[4:]),host)
            client.settimeout(10)
            return bytes(raw)
    deny('握手分片过多')

def hello_sample(host='selfcheck.claude.ai',alpn='h2'):
    # Memory-only handshake, never resolves the hostname or opens a socket.
    import ssl
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if alpn: ctx.set_alpn_protocols([alpn])
    out=ssl.MemoryBIO()
    tls=ctx.wrap_bio(ssl.MemoryBIO(),out,server_hostname=host)
    try: tls.do_handshake()
    except ssl.SSLWantReadError: pass
    return out.read()

def selftest():
    host='selfcheck.claude.ai'
    class Source:
        def __init__(self,data): self.data=data
        def recv(self,n):
            b,self.data=self.data[:3],self.data[3:]
            return b
        def settimeout(self,t): pass
    results=[]
    for name,buf,expected in (
            ('正常 HTTPS 分片',hello_sample(),None),
            ('握手域名错配',hello_sample('other.claude.ai'),'协议'),
            ('DNS 协议声明',hello_sample(alpn='dot'),'DNS'),
            ('TURN 协议声明',hello_sample(alpn='stun.turn'),'WebRTC'),
            ('STUN 明文',b'\x00\x01\x00\x00\x21\x12\xa4\x42'+bytes(12),'WebRTC'),
            ('TURN 明文',b'\x00\x03\x00\x00\x21\x12\xa4\x42'+bytes(12),'WebRTC'),
            ('明文 DNS',b'\x00\x19\x12\x34\x01\x00\x00\x01'+bytes(6)+b'\x07example\x00\x00\x01\x00\x01','DNS')):
        try:
            accepted=initial(Source(buf[1:]),buf[:1],host)
            ok=expected is None and accepted==buf
        except Refused as err: ok=expected==err.category
        if not ok: raise RuntimeError('防护自测异常 · '+name)
        results.append(name)
    for name,dest,expected in [('解析目标','dns.claude.ai:443','DNS'),('TURN 端口','test.claude.ai:3478','WebRTC')]:
        try: target(('CONNECT '+dest+' HTTP/1.1').encode())
        except Refused as err:
            if err.category==expected:
                results.append(name)
                continue
        raise RuntimeError('防护自测异常 · '+name)
    return results
