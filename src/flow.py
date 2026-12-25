"""Read-only Windows per-process endpoints and new outbound WFP audit events."""
import ctypes as c
from ctypes import wintypes as w
import os, socket, struct, ipaddress
from xml.etree import ElementTree as ET
import policy
from activation import bind,kernel,image_name,open_process,close_handle,wait

P,U,H=c.c_void_p,w.DWORD,w.HANDLE
iphlp=c.WinDLL(str(policy.SYSTEM/"iphlpapi.dll"),use_last_error=True)
evt=c.WinDLL(str(policy.SYSTEM/"wevtapi.dll"),use_last_error=True)
table_fns={kind:bind(iphlp,'GetExtended'+kind+'Table',U,P,P,w.BOOL,U,U,U) for kind in ('Tcp','Udp')}
# MIB_*ROW_OWNER_PID. Port fields are 16-bit network order in a DWORD.
layouts={(2,'Tcp'):struct.Struct('<I4sI4sII'), (23,'Tcp'):struct.Struct('<16sII16sIIII'),
         (2,'Udp'):struct.Struct('<4sII'), (23,'Udp'):struct.Struct('<16sIII')}

class Entry(c.Structure):
    _fields_=[('size',U),('usage',U),('pid',U),('heap',c.c_size_t),('mod',U),
              ('threads',U),('parent',U),('priority',w.LONG),('flags',U),('name',w.WCHAR*260)]
snap=bind(kernel,'CreateToolhelp32Snapshot',H,U,U)
first=bind(kernel,'Process32FirstW',w.BOOL,H,P)
next_proc=bind(kernel,'Process32NextW',w.BOOL,H,P)

def role(index):
    return '内置 Code' if index else '桌面端'

def clients(paths):
    """Pin the image identity across both endpoint table reads."""
    known={os.path.normcase(p):role(i) for i,p in enumerate(paths)}
    names={os.path.basename(p) for p in known}
    handle=snap(2,0)
    if handle in (None,P(-1).value): raise c.WinError(c.get_last_error())
    held={}
    unknown=0
    try:
        row=Entry()
        row.size=c.sizeof(row)
        more=first(handle,c.byref(row))
        while more:
            if row.name.lower() in names:
                h=open_process(0x101000,False,row.pid)
                try:
                    size=U(32768)
                    buf=c.create_unicode_buffer(size.value)
                    if h and image_name(h,0,buf,c.byref(size)) and os.path.normcase(buf.value) in known:
                        held[row.pid]=(known[os.path.normcase(buf.value)],h)
                        h=None
                    else: unknown+=1
                finally:
                    if h: close_handle(h)
            more=next_proc(handle,c.byref(row))
        if c.get_last_error()!=18: raise c.WinError(c.get_last_error())
        return held,unknown
    except Exception:
        for _,h in held.values(): close_handle(h)
        raise
    finally: close_handle(handle)

def table(af,kind):
    buf=None
    size=U()
    layout=layouts[af,kind]
    for _ in range(4):
        rc=table_fns[kind](buf,c.byref(size),False,af,5 if kind=='Tcp' else 1,0)
        if rc==0 and buf is not None:
            n=struct.unpack_from('<I',buf)[0]
            if 4+n*layout.size>len(buf): raise ValueError('table size')
            return layout.iter_unpack(memoryview(buf)[4:4+n*layout.size])
        if rc!=122 or size.value>64*1024*1024: raise c.WinError(rc)
        buf=c.create_string_buffer(size.value+8192)
        size.value=len(buf)
    raise OSError('unstable table')

def address(value):
    addr=ipaddress.ip_address(value)
    return getattr(addr,'ipv4_mapped',None) or addr

def rows(held,af,kind):
    for r in table(af,kind):
        pid=r[-1]
        if pid not in held: continue
        if kind=='Udp':
            yield pid,'udp',r[0],socket.ntohs(r[-2]&65535),None,0
            continue
        if af==2: state,local,lp,remote,rp,_=r
        else: local,_,lp,remote,_,rp,state,_=r
        if state not in (3,5): continue
        yield pid,'open' if state==5 else 'syn',local,socket.ntohs(lp&65535),address(remote),socket.ntohs(rp&65535)

def sample(paths,only_tcp=False):
    held,unknown=clients(paths)
    try:
        result=set()
        missing=[]
        if held:
            for af,kind in layouts:
                if only_tcp and (af!=2 or kind!='Tcp'): continue
                try: result.update(rows(held,af,kind))
                except (OSError,ValueError,struct.error):
                    missing.append(kind+('4' if af==2 else '6'))
        valid={pid:name for pid,(name,h) in held.items() if wait(h,0)==258}
        return valid,unknown,{r for r in result if r[0] in valid},missing
    finally:
        for _,h in held.values(): close_handle(h)

def peer_owner(paths,peer,local):
    valid,_,found,_=sample(paths,True)
    candidates={pid for pid,state,src,lp,dst,rp in found
                if state=='open' and (socket.inet_ntoa(src),lp)==peer and (str(dst),rp)==local}
    if len(candidates)==1:
        pid=candidates.pop()
        return valid[pid],pid

def ntpaths(paths):
    result={}
    for i,path in enumerate(paths):
        ptr=P()
        policy.check(policy.get_id(path,c.byref(ptr)))
        try: nt=policy.contents(ptr).decode('utf-16-le').rstrip('\0').lower()
        finally: policy.free(c.byref(ptr))
        result[nt]=role(i)
    return result

def parse(xml,paths):
    root=ET.fromstring(xml)
    event=root.findtext('./{*}System/{*}EventID')
    d={x.get('Name'):x.text or '' for x in root.findall('./{*}EventData/{*}Data')}
    label=paths.get(d.get('Application','').lower())
    if not label or d.get('Direction')!='%%14593' or event not in ('5156','5157'): return
    proto={'6':'TCP','17':'UDP'}.get(d.get('Protocol'))
    if not proto: return
    dest=address(d['DestAddress'])
    if dest.is_loopback or dest.is_unspecified: return
    port=int(d['DestPort'])
    pid=int(d['ProcessID'],0)
    if 0<port<=65535 and pid>0:
        return label,pid,'blocked' if event=='5157' else 'allowed',proto,port,dest.version

subscribe=bind(evt,'EvtSubscribe',H,H,H,w.LPCWSTR,w.LPCWSTR,H,P,P,U)
create=bind(kernel,'CreateEventW',H,P,w.BOOL,w.BOOL,w.LPCWSTR)
advance=bind(evt,'EvtNext',w.BOOL,H,U,P,U,U,P)
render=bind(evt,'EvtRender',w.BOOL,H,H,U,U,P,P,P)
release=bind(evt,'EvtClose',w.BOOL,H)
class Events:
    """Pull future events only. No event log export, no policy changes."""
    def __init__(self,paths):
        self.names=ntpaths(paths)
        if not self.names: raise ValueError()
        # Filter by the exact WFP application ID before rendering any event.
        predicates=[]
        for name in self.names:
            if '"' in name: raise ValueError()
            predicates.append('Data[@Name="Application"]="'+name+'"')
        query='*[System[(EventID=5156 or EventID=5157)] and EventData[('+' or '.join(predicates)+')]]'
        self.signal=create(None,False,False,None)
        if not self.signal: raise c.WinError(c.get_last_error())
        self.handle=subscribe(None,self.signal,'Security',query,None,None,None,1|0x10000)
        if not self.handle:
            rc=c.get_last_error()
            self.close()
            raise c.WinError(rc)

    def read(self):
        batch=(H*64)()
        used=U()
        if not advance(self.handle,len(batch),batch,0,0,c.byref(used)):
            rc=c.get_last_error()
            if rc in (259,1460): return []
            raise c.WinError(rc)
        found=[]
        try:
            for h in batch[:used.value]:
                length,props=U(),U()
                xml=c.create_unicode_buffer(16384)
                if not render(None,h,1,c.sizeof(xml),xml,c.byref(length),c.byref(props)):
                    raise c.WinError(c.get_last_error())
                result=parse(xml.value,self.names)
                if result: found.append(result)
            return found
        finally:
            for h in batch[:used.value]: release(h)

    def close(self):
        if self.handle: release(self.handle)
        if self.signal: close_handle(self.signal)
        self.handle=self.signal=None
