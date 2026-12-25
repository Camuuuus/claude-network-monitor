"""Per-session network change and process lifetime notifications for Windows."""
import ctypes as c
from ctypes import wintypes as w
import threading
from pathlib import Path
import os

kernel=c.WinDLL("kernel32",use_last_error=True)
iphlp=c.WinDLL(str(Path(os.environ["SystemRoot"])/"System32"/"iphlpapi.dll"))
H,U=w.HANDLE,w.DWORD
CALLBACK=c.WINFUNCTYPE(None,H,H,c.c_int)
kernel.CreateEventW.restype=kernel.OpenProcess.restype=kernel.CreateToolhelp32Snapshot.restype=H
kernel.WaitForMultipleObjects.restype=U
kernel.WaitForMultipleObjects.argtypes=[U,c.POINTER(H),w.BOOL,U]
for func in (iphlp.NotifyRouteChange2,iphlp.NotifyUnicastIpAddressChange):
    func.argtypes=[w.USHORT,CALLBACK,H,c.c_ubyte,c.POINTER(H)]
    func.restype=U
iphlp.CancelMibChangeNotify2.argtypes=[H]
iphlp.CancelMibChangeNotify2.restype=U

class Entry(c.Structure):
    _fields_=[("size",U),("usage",U),("pid",U),("heap",c.c_size_t),
              ("module",U),("threads",U),("parent",U),("prio",w.LONG),("flags",U),
              ("file",c.c_wchar*260)]

class RouteHead(c.Structure):
    # MIB_IPFORWARD_ROW2 through DestinationPrefix.PrefixLength.
    _fields_=[("luid",c.c_uint64),("index",U),("sockaddr",c.c_byte*28),("prefix",c.c_ubyte)]

def flclash():
    handle=H(kernel.CreateToolhelp32Snapshot(2,0))
    if handle.value==H(-1).value: raise c.WinError(c.get_last_error())
    try:
        entry=Entry()
        entry.size=c.sizeof(entry)
        more=kernel.Process32FirstW(handle,c.byref(entry))
        if not more: raise c.WinError(c.get_last_error())
        active={}
        while more:
            if entry.file.lower() in ("flclash.exe","flclashcore.exe"):
                active[entry.pid]=entry.file
            more=kernel.Process32NextW(handle,c.byref(entry))
        return active
    finally:
        kernel.CloseHandle(handle)

class Interrupter:
    """Uses a dedicated waiting thread; never cancel an IP Helper callback from itself."""
    def __init__(self,gate,with_flclash=True):
        self.gate=gate
        self.with_flclash=with_flclash
        self.changed=""
        self.handles=[]
        self.watched={}
        self.fallback={}
        self.subscriptions=[]
        self.route_cb=CALLBACK(self.route_changed)
        self.ip_cb=CALLBACK(self.ip_changed)
        self.lock=threading.Lock()
        self.finished=threading.Event()
        self.event=H(kernel.CreateEventW(None,True,False,None))
        if not self.event: raise c.WinError(c.get_last_error())

    def signal(self,reason):
        with self.lock:
            if self.event and not self.changed:
                self.changed=reason
                kernel.SetEvent(self.event)

    def route_changed(self,context,row,kind):
        if kind!=3 and (not row or c.cast(row,c.POINTER(RouteHead)).contents.prefix==0):
            self.signal("默认路由变化，已断开")

    def ip_changed(self,context,row,kind):
        if kind in (1,2): self.signal("网卡地址新增或移除，已断开")

    def start(self):
        try:
            for register,cb in [(iphlp.NotifyRouteChange2,self.route_cb),
                                (iphlp.NotifyUnicastIpAddressChange,self.ip_cb)]:
                h=H()
                if register(0,cb,None,False,c.byref(h)):
                    raise RuntimeError("无法订阅 Windows 网络变化，禁止启动")
                self.subscriptions.append(h)
            processes=flclash() if self.with_flclash else {}
            child=getattr(self.gate.t,"process",None)
            if child is not None: processes[child.pid]="专用代理"
            if len(processes)>62: raise RuntimeError("代理进程过多，无法核验")
            for pid,name in processes.items():
                handle=H(kernel.OpenProcess(0x100000,False,pid)) # SYNCHRONIZE only
                if handle:
                    self.handles.append(handle)
                    self.watched[pid]=name
                elif child is not None and pid==child.pid:
                    raise RuntimeError("无法监听专用代理进程，禁止启动")
                else:
                    self.fallback[pid]=name
            threading.Thread(target=self.wait,daemon=True).start()
        except Exception:
            self.cleanup()
            raise

    def wait(self):
        try:
            if not self.event: return
            events=(H*(len(self.handles)+1))(self.event,*self.handles)
            names=list(self.watched.values())
            while not self.gate.stop.is_set():
                result=kernel.WaitForMultipleObjects(len(events),events,False,400 if self.fallback else 2000)
                if self.gate.stop.is_set(): return
                if result==0:
                    return self.gate.close(self.changed or "网络保护信号中断")
                if 1<=result<len(events):
                    return self.gate.close(names[result-1]+" 已退出")
                if result!=258: raise RuntimeError()
                if self.fallback:
                    active=flclash()
                    for pid,name in self.fallback.items():
                        if active.get(pid)!=name: return self.gate.close(name+" 已退出")
        except Exception:
            self.gate.close("网络事件监听异常")
        finally:
            self.cleanup()

    def cleanup(self):
        for h in self.subscriptions: iphlp.CancelMibChangeNotify2(h)
        self.subscriptions.clear()
        with self.lock:
            if self.event: kernel.CloseHandle(self.event)
            self.event=None
        for h in self.handles: kernel.CloseHandle(h)
        self.handles.clear()
        self.finished.set()
