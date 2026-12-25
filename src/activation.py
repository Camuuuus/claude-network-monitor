"""Windows packaged-app activation. Only guard.start_client requests activation."""
import ctypes as c
from ctypes import wintypes as w
import os, subprocess
from pathlib import Path
import uuid

import policy

APP_ID = policy.FAMILY+"!"+policy.ENTRY
MANAGER = "45ba127d-10a8-46ea-8ab7-56ea9078943c"
INTERFACE = "2e941141-7f97-4756-ba1d-9decde894a3d"
P = c.c_void_p
U = w.DWORD
ole = c.WinDLL(str(policy.SYSTEM/"ole32.dll"), use_last_error=True)
kernel = c.WinDLL("kernel32", use_last_error=True)


def bind(lib, name, result, *args):
    f = getattr(lib, name)
    f.restype, f.argtypes = result, args
    return f


initialize = bind(ole,"CoInitializeEx",w.LONG,P,U)
uninitialize = bind(ole,"CoUninitialize",None)
create = bind(ole,"CoCreateInstance",w.LONG,P,P,U,P,c.POINTER(P))
foreground = bind(ole,"CoAllowSetForegroundWindow",w.LONG,P,P)
open_process = bind(kernel,"OpenProcess",w.HANDLE,U,w.BOOL,U)
close_handle = bind(kernel,"CloseHandle",w.BOOL,w.HANDLE)
image_name = bind(kernel,"QueryFullProcessImageNameW",w.BOOL,w.HANDLE,U,w.LPWSTR,c.POINTER(U))
wait = bind(kernel,"WaitForSingleObject",U,w.HANDLE,U)
status = bind(kernel,"GetExitCodeProcess",w.BOOL,w.HANDLE,c.POINTER(U))


def guid(value):
    return (c.c_ubyte*16).from_buffer_copy(uuid.UUID(value).bytes_le)


def check(hr, stage):
    if hr < 0:
        raise RuntimeError(f"{stage}失败（0x{hr & 0xffffffff:08X}），未改用其他入口。")


def registered(exe):
    if Path(policy.target())!=Path(exe):
        raise RuntimeError("Claude 入口和受保护程序不匹配，未启动。")

class Classic:
    def __init__(self,exe): self.exe=exe
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def activate(self,arguments):
        registered(self.exe)
        if policy.packaged(self.exe): raise RuntimeError("注册程序必须通过 Windows 激活")
        cmd=subprocess.list2cmdline([self.exe])+" "+arguments
        self.child=subprocess.Popen(cmd,executable=self.exe,cwd=str(Path(self.exe).parent),
                                   stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return self.child.pid

def manager(exe):
    return Manager() if policy.packaged(exe) else Classic(exe)

class Manager:
    def __enter__(self):
        self.ptr=P()
        check(initialize(None,0),"初始化 Windows 应用服务")
        try:
            check(create(guid(MANAGER),None,4,guid(INTERFACE),c.byref(self.ptr)),"打开 Windows 应用服务")
            self.table=c.cast(self.ptr,c.POINTER(c.POINTER(P)))[0]
            return self
        except Exception:
            uninitialize()
            raise

    def activate(self,arguments):
        method=c.WINFUNCTYPE(w.LONG,P,w.LPCWSTR,w.LPCWSTR,U,c.POINTER(U))(self.table[3])
        pid=U()
        foreground(self.ptr,None)
        check(method(self.ptr,APP_ID,arguments,0,c.byref(pid)),"Windows 激活 Claude")
        if not pid.value: raise RuntimeError("Windows 未返回 Claude 进程编号，已停止本次启动。")
        return pid.value

    def __exit__(self,*args):
        try: c.WINFUNCTYPE(U,P)(self.table[2])(self.ptr)
        finally: uninitialize()


class Client:
    """Only query and synchronize access. Never terminate the client."""
    handle=None

    def __init__(self,pid,exe):
        self.pid=pid
        self.handle=open_process(0x100000 | 0x1000,False,pid)
        if not self.handle: raise c.WinError(c.get_last_error())
        try:
            size=U(32768)
            path=c.create_unicode_buffer(size.value)
            if not image_name(self.handle,0,path,c.byref(size)):
                raise c.WinError(c.get_last_error())
            if os.path.normcase(path.value)!=os.path.normcase(exe):
                raise RuntimeError("启动进程与受保护路径不符，已关闭通道。")
        except Exception:
            self.close()
            raise

    def poll(self):
        result=wait(self.handle,0)
        if result==258: return None
        code=U()
        if result!=0 or not status(self.handle,c.byref(code)):
            raise c.WinError(c.get_last_error())
        return code.value

    def close(self):
        if self.handle:
            close_handle(self.handle)
            self.handle=None

    def __del__(self):
        self.close()
