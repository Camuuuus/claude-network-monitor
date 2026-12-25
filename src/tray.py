"""Windows notification-area support for the Tk message loop."""
import ctypes as c
from ctypes import wintypes as w
from collections import deque
from pathlib import Path

user = c.WinDLL("user32", use_last_error=True)
shell = c.WinDLL("shell32", use_last_error=True)
kernel = c.WinDLL("kernel32", use_last_error=True)
H, U, P, L, S = w.HANDLE, w.UINT, c.c_size_t, c.c_ssize_t, w.LPCWSTR
PROC = c.WINFUNCTYPE(L, H, U, P, L)
TITLE = "Claude 网络监测"
NAME = "ClaudeNetMonitor.Tray.v2.53f79b5a"
CALLBACK, OPEN, REQUEST_START = 0x8011, 0x8012, 0x8013
ICON = str(Path(__file__).with_name("network.ico"))


class Notify(c.Structure):
    _fields_ = [("size", U), ("hwnd", H), ("uid", U), ("flags", U), ("msg", U),
                ("icon", H), ("tip", c.c_wchar * 128), ("state", U), ("mask", U),
                ("info", c.c_wchar * 256), ("timeout", U), ("title", c.c_wchar * 64),
                ("kind", U), ("guid", c.c_byte * 16), ("balloon", H)]


def api(lib, name, result, *args):
    f = getattr(lib, name)
    f.restype, f.argtypes = result, args
    return f


find = api(user, "FindWindowW", H, S, S)
post = api(user, "PostMessageW", w.BOOL, H, U, P, L)
notify = api(shell, "Shell_NotifyIconW", w.BOOL, U, c.POINTER(Notify))
create = api(user, "CreateWindowExW", H, U, S, S, U, c.c_int, c.c_int, c.c_int, c.c_int, H,H,H,H)
subclass = api(user, "SetWindowLongPtrW" if c.sizeof(H)==8 else "SetWindowLongW", L, H,c.c_int,L)
previous = api(user, "CallWindowProcW", L, L,H,U,P,L)
load_icon = api(user, "LoadImageW", H, H,S,U,c.c_int,c.c_int,U)
activate = api(user, "SetForegroundWindow", w.BOOL, H)
popup = api(user, "CreatePopupMenu", H)
append = api(user, "AppendMenuW", w.BOOL, H,U,P,S)
track = api(user, "TrackPopupMenu", U, H,U,c.c_int,c.c_int,c.c_int,H,H)
destroy_menu = api(user, "DestroyMenu", w.BOOL, H)
destroy_win = api(user, "DestroyWindow", w.BOOL, H)
destroy_icon = api(user, "DestroyIcon", w.BOOL, H)


def already_open(request_start=False):
    other = find("Static", NAME)
    if other:
        pid = w.DWORD()
        user.GetWindowThreadProcessId(H(other), c.byref(pid))
        user.AllowSetForegroundWindow(pid)
        post(other, REQUEST_START if request_start else OPEN, 0, 0)
        return True
    return False


class Tray:
    def __init__(self):
        self.actions = deque()
        self.connected = False
        self.ready = False
        self.restart = user.RegisterWindowMessageW("TaskbarCreated")
        self.hwnd = create(0x80, "STATIC", NAME, 0x80000000, 0,0,0,0,None,None,None,None)
        if not self.hwnd:
            raise c.WinError(c.get_last_error())
        self.proc = PROC(self.receive)
        self.old = subclass(self.hwnd, -4, c.cast(self.proc, H).value)
        if not self.old:
            destroy_win(self.hwnd)
            raise c.WinError(c.get_last_error())
        self.icon = load_icon(None, ICON, 1, 0, 0, 0x10 | 0x40)
        self.tip = TITLE
        self.add()

    def send(self, op, flags, message=""):
        n = Notify()
        n.size, n.hwnd, n.uid, n.flags = c.sizeof(n), self.hwnd, 1, flags
        n.icon, n.msg, n.tip = self.icon, CALLBACK, self.tip[:110]
        if message:
            n.title, n.info, n.kind, n.timeout = TITLE, message[:220], 2, 10000
        return bool(notify(op, c.byref(n)))

    def add(self):
        self.ready = bool(self.icon and self.send(0, 7))

    def update(self, tip):
        if not self.ready:
            self.add()
        if self.ready and self.tip != tip:
            self.tip = tip
            self.ready = self.send(1, 4)

    def alert(self, text):
        return self.ready and self.send(1, 16, text)

    def receive(self, hwnd, msg, wp, lp):
        if msg == CALLBACK:
            if lp in (0x202, 0x405, 0x400, 0x401):
                self.actions.append("show")
            elif lp == 0x205:
                self.actions.append("menu")
            return 0
        if msg == OPEN:
            self.actions.append("show")
            return 0
        if msg == REQUEST_START:
            self.actions.append("prepare")
            return 0
        if msg == 0x10:  # WM_CLOSE on the hidden tray window
            self.actions.append("exit")
            return 0
        if msg == self.restart:
            self.ready = False
            self.actions.append("restart")
            return 0
        return previous(self.old, hwnd, msg, wp, lp)

    def menu(self):
        menu = popup()
        try:
            append(menu, 0, 1, "打开监测面板")
            append(menu, 0, 2, "重新检测")
            if self.connected:
                append(menu, 0, 4, "紧急断开 Claude 通道")
            append(menu, 0x800, 0, None)
            append(menu, 0, 3, "退出监测")
            point = w.POINT()
            user.GetCursorPos(c.byref(point))
            activate(self.hwnd)
            choice = track(menu, 0x102, point.x, point.y, 0, self.hwnd, None)
            post(self.hwnd, 0, 0, 0)
            if choice:
                self.actions.append({1:"show",2:"refresh",3:"exit",4:"disconnect"}[choice])
        finally:
            destroy_menu(menu)

    def close(self):
        if self.hwnd:
            self.send(2, 0)
            subclass(self.hwnd, -4, self.old)
            destroy_win(self.hwnd)
            self.hwnd = None
            if self.icon:
                destroy_icon(self.icon)
