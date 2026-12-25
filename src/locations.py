"""Recipient-owned files. No proxy configuration or binary ships in this package."""
import hashlib
import json
import os
from pathlib import Path
from tkinter import filedialog
import tkinter as tk
import policy

ROOT=Path(os.environ["LOCALAPPDATA"])/"ClaudeNetworkMonitor"/"share-v2"
FILE=ROOT/"paths.json"
DEFAULT=Path(os.environ["APPDATA"])/"com.follow"/"clash"/"config.yaml"


def load():
    try:
        data=json.loads(FILE.read_text(encoding="utf-8"))
        if all(type(data[k]) is str and data[k] for k in ("config","core","sha256")):
            return data
    except (OSError,KeyError,TypeError,ValueError):
        pass
    return {}


def local_file(raw,suffixes):
    p=Path(raw.strip().strip('"'))
    if not p.is_absolute() or len(p.drive)!=2 or p.suffix.lower() not in suffixes or not p.is_file():
        raise ValueError
    p=p.resolve(strict=True)
    if len(p.drive)!=2 or p.suffix.lower() not in suffixes: raise ValueError
    return p


def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""): h.update(block)
    return h.hexdigest()


def core():
    data=load()
    try:
        p=local_file(data["core"],(".exe",))
        if digest(p)==data["sha256"]: return p
    except (KeyError,OSError,ValueError):
        pass
    raise RuntimeError("未选择内核或文件已变化。请在「路径设置」核实自己的 mihomo.exe。")


def save(config,exe,reader):
    try: cfg=local_file(config,(".yaml",".yml"))
    except (ValueError,OSError): raise RuntimeError("请选择本机已有的 FlClash YAML 配置文件。") from None
    try: count=len(reader(cfg))
    except Exception: raise RuntimeError("无法解析配置，请选择 FlClash 生成的 UTF-8 config.yaml。") from None
    if not count: raise RuntimeError("未找到支持的固定节点。请核对配置格式、节点类型与服务器 IPv4。")
    try:
        app=local_file(exe,(".exe",))
        if "mihomo" not in app.stem.lower(): raise ValueError
        info=dict(config=str(cfg),core=str(app),sha256=digest(app))
    except (ValueError,OSError): raise RuntimeError("请选择文件名含 mihomo 的独立内核 .exe，不要选择代理客户端。") from None
    ROOT.mkdir(parents=True,exist_ok=True)
    tmp=FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(info,ensure_ascii=False),encoding="utf-8")
    tmp.replace(FILE)
    return count


def suggestions():
    """Only suggest paths. No recursive searches, automatic trust or auto-execution."""
    local=Path(os.environ["LOCALAPPDATA"])
    roaming=Path(os.environ["APPDATA"])
    program=Path(os.environ["ProgramFiles"])
    configs=[DEFAULT,roaming/"com.follow"/"clash"/"config.yml",
             local/"com.follow"/"clash"/"config.yaml"]
    roots=[program/"Clash Verge",local/"Programs"/"Clash Verge",
           program/"mihomo",local/"Programs"/"mihomo",program/"FlClash"]
    try:
        import winreg
        for hive in (winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
            for app in ("Clash Verge","Clash Verge Rev","FlClash"):
                try:
                    key=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"+"\\"+app
                    with winreg.OpenKey(hive,key) as k:
                        raw=winreg.QueryValueEx(k,"InstallLocation")[0]
                        if isinstance(raw,str) and len(Path(raw).drive)==2 and Path(raw).is_absolute():
                            roots.append(Path(raw))
                except OSError: pass
    except ImportError: pass
    def first(paths):
        for path in paths:
            try:
                if path.is_file(): return str(path)
            except OSError: pass
        return ""
    return first(configs),first(root/exe for root in roots for exe in ("verge-mihomo.exe","mihomo.exe"))

def configure(app,reader,first=False):
    if app.busy or app.pending_start or (app.gate and not app.gate.stop.is_set()): return
    if getattr(app,"path_dialog",None) and app.path_dialog.winfo_exists():
        app.path_dialog.lift()
        return
    prev=load()
    win=app.path_dialog=tk.Toplevel(app.root,bg="#f0f4f2")
    p=app.p
    win.transient(app.root)
    win.title("首次使用 · 本机适配" if first else "路径设置 · 仅保存在本机")
    win.geometry(f"{p(610)}x{p(460)}+{app.root.winfo_rootx()+p(55)}+{app.root.winfo_rooty()+p(62)}")
    win.resizable(False,False)
    app.label(win,"在这台电脑上使用" if first else "检查本机路径",20,14,560,"#123e37",app.large)
    app.label(win,"Claude 桌面端",20,59,140,"#123e37",app.bold)
    state=app.label(win,"正在核对 Windows 安装信息…",156,59,430,"#526860",app.small)
    def update():
        if not win.winfo_exists(): return
        tip=policy.summary(app.images) if app.images else app.path_error or "等待识别，未识别时仍可进行本机自测"
        state.configure(text=tip,fg="#15584a" if app.images else "#935408")
        win.after(1000,update)
    update()
    app.label(win,"识别到的路径仅供确认。只选择你信任的内核，它运行时能读取所选节点的凭据。",20,99,570,"#935408",app.small)
    candidate_cfg,candidate_exe=suggestions() if not prev else ("","")
    def field(title,initial,y,pattern):
        app.label(win,title,20,y,562,font=app.bold)
        v=tk.StringVar(win,value=initial)
        e=tk.Entry(win,textvariable=v,relief="flat",font=app.small)
        e.place(x=p(20),y=p(y+26),width=p(477),height=p(31))
        e.xview_moveto(1)
        def browse():
            path=filedialog.askopenfilename(parent=win,title=title,filetypes=[(title,pattern)])
            if path:
                v.set(path)
                e.xview_moveto(1)
        app.button(win,"选择文件",browse,505,y+26,85)
        return v
    cfg=field("1    FlClash 配置文件   ·   config.yaml",prev.get("config",candidate_cfg),137,"*.yaml *.yml")
    exe=field("2    独立代理内核   ·   mihomo.exe 或 verge-mihomo.exe",prev.get("core",candidate_exe),214,"*.exe")
    status=app.label(win,"可以先跳过，使用本机监测和自测。保存路径不会启动 Claude 或部署规则。",20,291,569,"#526860",app.small)
    status.place_configure(height=p(53))
    app.label(win,"确认路径并保存，随后选择固定节点、核对出口，再决定是否开启保护。",20,351,571,"#526860",app.small)
    status.configure(wraplength=p(556),justify="left")
    def accept():
        if app.busy or app.pending_start or (app.gate and not app.gate.stop.is_set()):
            return status.configure(text="请等待当前任务结束并关闭受控通道。")
        try: n=save(cfg.get(),exe.get(),reader)
        except (RuntimeError,OSError) as e:
            status.configure(text=str(e) if isinstance(e,RuntimeError) else "本机设置保存失败，请检查写入权限。",fg="#a43727")
            return
        if prev!=load():
            app.cfg={}
            app.name.set("")
            app.ip.set("")
        try: app.choices=list(reader(Path(load()["config"])))
        except (OSError,KeyError,ValueError): app.choices=[]
        app.nodes.configure(values=app.choices)
        app.next_check=0
        app.say(f"路径设置已保存，检测到 {n} 个节点。请选择固定节点并核对出口。")
        app.render()
        win.destroy()
    app.button(win,"先用监测" if first else "取消",win.destroy,347,401,110)
    app.button(win,"保存路径",accept,467,401,123,True)
    win.bind("<Escape>",lambda e:win.destroy())
    win.grab_set()
