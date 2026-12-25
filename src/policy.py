"""Windows Filtering Platform. Desktop and validated bundled Code images, no global firewall changes."""
import ctypes as c
from ctypes import wintypes as w
import json, os, sys, uuid, subprocess, hashlib, re, stat, functools
from pathlib import Path

PORT = 18672
LABEL = "Claude Desktop Network Guard v2"
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
POWERSHELL = str(SYSTEM / "WindowsPowerShell/v1.0/powershell.exe")
def ps(script, timeout=12):
    return subprocess.check_output([POWERSHELL,"-NoProfile","-NonInteractive","-Command",
        "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"+script],
        timeout=timeout,env=dict(os.environ,PSModulePath=str(Path(POWERSHELL).parent/"Modules")), stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW).decode("utf-8-sig").strip()

FAMILY="Claude_pzs8sxrjxfjjc"
ENTRY="Claude"
DISCOVER=r"""
$p=@(Get-AppxPackage -Name Claude | Where-Object PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc')
if ($p.Count -eq 0) {'NONE'}
elseif ($p.Count -ne 1 -or $p[0].Status -ne 'Ok' -or $p[0].SignatureKind -eq 'None') {'INVALID'}
else {
  $m=Get-AppxPackageManifest -Package $p[0].PackageFullName
  $apps=@($m.Package.Applications.Application | Where-Object Id -eq 'Claude')
  if ($apps.Count -ne 1) {'INVALID'}
  else {
    @{root=[string]$p[0].InstallLocation;file=[string]$apps[0].Executable;
      package=[string]$p[0].PackageFullName;family=[string]$p[0].PackageFamilyName;
      entry=[string]$apps[0].Id} | ConvertTo-Json -Compress
  }
}
"""

def packaged(path):
    return any(part.lower().endswith('__pzs8sxrjxfjjc') and part.lower().startswith('claude_')
               for part in Path(path).parts)

def package_image(info):
    root=Path(info['root'])
    rel=Path(info['file'])
    package=info['package']
    if (info['family']!=FAMILY or info['entry']!=ENTRY or not root.is_absolute()
        or len(root.drive)!=2 or root.name!=package
        or not re.fullmatch(r'Claude_[0-9.]+_(?:x64|x86|arm64|neutral)__pzs8sxrjxfjjc',package,re.I)
        or rel.drive or rel.root or '..' in rel.parts or rel.name.lower()!='claude.exe'
        or any(not re.fullmatch(r'[\w .-]+',part) or part.endswith((' ','.')) for part in rel.parts)):
        raise RuntimeError("Claude 包身份或入口不匹配，已停止适配")
    image=root/rel
    if not image.is_file(): raise RuntimeError("注册的 Claude 文件不存在，请修复客户端")
    return str(image)

def legacy_roots():
    local=Path(os.environ['LOCALAPPDATA'])
    return (local/'AnthropicClaude',local/'Programs'/'Claude',Path(os.environ['ProgramFiles'])/'Claude')

def legacy_target():
    # Never accept an arbitrary path, Update.exe, a PATH match or an unsigned binary.
    found=[]
    for root in legacy_roots():
        if not root.is_dir(): continue
        regular(root)
        versions=[]
        for folder in root.glob('app-*'):
            m=re.fullmatch(r'app-(\d+(?:\.\d+){1,3})',folder.name,re.I)
            if m and folder.is_dir() and (folder/'Claude.exe').is_file():
                versions.append((tuple(map(int,m[1].split('.'))),folder))
        parent=max(versions)[1] if versions else root
        path=parent/'Claude.exe'
        if not path.is_file(): continue
        regular(parent)
        regular(path)
        signed(path,stamp(path),desktop=True)
        found.append(path)
    if not found: raise RuntimeError("未发现兼容的 Claude 桌面端，请安装后点「刷新本机」")
    if len(found)!=1: raise RuntimeError("发现多个传统安装目录，无法安全确定启动目标")
    return str(found[0])

def target():
    try: result=ps(DISCOVER)
    except (OSError,subprocess.SubprocessError):
        raise RuntimeError("Windows 应用清单读取失败，请检查 PowerShell 与 AppX 服务") from None
    if result=='NONE': return legacy_target()
    if not result or result=='INVALID': raise RuntimeError("Claude 注册异常，请修复或更新客户端")
    try: return package_image(json.loads(result))
    except (ValueError,KeyError,TypeError):
        raise RuntimeError("Claude 应用清单格式无法确认，已停止适配") from None

CODE_ROOT=Path(os.environ["LOCALAPPDATA"])/"Claude-Data"/"claude_pzs8sxrjxfjjc"/"claude-code"
MAX_CODE=16

def stamp(path):
    meta=path.stat()
    return (meta.st_dev,meta.st_ino,meta.st_size,meta.st_ctime_ns,meta.st_mtime_ns)

def regular(path):
    if path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise RuntimeError("内置 Code 路径含重定向，无法确认身份。")

@functools.lru_cache(maxsize=48)
def signed(path,identity,desktop=False):
    quoted=str(path).replace("'","''")
    check_script=("$s=Get-AuthenticodeSignature -LiteralPath '"+quoted+"';"
        "if($s.Status -eq 'Valid' -and $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -eq 'Anthropic, PBC'){'OK'}")
    if desktop:
        check_script=check_script.replace("if($s.Status", "$product=(Get-Item -LiteralPath '"+quoted+"').VersionInfo.ProductName;if($product -eq 'Claude' -and $s.Status")
    if ps(check_script,timeout=25)!="OK" or stamp(path)!=identity:
        raise RuntimeError("程序签名或发行方未确认，拒绝放行。")
    return True

def images(path):
    if not path: raise RuntimeError("未识别桌面端路径")
    paths=[str(path)]
    code_root=CODE_ROOT if packaged(path) else Path(os.environ["APPDATA"])/"Claude"/"claude-code"
    try: code_root.lstat()
    except FileNotFoundError: return tuple(paths)
    for parent in (code_root.parent.parent,code_root.parent,code_root): regular(parent)
    for folder in sorted(code_root.iterdir()):
        if not folder.is_dir(): continue
        regular(folder)
        for build in sorted(folder.iterdir()):
            if not build.is_dir(): continue
            regular(build)
            exe=build/"claude.exe"
            try: exe.lstat()
            except FileNotFoundError: continue
            regular(exe)
            if (not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}",folder.name)
                or not re.fullmatch(r"[a-fA-F0-9]{8,64}",build.name)
                or not exe.is_file() or len(paths)>MAX_CODE):
                raise RuntimeError("内置 Code 目录结构或数量异常，未授权。")
            signed(exe,stamp(exe))
            paths.append(str(exe))
    return tuple(paths)

def scope_key(paths):
    return hashlib.sha256("\n".join(p.casefold() for p in paths).encode("utf8")).hexdigest()

def summary(paths):
    if not paths: return "程序路径未确认"
    folder=Path(paths[0]).parent
    if packaged(paths[0]):
        ver="MSIX "+next(p.split("_")[1] for p in folder.parts if p.lower().endswith("__pzs8sxrjxfjjc"))
    else: ver="Win32 "+(folder.name[4:] if folder.name.lower().startswith("app-") else "已签名")
    codes=", ".join(dict.fromkeys(Path(p).parent.parent.name for p in paths[1:]))
    return "桌面端 "+ver+"  ·  "+("Code "+codes if codes else "未发现内置 Code")

def path_issue(paths,obs):
    if not paths: return "未确认保护范围"
    valid={p.casefold() for p in paths}
    seen=obs.get("paths",[])
    if obs.get("pids") and (not seen or any(not p for p in seen)):
        return "进程路径不可读"
    if any(p and p.casefold() not in valid for p in seen):
        return "发现未受保护的同名程序"
    return ""

U=c.c_uint32
P=c.c_void_p
G=c.c_ubyte*16
L=c.c_uint64
def guid(s):
    return G.from_buffer_copy(uuid.UUID(s).bytes_le)

class Blob(c.Structure):
    _fields_=[("size",U),("ptr",P)]
class Display(c.Structure):
    _fields_=[("name",c.c_wchar_p),("description",c.c_wchar_p)]
class Data(c.Union):
    _fields_=[("integer",U),("ptr",P)]
class Value(c.Structure):
    _fields_=[("kind",U),("data",Data)]
class Condition(c.Structure):
    _fields_=[("field",G),("match",U),("value",Value)]
class Action(c.Structure):
    _fields_=[("kind",U),("key",G)]
class Context(c.Union):
    _fields_=[("raw",L),("guid",G)]
class Filter(c.Structure):
    _fields_=[("key",G),("display",Display),("flags",U),("provider",P),("data",Blob),
              ("layer",G),("sublayer",G),("weight",Value),("count",U),
              ("conditions",c.POINTER(Condition)),("action",Action),("context",Context),
              ("reserved",P),("id",L),("effective",Value)]

V4=guid("c38d57d1-05a7-4c33-904f-7fbceee60e82")
V6=guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
UNIVERSAL=guid("eebecc03-ced4-4380-819a-2734397b2b74")
APP=guid("d78e1e87-8644-4ea5-9437-d809ecefc971")
ADDR=guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
PROTO=guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
REMOTE_PORT=guid("c35a604d-d22b-4e1a-91b4-68f674ee674b")
RULES=[("ipv6",V6,None),("ipv4",V4,(ADDR,3,0x7f000001)),
       ("tcp",V4,(PROTO,1,6)),("port",V4,(REMOTE_PORT,2,PORT))]
KEYS=[guid("5ae602e3-46aa-49cb-aa1a-da8cff6a000"+str(i)) for i in range(4)]
SLOTS=[(KEYS[i],LABEL+" / "+RULES[i][0]) for i in range(4)]
for slot in range(1,MAX_CODE+1):
    for i,rule in enumerate(RULES):
        SLOTS.append((guid(str(uuid.uuid5(uuid.NAMESPACE_URL,"ClaudeNetworkMonitor/v2/code/%d/%d"%(slot,i)))),
                      LABEL+" / Code "+str(slot)+" / "+rule[0]))
lib=c.WinDLL(str(SYSTEM/"fwpuclnt.dll"))
def call(name,*types):
    fn=getattr(lib,"Fwpm"+name+"0")
    fn.argtypes=types
    fn.restype=U
    return fn
engine_open=call("EngineOpen",P,U,P,P,P)
engine_close=call("EngineClose",P)
get_id=call("GetAppIdFromFileName",c.c_wchar_p,P)
get_filter=call("FilterGetByKey",P,P,P)
delete=call("FilterDeleteByKey",P,P)
add=call("FilterAdd",P,P,P,P)
begin=call("TransactionBegin",P,U)
commit=call("TransactionCommit",P)
abort=call("TransactionAbort",P)
free=lib.FwpmFreeMemory0
free.argtypes=[P]
free.restype=None
def check(code):
    if code:
        raise OSError(f"WFP 0x{code:08X}")

def make(i, app, slot=0):
    name,layer,extra=RULES[i]
    f=Filter()
    key,title=SLOTS[slot*4+i]
    f.key, f.layer, f.sublayer=key,layer,UNIVERSAL
    f.display=Display(title, "Only Claude.exe, local TCP gateway 127.0.0.1:18672")
    f.flags=1
    f.action.kind=0x1001
    f.count=2 if extra else 1
    conditions=(Condition*f.count)()
    conditions[0]=Condition(APP,0,Value(12,Data(ptr=app.value)))
    if extra:
        field,kind,num=extra
        conditions[1]=Condition(field,10,Value(kind,Data(integer=num)))
    f.conditions=conditions
    return f

def contents(ptr):
    b=c.cast(ptr,c.POINTER(Blob)).contents
    return c.string_at(b.ptr,b.size)

def equivalent(f,want):
    if (not f.flags&1 or f.flags&32 or f.action.kind!=0x1001 or f.count!=want.count
        or bytes(f.layer)!=bytes(want.layer) or bytes(f.sublayer)!=bytes(UNIVERSAL)):
        return False
    for i in range(want.count):
        expected=want.conditions[i]
        actual=next((f.conditions[j] for j in range(f.count)
                     if bytes(f.conditions[j].field)==bytes(expected.field)),None)
        if not actual or actual.match!=expected.match or actual.value.kind!=expected.value.kind:
            return False
        if expected.value.kind==12:
            if not actual.value.data.ptr or contents(actual.value.data.ptr)!=contents(expected.value.data.ptr):
                return False
        elif actual.value.data.integer!=expected.value.data.integer:
            return False
    return True

def get_rule(engine,index,expected=None):
    key,title=SLOTS[index]
    raw=c.POINTER(Filter)()
    code=get_filter(engine,c.byref(key),c.byref(raw))
    if code==0x80320003: return None
    check(code)
    try:
        current=raw.contents
        if current.display.name!=title or current.action.kind!=0x1001:
            raise ValueError("过滤器标识冲突")
        return bool(expected is not None and equivalent(current,expected))
    finally:
        free(c.byref(raw))

def rules(mode,paths=()):
    if mode not in ("inspect","apply","rollback") or c.sizeof(P)!=8:
        raise ValueError("需要 64 位 Windows Python")
    if isinstance(paths,str): paths=(paths,)
    if mode!="rollback" and not 1<=len(paths)<=MAX_CODE+1: raise ValueError("保护范围异常")
    engine=P()
    apps=[]
    expected={}
    try:
        if mode!="rollback":
            for slot,path in enumerate(paths):
                app=P()
                check(get_id(path,c.byref(app)))
                apps.append(app)
                for i in range(4): expected[4*slot+i]=make(i,app,slot)
        check(engine_open(None,10,None,None,c.byref(engine)))
        check(begin(engine,1 if mode=="inspect" else 0))
        try:
            found=0
            matched=0
            for index,(key,_) in enumerate(SLOTS):
                want=expected.get(index)
                same=get_rule(engine,index,want)
                if same is not None: found+=1
                if same:
                    matched+=1
                    continue
                if mode=="inspect": continue
                if same is not None: check(delete(engine,c.byref(key)))
                if want is not None: check(add(engine,c.byref(want),None,None))
            if mode!="inspect":
                for index in range(len(SLOTS)):
                    state=get_rule(engine,index,expected.get(index))
                    if state is not (True if index in expected else None):
                        raise ValueError("提交前规则检查未通过")
            check(commit(engine))
            if mode!="inspect": return 0
            return 0 if matched==found==len(expected) else (2 if found else 1)
        except Exception:
            abort(engine)
            raise
    finally:
        for app in apps: free(c.byref(app))
        if engine: engine_close(engine)

class Execute(c.Structure):
    _fields_=[("size",U),("mask",U),("hwnd",P),("verb",c.c_wchar_p),("file",c.c_wchar_p),
              ("args",c.c_wchar_p),("dir",c.c_wchar_p),("show",c.c_int),("instance",P),
              ("id",P),("clazz",P),("key",P),("hot",U),("icon",P),("process",P)]

def elevated(mode,path,paths=None):
    if mode not in ("inspect","apply","rollback"):
        raise ValueError()
    token=scope_key(paths if paths is not None else images(path)) if mode!="rollback" else "-"
    ex=Execute()
    ex.size=c.sizeof(ex)
    ex.mask=0x40 | 0x100
    ex.verb="runas"
    frozen=getattr(sys,"frozen",False)
    ex.file=sys.executable if frozen else str(Path(sys.executable).with_name("pythonw.exe"))
    ex.dir=str(SYSTEM)
    prefix=["--policy"] if frozen else ["-I","-B","-S",str(Path(__file__).resolve())]
    ex.args=subprocess.list2cmdline([*prefix,mode,path or "-",token])
    ex.show=0
    if not c.windll.shell32.ShellExecuteExW(c.byref(ex)):
        raise RuntimeError("未授权，未执行管理员操作")
    proc=P(ex.process)
    try:
        c.windll.kernel32.WaitForSingleObject(proc,0xffffffff)
        result=U()
        if not c.windll.kernel32.GetExitCodeProcess(proc,c.byref(result)):
            raise RuntimeError("无法确认管理员操作结果")
        return result.value
    finally:
        c.windll.kernel32.CloseHandle(proc)

def verify(path,allow_prompt=False,paths=None):
    if paths is None: paths=images(path)
    if not paths or paths[0]!=path: return 4
    try:
        return rules("inspect",paths)
    except OSError:
        if allow_prompt: return elevated("inspect",path,paths)
        return 3

def main():
    mode,path,token=sys.argv[1:4]
    if mode not in ("apply","rollback","inspect"): return 8
    if mode!="rollback":
        if target()!=path: return 4
        paths=images(path)
        if scope_key(paths)!=token: return 4
        if mode=="inspect": return rules("inspect",paths)
    if ps("if(Get-Process -Name Claude -ErrorAction SilentlyContinue){'running'}"): return 5
    if mode=="rollback": return rules("rollback")
    rules("apply",paths)
    if target()!=path or images(path)!=paths: return 4
    return rules("inspect",paths)

if __name__=="__main__":
    try:
        sys.exit(main())
    except ValueError:
        sys.exit(6)
    except Exception:
        sys.exit(7)
