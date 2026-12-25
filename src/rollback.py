"""Emergency rollback with explicit confirmation. Never launch Claude."""
import os
from pathlib import Path
import sys
from tkinter import messagebox

if not getattr(sys,'frozen',False):
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import policy

def run():
    title="回退网络规则"
    if not messagebox.askyesno(title,
        "请先退出 Claude 和监测工具。移除本工具为桌面端和内置 Code 安装的全部网络阻断规则？同一台电脑上的 V2 版本共用这些规则。回退后 Claude 将按系统设置联网，可能直连。",default="no"):
        return 0
    try: code=policy.elevated("rollback",None)
    except (OSError,RuntimeError):
        messagebox.showerror(title,"权限不足或已取消，未确认回退成功。")
        return 1
    if code==0:
        for profile in ("v2","share-v2"):
            try: (Path(os.environ["LOCALAPPDATA"])/"ClaudeNetworkMonitor"/profile/"protected-paths.json").unlink(missing_ok=True)
            except OSError: pass
        messagebox.showinfo(title,"已完成规则回退。")
    elif code==5: messagebox.showwarning(title,"Claude 仍在运行，未执行回退。")
    else: messagebox.showerror(title,"未确认回退成功，返回值 "+str(code))
    return code

if __name__=="__main__": sys.exit(run())
