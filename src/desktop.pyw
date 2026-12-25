"""Claude Desktop network guard v2. Idle until explicitly configured."""
import ctypes as c
import os,sys,time,threading,queue,ipaddress
from pathlib import Path
import tkinter as tk
from tkinter import ttk,messagebox,simpledialog
sys.dont_write_bytecode=True
if not getattr(sys,"frozen",False):
    sys.path.insert(0,str(Path(__file__).resolve().parent))
else:
    # Use the system DLL search path for external children (PowerShell, browser, core).
    c.windll.kernel32.SetDllDirectoryW(None)

if __name__=="__main__":
    args=sys.argv[1:]
    if args==["--loopback-fixture"]:
        time.sleep(15)
        sys.exit(0)
    if args and args[0]=="--policy":
        if len(args)!=4 or args[1] not in ("inspect","apply","rollback"): sys.exit(8)
        import policy
        sys.argv[1:]=args[1:]
        try: sys.exit(policy.main())
        except ValueError: sys.exit(6)
        except Exception: sys.exit(7)
    if args==["--rollback"]:
        import rollback
        sys.exit(rollback.run())
    if args==["--detect"]:
        import policy
        try: images=policy.images(policy.target())
        except Exception: sys.exit(4)
        sys.exit(0 if images else 4)
    if args==["--offline-check"]:
        import tempfile
        sandbox=tempfile.TemporaryDirectory(prefix="CNM-SelfCheck-")
        os.environ["LOCALAPPDATA"]=os.environ["APPDATA"]=sandbox.name
    elif args and args!=["--launch-claude"]:
        sys.exit(8)
import guard,policy,route,tray,dnscheck,selfcheck,checks,rtc,live,shield
import locations

GREEN,DARK,INK,MUTED,BASE,WHITE="#15584a","#123e37","#20362f","#526860","#f0f4f2","#ffffff"
COLORS={"ok":("#e4f5eb","#126344"),"idle":("#edf1f2","#53626b"),
        "info":("#e9f1fc","#2b5989"),"warn":("#fff1cf","#935408"),"bad":("#ffe3df","#af2f22")}
NAMES={"target":"保护进程","node":"指定线路","exit":"出口验证","rules":"系统强制规则",
       "bypass":"IPv4 / IPv6","gate":"断连保护","dns":"客户端 DNS","session":"客户端连接",
       "probe_dns":"线路 DNS","rtc":"WebRTC"}
TITLE="Claude 网络监测"

class App:
    def __init__(self,root,request_start=False):
        self.root=root
        root.withdraw()
        root.title(TITLE+"  ·  V2.9.0 便携版")
        root.iconbitmap(tray.ICON)
        root.configure(bg=BASE)
        self.tray=tray.Tray()
        self.q=queue.SimpleQueue()
        self.busy=self.sampling=self.closed=False
        self.pending_start=request_start
        self.question=None
        self.checking_start=False
        self.last_request=0
        self.next_check=0
        self.gate=None
        self.path=""
        self.images=()
        self.bound=guard.receipt()
        self.path_error=""
        self.scanned=False
        self.cfg=guard.settings()
        self.checkcode=3
        self.obs={}
        self.last_obs=None
        self.note="选好固定节点后可直接「一键全部检验」。规则回读可能请求管理员权限。不会自动保存或启动。"
        if not locations.load(): self.note="首次使用可先做「防护自测」。需要受控启动时，点「路径设置」核对自己的配置与内核。"
        self.checking_all=False
        self.snapshot=self.result_window=self.exit_row=self.local_test=None
        if request_start: self.note="已收到桌面启动请求，正在检查本机状态。核验通过并由你确认后才会打开 Claude。"
        self.probe="尚未验证"
        self.candidate=None
        self.draft=None
        self.probe_context=None
        self.terminal=""
        self.alerts=tk.BooleanVar(value=True)
        self.name=tk.StringVar(value=self.cfg.get("name",""))
        self.ip=tk.StringVar(value=self.cfg.get("ip",""))
        self.cells={}
        self.data={}
        self.dialog=None
        self.dns_window=None
        self.dns_result=None
        self.rtc_result=None
        self.live=live.Monitor(guard.log)
        self.live_window=None
        self.shield_test=None
        self.rtc_busy=False
        self.dns_busy=False
        self.version=""
        area=c.wintypes.RECT()
        tray.user.SystemParametersInfoW(48,0,c.byref(area),0)
        w,h=area.right-area.left or root.winfo_screenwidth(),area.bottom-area.top or root.winfo_screenheight()
        scale=min(max(1,root.winfo_fpixels("1i")/96),(h-65)/815,(w-24)/742)
        self.p=p=lambda x:max(1,round(scale*x))
        self.font=("Microsoft YaHei UI",-p(13))
        self.small=("Microsoft YaHei UI",-p(12))
        self.bold=("Microsoft YaHei UI",-p(13),"bold")
        self.large=("Microsoft YaHei UI",-p(20),"bold")
        root.option_add("*Font",self.font)
        root.option_add("*TCombobox*Listbox.font",self.font)
        self.build()
        root.update_idletasks()
        rw,rh=p(742),root.winfo_reqheight()
        root.geometry(f"{rw}x{rh}+{area.left+(w-rw)//2}+{area.top+max(6,(h-rh)//2-15)}")
        root.resizable(False,False)
        root.protocol("WM_DELETE_WINDOW",self.hide)
        root.bind("<Unmap>",self.minimize)
        root.bind("<F5>",lambda e:self.refresh())
        self.name.trace_add("write",self.edited)
        self.ip.trace_add("write",self.edited)
        self.refresh()

    def frame(self,h,bg=WHITE):
        x=tk.Frame(self.root,bg=bg,height=self.p(h))
        x.pack(fill="x")
        x.pack_propagate(False)
        return x

    def label(self,parent,text,x,y,width,fg=INK,font=None,bg=None):
        t=tk.Label(parent,text=text,anchor="w",font=font or self.font,bg=bg or parent["bg"],
                   fg=fg,bd=0,padx=0,pady=0)
        t.place(x=self.p(x),y=self.p(y),width=self.p(width))
        return t

    def button(self,parent,text,cmd,x,y,width,main=False):
        b=tk.Button(parent,text=text,command=cmd,relief="flat",bd=0,highlightthickness=0,
                    bg=GREEN if main else WHITE,fg=WHITE if main else GREEN,font=self.bold,
                    cursor="hand2",activebackground="#d6ede3",activeforeground=DARK,
                    disabledforeground="#a1b1aa")
        b.place(x=self.p(x),y=self.p(y),height=self.p(31),width=self.p(width))
        return b

    def build(self):
        p=self.p
        h=self.frame(76,DARK)
        self.label(h,"Claude 桌面端  /  网络监测",20,11,420,WHITE,self.large)
        self.label(h,"V2.9.0 便携版    ·    先检查，再确认启动    /    桌面端与内置 Code",21,47,460,"#b8ddcd",self.small)
        self.banner=self.label(h,"等待配置",482,13,240,"#ffdf9c",self.large)
        self.banner.config(anchor="e")
        self.clock=self.label(h,"正在读取本机…",460,47,262,"#b8ddcd",self.small)
        self.clock.config(anchor="e")
        top=self.frame(103,"#e2eee8")
        self.label(top,"固定节点",20,12,126,DARK,self.bold)
        self.paths=self.button(top,"路径设置",lambda:locations.configure(self,route.read_nodes),173,6,98,True)
        self.paths.place_configure(height=p(24))
        self.clear_node=self.button(top,"清空选择",lambda:self.name.set(""),282,6,92)
        self.clear_node.configure(font=self.small,bg=top["bg"])
        self.clear_node.place_configure(height=p(24))
        self.label(top,"允许的出口 IPv4",389,12,173,DARK,self.bold)
        self.nodes=ttk.Combobox(top,textvariable=self.name,state="readonly",height=12,font=self.font)
        self.nodes.place(x=p(20),y=p(36),width=p(355),height=p(31))
        self.entry=tk.Entry(top,textvariable=self.ip,font=self.font,relief="flat",fg=INK)
        self.entry.place(x=p(389),y=p(36),width=p(156),height=p(31))
        self.fill=self.button(top,"一键填入",self.fill_ip,554,36,82,True)
        self.save=self.button(top,"保存",self.store,644,36,78,True)
        self.tip=self.label(top,"试查只连接所选节点和 IP 查询服务，不会自动接受返回的 IP。",20,76,700,MUTED,self.small)
        for i,(k,name) in enumerate({**NAMES,"shield":"DNS / RTC 防护","live":"实时泄露监测"}.items()):
            row=self.frame(38,WHITE if i%2==0 else "#f8faf9")
            self.label(row,name,20,10,115,INK,self.bold)
            tag=self.label(row,"待确认",144,7,88,font=self.small)
            tag.place_configure(height=p(24))
            tag.configure(anchor="center")
            detail=self.label(row,"读取中…",252,10,472,MUTED)
            self.cells[k]=(tag,detail)
            for widget in [row]+row.winfo_children():
                widget.config(cursor="hand2")
                widget.bind("<Button-1>",lambda e,key=k:self.details(key))
            if k=="shield":
                detail.place_configure(width=p(360))
                self.shield_button=self.button(row,"防护自测",lambda:self.async_run("防护自测",shield.selftest),623,3,99)
                self.shield_button.config(bg="#dcefe7")
            if k=="live":
                detail.place_configure(width=p(360))
                self.live_button=self.button(row,"实时报告",self.live_report,623,3,99,True)
            if k=="rtc":
                detail.place_configure(width=p(360))
                self.rtc_button=self.button(row,"测 WebRTC",self.test_rtc,623,3,99,True)
                self.rtc_button.configure(font=self.small)
            if k=="probe_dns":
                detail.place_configure(width=p(360))
                self.dns_button=self.button(row,"检测 DNS",self.run_dns,623,3,99,True)
            if k=="exit":
                detail.place_configure(width=p(359))
                self.test=self.button(row,"试查出口",self.try_route,623,3,99)
                self.test.config(bg="#dcefe7")
            if k=="gate":
                detail.place_configure(width=p(363))
                self.selftest=self.button(row,"断连自测",self.self_test,623,3,99)
                self.selftest.config(bg="#dcefe7")
        a=self.frame(56,BASE)
        self.install=self.button(a,"开启断连保护",lambda:self.change("install"),20,13,124,True)
        self.launch=self.button(a,"检查并启动",self.request_start,152,13,144,True)
        self.stop=self.button(a,"紧急断开",self.disconnect,304,13,94)
        self.back=self.button(a,"回退规则",lambda:self.change("back"),406,13,94)
        self.inspect=self.button(a,"核验规则",self.read_rules,508,13,94)
        self.button(a,"验收与日志",self.audit,610,13,112)
        b=self.frame(49,WHITE)
        self.message=self.label(b,self.note,20,5,702,MUTED,self.small)
        self.message.config(wraplength=p(695),justify="left")
        self.message.place_configure(height=p(39))
        bot=self.frame(51,BASE)
        self.full=self.button(bot,"一键全部检验",self.check_all,20,10,120,True)
        self.results=self.button(bot,"查看报告",self.show_results,148,10,92)
        self.button(bot,"刷新本机",self.refresh,248,10,92)
        tk.Checkbutton(bot,text="异常提醒",variable=self.alerts,font=self.small,bg=BASE,fg=MUTED,
                       activebackground=BASE,bd=0).place(x=p(359),y=p(15))
        self.button(bot,"收起到托盘",self.hide,533,10,108)
        self.button(bot,"退出",self.quit,651,10,71)

    def live_report(self):
        if self.live_window and self.live_window.winfo_exists():
            self.live_window.lift()
            return
        p=self.p
        win=self.live_window=tk.Toplevel(self.root)
        win.title("Claude · 实时监测报告")
        win.configure(bg=BASE)
        win.transient(self.root)
        win.geometry(f"{p(700)}x{p(585)}+{self.root.winfo_rootx()+p(16)}+{self.root.winfo_rooty()+p(16)}")
        win.minsize(p(520),p(380))
        head=tk.Frame(win,bg=DARK)
        head.pack(fill="x")
        tk.Label(head,text="实时泄露监测",bg=DARK,fg=WHITE,font=self.large).pack(side="left",padx=p(16),pady=p(12))
        badge=tk.Label(head,font=self.bold,bg=DARK,fg="#ffdf9c")
        badge.pack(side="right",padx=p(16))
        bot=tk.Frame(win,bg=BASE)
        bot.pack(side="bottom",fill="x",padx=p(14),pady=p(10))
        pane=tk.Frame(win,bg=WHITE)
        pane.pack(fill="both",expand=True,padx=p(14),pady=(p(12),0))
        scroll=ttk.Scrollbar(pane)
        scroll.pack(side="right",fill="y")
        box=tk.Text(pane,wrap="char",bd=0,font=self.small,fg=INK,padx=p(12),pady=p(10),
                    spacing3=p(4),yscrollcommand=scroll.set,bg=WHITE)
        box.pack(fill="both",expand=True)
        scroll.config(command=box.yview)
        box.tag_configure("h",font=self.bold,foreground=GREEN)
        box.tag_configure("risk",foreground=COLORS["bad"][1])
        box.tag_configure("info",foreground=COLORS["info"][1])
        last=None
        def refill():
            nonlocal last
            if not win.winfo_exists(): return
            new=self.live.report()
            if new!=last:
                last=new
                pos=box.yview()[0]
                level,title,detail=self.live.summary()
                badge.config(text=title,fg="#b2f4d0" if level=="info" else "#ffdf9c")
                box.config(state="normal")
                box.delete("1.0","end")
                for line in new.splitlines()[1:]:
                    tag="h" if line.startswith(("本次打开","时间线","如何判断","专用入口 ·")) else ""
                    if line.startswith("Windows") or "    系统阻断    " in line: tag="info"
                    if any(k in line for k in ("    非回环已连接    ","    通道锁定    ","    系统允许    ")): tag="risk"
                    box.insert("end",line+"\n",tag)
                box.config(state="disabled")
                box.yview_moveto(pos)
            win.after(750,refill)
        def export():
            try:
                guard.ROOT.mkdir(parents=True,exist_ok=True)
                path=guard.ROOT/("实时监测-"+time.strftime("%Y%m%d-%H%M%S")+"-"+str(time.time_ns()%1000000)+".txt")
                with path.open("x",encoding="utf-8-sig") as f: f.write(self.live.report())
            except OSError:
                messagebox.showerror("未导出","无法写入本机监测目录。",parent=win)
                return
            messagebox.showinfo("已导出",str(path)+"\n仅含实时监测摘要和时间线，包含进程号与端口。",parent=win)
        tk.Label(bot,text="自动刷新   ·   仅本机观察   ·   不探测公网 STUN",bg=BASE,fg=MUTED,font=self.small).pack(side="left")
        for label,cmd,bg,fg in [("关闭",win.destroy,WHITE,GREEN),("导出报告",export,GREEN,WHITE)]:
            tk.Button(bot,text=label,command=cmd,bg=bg,fg=fg,font=self.bold,relief="flat",bd=0,
                      padx=p(16),pady=p(6),cursor="hand2").pack(side="right",padx=p(4))
        win.bind("<Escape>",lambda e:win.destroy())
        refill()

    def details(self,key):
        if key=="shield":
            messagebox.showinfo("DNS 与 WebRTC 防护",
                self.data[key][2]+"\n\n增强模式仅作用于 Claude 专用入口。核对进程路径、目标、首次 TLS 握手域名及协议声明。无法确认来源时拒绝该连接。\n\n"
                "标准启动额外请求限制 WebRTC 直连。客户端可能忽略参数。Windows 系统代查、HTTPS 加密内容与应用内部候选仍不能完全核实。\n\n"
                "可在启动确认框勾选「仅本次用 V2.7 入口」。不改系统 DNS、审计或其他软件的网络设置。",parent=self.root)
            return
        if key=="live": return self.live_report()
        if key=="probe_dns": return self.dns_history()
        if key=="rtc":
            r=self.rtc_result
            msg=(r["time"]+"  ·  "+r["tag"]+"\n\n"+r["detail"]) if r else "点「测 WebRTC」或「一键全部检验」开始。\n使用临时 Edge 或 Chrome 采集候选地址，仅向本机回环发送 STUN。不会打开 Claude 或更改审计设置。"
            messagebox.showinfo("WebRTC · 本机检测",msg,parent=self.root)
            return
        info={
          "target":"已识别的程序路径\n"+"\n".join(self.images)+"\n\n优先读取 Windows 应用清单，其次核验常见目录中的传统桌面版和内置 Code 签名。运行时遇到陌生路径仍会锁定。独立 CLI、浏览器、WSL 和其他辅助进程不在范围内。新版本出现时需重新确认规则。",
          "node":"只列出本机 FlClash 配置里受支持的固定 IP 节点。独立 mihomo 使用单条 MATCH 规则。原 FlClash 的分组和配置不变。",
          "exit":"「一键填入」会查询当前节点的公网 IPv4 并填入空白输入框。已有内容时请先手动清空。「试查出口」只查询或比对。核对后点击「保存」才会记录允许值。查询服务看到的 IP 可能与目标站点不同。",
          "rules":"每个已确认程序路径有 4 条持久阻断规则，只保留 127.0.0.1:18672 TCP。规则不会随小工具退出而删除。核验需管理员权限。",
          "bypass":"观察客户端 TCP 活动和规则状态。快照可能漏掉短连接、UDP 和代理外的辅助进程。要验证无旁路需要实测和抓包。",
          "gate":"开启后，系统持久规则限制当前路径的 Claude.exe。受控启动才会打开专用通道。专用代理或启动时在运行的 FlClash 进程退出、默认路由变化、网卡地址增删、出口不符和复验超时都会关闭通道。\n\n网络恢复不会自动重连。请完全退出 Claude 后点击「复验并启动」。紧急断开和退出工具均保留规则。自测仅使用本机回环，不验证系统规则。",
          "dns":"标准启动请求桌面端禁用 DNS 预取。兼容模式和内置 Code 不保证采用这些参数。系统 DNS 服务代查不能仅凭进程规则排除。仅观察已开启的 Windows DNS 客户端日志，需抓包确认。",
          "session":"仅允许部分 Claude 与 Anthropic 域名的 HTTPS CONNECT。入口收到连接不代表账号可用。工具不会发起登录、对话或自动访问 Claude。"}
        messagebox.showinfo(NAMES[key],self.data.get(key,("","","等待采样"))[2]+"\n\n"+info[key],parent=self.root)

    def edited(self,*args):
        if self.snapshot: self.say("输入已变化，请重新检验。")
        self.clear_results()
        self.exit_row=None
        if self.draft:
            node,ip,_=self.draft
            self.draft=None
            if self.name.get()!=node and self.ip.get()==ip:
                self.ip.set("")
                self.say("已切换节点，原节点的临时 IP 已清空，请重新点「一键填入」。")
        self.probe="尚未验证"
        self.candidate=None
        self.dns_result=None
        self.render()

    def fill_ip(self):
        if self.busy or self.pending_start or self.ip.get() or not self.name.get(): return
        if self.gate and not self.gate.stop.is_set(): return
        item=self.candidate
        if item and self.name.get()==item[0] and time.monotonic()-item[2]<120:
            if self.apply_candidate(item): return
        self.try_route(fill=True)

    def apply_candidate(self,item):
        name,ip,stamp,digest=item
        if self.ip.get() or self.name.get()!=name or time.monotonic()-stamp>=120: return False
        try:
            if route.fingerprint(route.nodes()[name])!=digest: return False
            ip=guard.valid_ip(ip)
        except (OSError,KeyError,RuntimeError,ValueError): return False
        self.ip.set(ip)
        self.draft=(name,ip,digest)
        self.probe="已填入候选 IP，尚未保存"
        self.exit_row=("info","已填入",self.probe)
        self.say("请核对上方节点和 IP，再点击「保存」。没有自动授权或启动 Claude。")
        self.render()
        return True

    def test_rtc(self):
        if self.busy or self.pending_start or self.question: return
        self.clear_results()
        self.rtc_result=None
        self.rtc_busy=True
        self.async_run("WebRTC 本机检测",rtc.standalone)

    def run_dns(self):
        if self.busy: return
        name,ip=self.name.get(),self.ip.get().strip()
        if ip:
            try: guard.valid_ip(ip)
            except RuntimeError as error:
                self.say(str(error),True)
                return
        self.clear_results()
        self.dns_result=None
        self.dns_busy=True
        self.async_run("独立 DNS 检测",lambda:dnscheck.run(name,ip))

    def dns_history(self):
        if self.dns_window and self.dns_window.winfo_exists(): self.dns_window.destroy()
        records=[x["detail"] for x in reversed(guard.records()) if x.get("event")==dnscheck.EVENT and isinstance(x.get("detail"),dict)]
        if self.dns_result and self.dns_result not in records: records.insert(0,self.dns_result)
        if not records:
            messagebox.showinfo("线路 DNS","点击「检测 DNS」查看解析器与出口。\n\n未选节点时使用当前系统 HTTP 代理，选择节点后仅测该固定节点。测试使用 bash.ws，不调用 Claude。",parent=self.root)
            return
        win=self.dns_window=tk.Toplevel(self.root)
        win.title("线路 DNS  ·  检测历史")
        win.configure(bg=BASE)
        win.transient(self.root)
        win.resizable(False,False)
        p=self.p
        win.geometry(f"{p(686)}x{p(579)}+{self.root.winfo_rootx()+p(15)}+{self.root.winfo_rooty()+p(15)}")
        heading=self.label(win,"线路 DNS",18,13,650,DARK,self.large)
        picker=ttk.Combobox(win,state="readonly",height=9,font=self.font,
                 values=[x["time"][:19].replace("T"," ")+"    "+x["tag"]+"    "+x["scope"] for x in records])
        picker.place(x=p(18),y=p(55),width=p(650),height=p(32))
        pane=tk.Frame(win,bg=WHITE)
        pane.place(x=p(18),y=p(99),width=p(650),height=p(418))
        scroll=ttk.Scrollbar(pane)
        scroll.pack(side="right",fill="y")
        text=tk.Text(pane,font=self.font,wrap="word",yscrollcommand=scroll.set,bd=0,
                     padx=p(14),pady=p(12),spacing3=p(4),fg=INK,bg=WHITE)
        text.pack(fill="both",expand=True)
        scroll.config(command=text.yview)
        text.tag_configure("alert",foreground="#963d16",font=self.bold)
        text.tag_configure("title",foreground=GREEN,font=self.bold)
        def fill(event=None):
            item=records[picker.current()]
            heading.config(text="线路 DNS   /   "+item["tag"],fg=COLORS[item["level"]][1])
            text.config(state="normal")
            text.delete("1.0","end")
            for line in dnscheck.lines(item).splitlines():
                style="alert" if line.startswith("提醒") else "title" if line.startswith(("结论","测试服务","本机活动")) else ""
                text.insert("end",line+"\n",style)
            text.config(state="disabled")
            text.yview_moveto(0)
        picker.bind("<<ComboboxSelected>>",fill)
        picker.current(0)
        fill()
        self.label(win,"全部检验的 DNS 明细仅在本次会话中显示。分享前请隐藏 IP。",18,537,545,MUTED,self.small)
        self.button(win,"关闭",win.destroy,574,531,94,True)
        win.bind("<Escape>",lambda e:win.destroy())

    def say(self,text,bad=False):
        self.note=text
        self.message.config(text=text,fg="#a43727" if bad else MUTED)
        if bad and self.alerts.get() and self.root.state()=="withdrawn": self.tray.alert(text)

    def async_run(self,name,func):
        if self.busy: return
        if name in ("开启断连保护","回退规则","受控启动"): self.clear_results()
        if name=="受控启动":
            self.exit_row=None
            self.probe="正在重新核验"
        self.busy=True
        self.say(name+"  ·  进行中，请稍候")
        self.render()
        def run():
            try: self.q.put(("done",name,func()))
            except Exception as exc:
                msg=str(exc) if isinstance(exc,RuntimeError) else ("操作失败，未确认放行。请检查节点、权限和网络。"+type(exc).__name__)
                try: guard.log(name+"未完成",msg)
                except OSError: pass
                self.q.put(("error",name,msg))
        threading.Thread(target=run,daemon=True).start()

    def refresh(self):
        if self.sampling: return
        self.sampling=True
        self.next_check=time.time()+6
        def scan():
            path=""
            paths=()
            error=""
            try:
                path=policy.target()
                paths=policy.images(path)
            except Exception as e:
                error=str(e) if isinstance(e,RuntimeError) else "程序路径或签名读取失败，暂停受控启动"
            try: status=policy.verify(path,False,paths) if paths else 3
            except Exception: status=3
            try: names=list(route.nodes())
            except Exception: names=[]
            try: observed=guard.observe()
            except Exception: observed={}
            self.q.put(("scan",path,(status,names,observed,paths,error)))
        threading.Thread(target=scan,daemon=True).start()

    def store(self):
        try:
            data=guard.saved_config(self.name.get(),self.ip.get(),self.path)
            if self.draft and self.draft!=(data["name"],data["ip"],data["digest"]):
                raise RuntimeError("节点参数已变化，未保存。请清空 IPv4 后重新填入。")
            guard.save(data)
            self.clear_results()
            self.exit_row=None
            self.draft=None
            self.cfg=data
            self.probe="已保存允许值，启动前将再次核验"
            guard.log("保存配置",dict(name=data["name"],ip=data["ip"],exe=data["exe"]))
            self.say("已保存。请完全退出 Claude，点击「开启断连保护」或「核验规则」。")
            self.render()
        except Exception as e: self.say(str(e) if isinstance(e,RuntimeError) else "无法保存，请检查节点配置。",True)

    def try_route(self,fill=False):
        if self.busy or self.pending_start or (fill and self.ip.get()): return
        try: node,ip=guard.selected(self.name.get(),self.ip.get(),True)
        except Exception as e:
            self.say(str(e) if isinstance(e,RuntimeError) else "节点不可用",True)
            return
        self.clear_results()
        self.exit_row=None
        self.candidate=None
        self.probe_context=(self.name.get(),ip,route.fingerprint(node),fill)
        self.probe="正在经所选节点查询 IPv4…"
        label="一键填入" if fill else "试查出口"
        self.async_run(label,lambda:guard.test(node,ip,lambda s:self.q.put(("progress",label,s))))

    def read_rules(self):
        self.clear_results()
        def verify_all():
            path=policy.target()
            paths=policy.images(path)
            return policy.verify(path,True,paths),paths
        self.async_run("规则核验",verify_all)

    def self_test(self):
        self.clear_results()
        self.local_test=None
        def local():
            cases=selfcheck.run()
            guard.log("断连自测通过（本机回环）",cases)
            return cases
        self.async_run("断连自测",local)

    def clear_results(self):
        self.snapshot=None
        if self.result_window and self.result_window.winfo_exists(): self.result_window.destroy()
        self.result_window=None

    def check_all(self):
        if self.busy or self.pending_start or self.question: return
        name,ip=self.name.get(),self.ip.get().strip()
        digest=self.draft[2] if self.draft else self.cfg.get("digest") if self.cfg.get("name")==name else None
        self.clear_results()
        self.candidate=self.dns_result=self.exit_row=self.local_test=None
        self.probe="等待本轮检验"
        self.rtc_result=None
        self.checking_all=True
        def progress(msg): self.q.put(("step","一键全部检验",msg))
        self.async_run("一键全部检验",lambda:checks.run(name,ip,digest,progress))

    def finish_all(self,r):
        if (r["name"],r["ip"])!=(self.name.get(),self.ip.get().strip()):
            self.probe="输入已变化，请重新检验"
            self.say(self.probe,True)
            return
        if self.path and (r["path"]!=self.path or self.images!=r["images"]):
            r["rows"]["rules"]=("warn","路径变化","请重新核验当前客户端路径")
            self.checkcode=3
        else:
            self.path=r["path"]
            self.images=r["images"]
            self.checkcode=r["code"] if r["code"] in (0,1,2) else 3
        self.obs=r["obs"]
        self.snapshot=r
        self.rtc_result=r.get("rtc")
        self.dns_result=r["dns"]
        self.candidate=r["candidate"]
        level,title,detail=r["rows"]["exit"]
        self.exit_row=(level,title,r["time"]+" · "+detail)
        self.probe=self.exit_row[2]
        self.local_test=r["rows"]["gate"]
        r["saved"]=self.ready() and r["rows"]["node"][0]=="ok"
        summary=checks.summary(r)
        self.say(summary+"。点击「查看报告」了解原因。",any(x[0]=="bad" for x in r["rows"].values()))
        try: guard.log("一键全部检验",{k:v[1] for k,v in r["rows"].items()})
        except OSError: pass
        if self.root.state()=="normal": self.show_results()

    def show_results(self):
        r=self.snapshot
        if not r: return
        if self.result_window and self.result_window.winfo_exists():
            self.result_window.lift()
            return
        win=self.result_window=tk.Toplevel(self.root,bg=BASE)
        win.title("全部检验  ·  "+r["time"]+"  快照")
        win.transient(self.root)
        p=self.p
        win.geometry(f"{p(684)}x{p(556)}+{self.root.winfo_rootx()+p(24)}+{self.root.winfo_rooty()+p(24)}")
        win.resizable(False,False)
        self.label(win,checks.summary(r),18,13,650,DARK,self.bold)
        saved="已保存" if r["saved"] else "未保存或与配置不符"
        self.label(win,"本次输入"+saved+"。检验不会更改规则、放行或启动 Claude。",18,42,649,MUTED,self.small)
        pane=tk.Frame(win,bg=WHITE)
        pane.place(x=p(18),y=p(72),width=p(648),height=p(418))
        scroll=ttk.Scrollbar(pane)
        scroll.pack(side="right",fill="y")
        box=tk.Text(pane,font=self.font,wrap="char",yscrollcommand=scroll.set,bd=0,
                    padx=p(12),pady=p(9),spacing3=p(4),fg=INK,bg=WHITE)
        box.pack(fill="both",expand=True)
        scroll.config(command=box.yview)
        for key,(_,fg) in COLORS.items(): box.tag_configure(key,foreground=fg,font=self.bold)
        for key,label in NAMES.items():
            level,status,detail=r["rows"][key]
            box.insert("end",label+"   ·   "+status+"\n",level)
            box.insert("end",detail+"\n\n")
        box.insert("end","仍需单独验收\n","warn")
        box.insert("end","回环自测通过不代表系统保护生效。实际断网、切网、重启及客户端 DNS 与旁路需另行实测，本轮未执行。\n")
        if r["dns"]: box.insert("end","\n"+dnscheck.lines(r["dns"]))
        box.config(state="disabled")
        self.label(win,"报告仅代表本次检验，未替代启动检查或人工验收。",18,511,520,MUTED,self.small)
        self.button(win,"关闭",win.destroy,572,505,94,True)
        win.bind("<Escape>",lambda e:win.destroy())

    def request_start(self):
        self.show()
        if getattr(self,"path_dialog",None) and self.path_dialog.winfo_exists():
            self.path_dialog.lift()
            return
        if self.question:
            self.question["win"].lift()
            return
        if self.busy or self.pending_start or time.monotonic()-self.last_request<1: return
        if self.gate and not self.gate.stop.is_set():
            self.say("已有受控通道，未重复启动 Claude。")
            return
        self.last_request=time.monotonic()
        self.pending_start=True
        self.say("正在检查本机状态。检查通过后将再次询问是否启动 Claude。")
        self.refresh()
        self.render()

    def prepare_start(self):
        self.pending_start=False
        if self.busy or self.closed: return
        if not self.cfg:
            self.say("未启动 Claude。请先选择固定节点、填写允许的 IPv4 并保存，再开启断连保护。",True)
        elif self.needs_update() and self.inputs_saved():
            self.say("程序版本或路径已变化，请点击「更新保护规则」。本次未启动。",True)
        elif not self.ready():
            self.say("未启动 Claude。节点、出口或程序路径与已保存的配置不一致，请核对。",True)
        elif not self.obs:
            self.say("无法读取客户端状态，未启动 Claude。请重新检查。",True)
        elif self.obs.get("pids"):
            self.say("Claude 已在运行，未重复启动。如需重新检查，请先完全退出客户端。",True)
        elif self.checkcode in (1,2):
            self.say("未启动 Claude。请先确认当前版本的断连保护规则完整有效。",True)
        else:
            data=self.cfg.copy()
            self.checking_start=True
            self.async_run("受控启动",lambda:guard.launch(data,self.wait_for_confirmation,monitor=self.live))

    def wait_for_confirmation(self,data,gate,deadline):
        # Worker never calls Tk and cannot proceed on timeout or window dismissal.
        result=queue.Queue(maxsize=1)
        self.q.put(("confirm","受控启动",(data,gate,deadline,result)))
        try: return result.get(timeout=max(0,deadline-time.monotonic()))
        except queue.Empty: return False

    def confirm_start(self,data,gate,deadline,result):
        if self.closed or not self.checking_start or gate.stop.is_set() or time.monotonic()>=deadline:
            result.put_nowait(False)
            return
        self.show()
        p=self.p
        win=tk.Toplevel(self.root)
        self.question=dict(win=win,gate=gate,deadline=deadline,result=result)
        win.title("启动前确认")
        win.configure(bg=WHITE)
        win.transient(self.root)
        win.resizable(False,False)
        win.geometry(f"{p(514)}x{p(416)}+{self.root.winfo_rootx()+p(99)}+{self.root.winfo_rooty()+p(80)}")
        self.label(win,"节点与规则已初验",22,18,455,GREEN,self.bold)
        self.label(win,"现在启动 Claude 吗？",22,48,466,DARK,self.large)
        self.label(win,"固定节点",22,98,95,MUTED)
        self.label(win,data["name"],124,88,359,INK,self.bold).configure(wraplength=p(350),justify="left")
        self.label(win,"代理出口",22,140,95,MUTED)
        self.label(win,gate.t.last_ip+"   ·   与允许的 IPv4 一致",124,140,363,INK,self.bold)
        self.label(win,"断连保护",22,173,95,MUTED)
        self.label(win,f"{4*len(gate.images)} 条规则已回读，网络变化监听已就绪",124,173,370,INK,self.bold)
        opt=self.question["compat"]=tk.BooleanVar(master=win,value=False)
        line=tk.Frame(win,bg=BASE)
        line.place(x=p(22),y=p(205),width=p(468),height=p(79))
        tk.Checkbutton(line,text="仅本次兼容启动",variable=opt,font=self.bold,fg=DARK,
                       bg=BASE,activebackground=BASE,bd=0,cursor="hand2").place(x=p(8),y=p(5))
        basic=self.question["basic"]=tk.BooleanVar(master=win,value=False)
        tk.Checkbutton(line,text="仅本次用 V2.7 入口",variable=basic,font=self.bold,fg=DARK,
                       bg=BASE,activebackground=BASE,bd=0,cursor="hand2").place(x=p(224),y=p(5))
        self.label(line,"默认增强 DNS 和 WebRTC 防护。V2.7 入口跳过新增校验。",12,35,441,MUTED,self.small)
        self.label(line,"兼容启动只传代理参数。两项均保留断连保护和出口复验。",12,54,441,"#935408",self.small)
        self.label(win,"复验后由 Windows 打开 Claude，客户端可能使用已有登录状态。",22,297,475,MUTED,self.small)
        self.question["timer"]=self.label(win,"",22,325,470,MUTED,self.small)
        cancel=self.button(win,"取消",lambda:self.decide(False),233,363,102)
        cancel.config(bg=BASE)
        self.button(win,"启动 Claude",lambda:self.decide(True),345,363,145,True)
        win.protocol("WM_DELETE_WINDOW",lambda:self.decide(False))
        win.bind("<Escape>",lambda e:self.decide(False))
        win.bind("<Return>",lambda e:self.decide(False))
        win.grab_set()
        win.lift()
        cancel.focus_set()
        self.say("初步检查通过。等待你确认，取消或关闭对话框均不会启动 Claude。")
        self.checkcode=0
        self.probe="本次出口 "+gate.t.last_ip+" 与允许值一致"
        self.render()

    def decide(self,yes):
        q=self.question
        if not q: return
        self.question=None
        g=q["gate"]
        accepted=(yes is True and not g.stop.is_set() and not g.events.changed and
                  g.t.alive() and time.monotonic()<q["deadline"] and self.ready())
        if accepted: g.enhanced=not q["basic"].get()
        answer=guard.COMPAT_ONCE if accepted and q["compat"].get() else bool(accepted)
        q["win"].grab_release()
        q["win"].destroy()
        q["result"].put_nowait(answer)
        self.say("已确认，正在复验，失败时不启动。" if accepted else "已取消本次启动，正在关闭临时通道。")

    def change(self,action):
        data=self.cfg.copy()
        if action=="back":
            title="回退规则"
            text="将删除本工具为桌面端和内置 Code 部署的全部规则，所有 V2 版本共用这些规则。之后客户端可能直连。请先退出相关程序。"
            job=guard.rollback
        else:
            if not self.inputs_saved() or not self.images or self.obs.get("pids"): return
            paths=self.images
            title="更新保护规则" if self.needs_update() else "开启断连保护"
            text=policy.summary(paths)+"\n\n"+"\n".join(paths)
            text+=f"\n\n节点　{data['name']}\n出口　{data['ip']}\n\n"
            text+=f"将请求管理员权限，在同一事务中更新并检查 {4*len(paths)} 条持久规则。仅保留本机专用 TCP 入口。"
            if len(paths)>1: text+="内置 Code 若不使用该代理，可能无法联网。"
            else: text+="本次仅覆盖桌面端。之后出现的 Code 新路径不会自动受保护。"
            text+="本次不启动 Claude。退出工具后规则仍保留，需要取消请用「回退规则」。"
            job=lambda:guard.deploy(data,paths)
        if messagebox.askokcancel(title,text,parent=self.root,default="cancel"):
            self.async_run("开启断连保护" if action!="back" else title,job)

    def inputs_saved(self):
        return bool(self.cfg and self.ip.get()==self.cfg.get("ip") and self.name.get()==self.cfg.get("name") and
                    self.name.get() in self.choices)

    def needs_update(self):
        return bool(self.images and (self.checkcode==2 or
                    (self.cfg and self.path!=self.cfg.get("exe")) or
                    (self.bound and self.images!=self.bound)))

    def ready(self):
        return bool(self.inputs_saved() and self.path and self.images and not self.needs_update())

    def disconnect(self):
        if self.gate and not self.gate.stop.is_set():
            self.gate.close("已紧急断开")
            self.render()
        elif not self.busy:
            self.say("当前没有打开的受控通道。未部署规则时，普通启动不受限制。")

    def report_error(self,e):
        self.say(e,True)
        self.render()

    def receive(self,kind,name,value):
        if kind=="step":
            self.say(value)
            return
        if kind=="progress":
            self.probe=value
            self.say(value)
            self.render()
            return
        if kind=="confirm":
            self.confirm_start(*value)
            return
        if kind=="scan":
            self.sampling=False
            code,names,obs,paths,error=value
            if name!=self.path or paths!=self.images or code!=3: self.checkcode=code
            self.images=paths
            self.live.track(paths)
            self.live.dns_sample(obs or {},paths)
            self.path_error=error
            self.path=name
            self.choices=names
            self.nodes.config(values=names)
            self.clock.config(text="本机采样  "+time.strftime("%H:%M:%S"))
            self.obs=obs
            self.scanned=True
            if self.last_obs!=obs:
                if obs and (obs["pids"] or self.last_obs and self.last_obs.get("pids")):
                    guard.log("进程采样",{k:obs[k] for k in ("pids","tcp","other","dns","queries")})
                self.last_obs=obs
            if self.gate and not self.gate.stop.is_set():
                reason=""
                if self.images!=self.gate.images or code in (1,2): reason="保护路径或规则变化，请更新保护规则"
                elif not obs: reason="进程观察不可用"
                elif obs.get("dns_sends") and self.gate.enhanced: reason="观察到关联的 DNS 发送事件，复查解析路径"
                elif obs["queries"] or obs["other"]: reason="发现 DNS 请求或非入口 TCP 活动，需复查"
                elif policy.path_issue(self.gate.images,obs): reason=policy.path_issue(self.gate.images,obs)
                elif not obs["pids"] and time.monotonic()-self.gate.started_at>15: reason="未观察到受控客户端"
                if reason: self.gate.close(reason)
            if self.pending_start: self.prepare_start()
        else:
            self.busy=False
            self.rtc_busy=False
            self.dns_busy=False
            self.checking_all=False
            if name=="受控启动":
                self.checking_start=False
                if self.question: self.decide(False)
            if kind=="error":
                if name=="一键全部检验": self.probe="检验中断，请重试"
                if name=="受控启动": self.probe="启动检查未通过，未放行"
                if name=="防护自测": self.shield_test=False
                if name=="断连自测": self.local_test=("bad","自测失败",value)
                if name in ("试查出口","一键填入"):
                    self.probe_context=None
                    self.probe="查询失败，输入框未更改"
                    self.exit_row=("bad","出口不符" if "不同" in value else "未完成",value)
                if name in ("开启断连保护","规则核验","回退规则","受控启动"): self.checkcode=3
                self.say(value,True)
            elif name=="一键全部检验":
                self.finish_all(value)
            elif name=="防护自测":
                self.shield_test=True
                self.say(f"防护自测 {len(value)}/{len(value)} 通过 · 仅本机模拟，未验证真实外连。")
                if self.root.state()=="normal":
                    messagebox.showinfo("防护自测 · 仅本机模拟","\n".join("通过    "+x for x in value)+"\n\n未启动 Claude，未请求公网 DNS 或 STUN。未验证真实外连。",parent=self.root)
            elif name=="断连自测":
                self.local_test=("ok","自测通过","本机回环 5/5")
                self.say(f"本地自测 {len(value)}/{len(value)} 通过。只验证回环通道，未启用或改变系统规则。")
                if self.root.state()=="normal":
                    messagebox.showinfo("断连自测 · 本地回环","\n".join("通过    "+x for x in value)+"\n\n未访问外网、未启动 Claude。实际系统拦截需单独验证。",parent=self.root)
            elif name=="WebRTC 本机检测":
                self.rtc_result=value
                self.say("WebRTC · "+value["tag"]+"。仅本机样本，未测公网映射或 Claude 内部候选。",value["level"]=="warn")
                try: guard.log("WebRTC 本机检测",value["tag"])
                except OSError: pass
                if self.root.state()=="normal": self.details("rtc")
            elif name=="独立 DNS 检测":
                self.dns_result=value
                self.say("线路 DNS · "+value["tag"]+"   "+(value["issues"][0] if value["issues"] else "点击「线路 DNS」查看历史和检测依据。"),value["level"] in ("warn","bad"))
                if self.root.state()=="normal": self.dns_history()
            elif name in ("试查出口","一键填入"):
                node,ip,digest,fill=self.probe_context
                self.probe_context=None
                if node!=self.name.get() or self.ip.get().strip()!=ip:
                    self.probe="输入已变化，未采用本次结果"
                    self.say(self.probe,True)
                elif ip:
                    self.probe=value
                    self.exit_row=("ok","出口一致",time.strftime("%H:%M:%S")+" · "+value)
                    self.say(value)
                else:
                    item=(node,value,time.monotonic(),digest)
                    if fill:
                        if not self.apply_candidate(item):
                            self.probe="未填入，请重新核对节点及 IP"
                            self.say(self.probe,True)
                    else:
                        self.candidate=item
                        self.probe="候选 IP  "+value+"  ·  点上方「一键填入」"
                        self.say(self.probe)
            elif name=="规则核验":
                code,paths=value
                self.checkcode=code if self.images==paths and code in (0,1,2) else 3
                self.say("保护范围内规则回读匹配" if self.checkcode==0 else "规则不完整、已变更或无法读取。",self.checkcode!=0)
            elif name=="回退规则":
                self.terminal=""
                self.gate=None
                self.bound=()
                self.checkcode=1
                self.say("已回退本工具规则。Claude 将按系统设置联网。")
            elif name=="开启断连保护":
                self.cfg,self.bound=value
                self.checkcode=0 if self.images==self.bound else 3
                self.say(f"{4*len(self.bound)} 条规则已回读。启动前仍需复验和确认。")
            elif name=="受控启动":
                self.exit_row=None
                if value is None:
                    self.probe="本次授权已结束"
                    self.say("本次启动已取消或失效，Claude 未启动。需要时请重新检查。")
                else:
                    self.gate=value
                    if value.enhanced: self.shield_test=True
                    self.exit_row=("info","上次一致",value.t.last_ip+" · 启动前出口与允许值一致")
                    self.terminal=""
                    self.checkcode=0
                    self.say("Windows 已返回进程，等待专用入口连接。进程退出时将自动关闭通道。")
            self.next_check=0
        self.render()

    def render(self):
        if not hasattr(self,"choices"): self.choices=[]
        g=self.gate
        active=bool(g and not g.stop.is_set())
        running=bool(self.obs.get("pids"))
        ready=self.ready()
        deployed=self.checkcode==0 and not self.needs_update()
        a=self.obs
        state="保护运行中" if active else ("通道已锁定" if self.terminal else ("正在核对" if self.busy else ("已启用 · 待启动" if deployed else ("等待配置" if not ready else "保护未核验"))))
        if active and not g.count: state="等待连接"
        if not active and self.terminal and g and g.exit_code is not None:
            state="启动后退出" if g.exit_seconds<15 else "通道已关闭"
        previous=bool(self.bound and self.images==self.bound and self.checkcode==3)
        if previous and ready and not active and not self.terminal and not self.busy: state="待启动复验"
        if not active and not self.terminal and not self.busy and not ready and self.name.get():
            state="配置未保存" if self.ip.get() else "待填写出口"
        if not active and not self.busy and self.needs_update(): state="需更新保护"
        if self.checking_all and not active and not self.terminal: state="正在检验"
        if self.pending_start or self.checking_start:
            state="等待确认" if self.question else "启动检查中"
        self.banner.config(text=state,fg="#b2f4d0" if active else "#ffdf9c")
        self.tray.update(TITLE+" · "+state)
        tip="核对后点「保存」。如要重新填入，请先手动清空 IPv4。" if self.ip.get() else "「一键填入」查询并填写出口 IP，不会自动保存。"
        self.tip.config(text=f"可选节点 {len(self.choices)} 个   ·   {tip} DNS 测试使用 bash.ws。")
        if not self.choices:
            self.tip.config(text="点击「路径设置」选择自己的 FlClash 配置和 mihomo 内核。支持部分固定 IPv4 节点。")
        d=self.data
        status="未运行" if a else "采样中"
        if running:
            seen={str(p).casefold() for p in a.get("paths",[])}
            status="Code 运行中" if any(p.casefold() in seen for p in self.images[1:]) else "运行中"
        d["target"]=("info",status,policy.summary(self.images)) if self.images else ("warn","未确认",self.path_error or "正在确认程序路径与签名")
        d["node"]=("ok","已保存",self.name.get()) if self.inputs_saved() else ("idle","待配置","只接受具体节点，排除自动组与回退组")
        recent=self.snapshot["rows"] if self.snapshot else {}
        if recent and recent["node"][0]=="bad": d["node"]=recent["node"]
        elif self.name.get() and self.name.get() not in self.choices: d["node"]=("warn","待核对","请确认当前节点仍可用")
        elif self.name.get() and not self.inputs_saved():
            d["node"]=("info","未保存",self.name.get())
        d["exit"]=("ok","近期一致",g.t.last_ip+"   ·   仅代表查询服务出口") if active else self.exit_row or (("info","待核对",self.probe) if self.candidate else ("idle","待比对",self.probe))
        d["rules"]={0:("ok","已回读",f"已核验 {len(self.images)} 个路径，共 {4*len(self.images)} 条 WFP 规则"),1:("warn","未部署","原客户端仍可按系统设置联网"),
                    2:("bad","不匹配","请完全退出后点击「更新保护规则」")}.get(self.checkcode,("idle","未核验","管理员回读后确认，未配置时不自动安装"))
        if self.bound and self.bound==self.images and self.checkcode==3:
            d["rules"]=("info","上次已部署",f"上次回读 {4*len(self.bound)} 条，启动前将重新核验")
        if self.needs_update(): d["rules"]=("warn","需更新","请完全退出后点击「更新保护规则」，无需先回退")
        d["bypass"]=("bad","需复查","检测到非入口 TCP 尝试或连接") if a.get("other") else ("idle","未验证","仅允许 TCP 到 127.0.0.1:18672，实际旁路须实测" if deployed else "目标为阻断外部 IPv4、全部 IPv6 和 UDP")
        if recent:
            if not self.needs_update() and self.checkcode==3 and self.path==self.snapshot["path"] and recent["rules"][0]!="ok": d["rules"]=recent["rules"]
            if not a.get("other"):
                level,tag,detail=recent["bypass"]
                d["bypass"]=(level,tag,self.snapshot["time"]+" · "+detail)
            if not self.path and not self.snapshot["path"]: d["target"]=recent["target"]
        if active:
            d["gate"]=("ok","保护中","监听进程和网络变化 · 禁止自动恢复") if g.count else ("info","等待连接","专用入口已就绪，尚未建立代理连接")
            if g.compat:
                d["gate"]=("warn","兼容模式","断连保护开启 · 本次未传 DNS 限制参数")
        elif self.terminal:
            d["gate"]=("bad","通道锁定",self.terminal)
            if g and g.exit_code is not None:
                d["gate"]=("warn" if g.exit_code or g.exit_seconds<15 else "info","通道关闭",self.terminal)
        elif previous and ready:
            d["gate"]=("info","待启动复验","通道关闭 · 启动前重新核验两类程序" if len(self.images)>1 else "通道关闭 · 启动前重新核验规则")
        elif deployed:
            d["gate"]=("info","规则已启用","通道关闭，启动前将重新核验出口")
        else:
            d["gate"]=("warn","待核验" if ready else "待配置","未确认系统保护，普通启动可能直连")
        if self.local_test and not active and not self.terminal and not previous:
            if self.local_test[0]=="bad": d["gate"]=self.local_test
            else:
                d["gate"]=("info" if deployed else "warn","规则已回读" if deployed else "保护未确认",
                           "本地自测 5/5 通过 · "+("通道关闭" if deployed else "系统保护仍需核验"))
        d["dns"]=("bad","有请求","观察到关联 DNS 事件，需抓包核实去向") if a.get("queries") else ("idle","未验证","DNS 客户端日志"+a.get("dns","待检查")+"   ·   未取得无绕行证据")
        d["session"]=("info","已观察",f"客户端连接入口 {a['tcp']} 条  ·  通道累计 {g.count} 条") if active and a.get("tcp") else ("warn" if running else "idle","待确认" if running else "未连接","未观察到客户端与专用入口的连接")
        if active and running and a.get("tcp") and a.get("tcp_pids"):
            code=sum(pid in a.get("code_pids",[]) for pid in a["tcp_pids"])
            d["session"]=("info","已观察",f"入口 TCP · 桌面端 {a['tcp']-code} 条 · 内置 Code {code} 条 · 隧道累计 {g.count} 条")
        if a and not a.get("queries"):
            if a["dns"]!="已启用": d["dns"]=("idle","日志"+a["dns"],"无法确认客户端 DNS 去向 · 线路 DNS 另测")
            elif not running: d["dns"]=("idle","待运行","Claude 未运行，DNS 日志已启用")
            else: d["dns"]=("info","未见请求","近期采样未见相关事件，不能排除绕行")
        if a and not running: d["session"]=("idle","待运行","Claude 未运行，无法观察实际连接")
        if a.get("other"): d["session"]=("bad","需复查","观察到非专用入口 TCP 尝试或连接")
        if recent and not a: d["dns"]=d["session"]=("idle","无法读取","客户端采样失败")
        if running and policy.path_issue(self.images,a):
            d["session"]=("bad","路径异常",policy.path_issue(self.images,a))
        scope="当前系统代理" if not self.name.get() else "选中的固定节点"
        if self.checking_all:
            d["probe_dns"]=("info","检验中","等待本轮检验结果")
        elif recent and not self.dns_result:
            d["probe_dns"]=recent["probe_dns"]
        elif self.dns_busy:
            d["probe_dns"]=("info","检测中","正在测试"+scope+"，请稍候…")
        elif self.dns_result:
            r=self.dns_result
            d["probe_dns"]=(r["level"],r["tag"],f"{r['time'][11:19]}  ·  {len(r['dns'])} 个解析器  ·  点此查看历史")
        else:
            d["probe_dns"]=("idle","未检测",scope+"  ·  点此查看历史")
        if self.checking_all or self.rtc_busy:
            d["rtc"]=("info","检测中","仅本机回环 · 不使用公网 STUN")
        elif self.rtc_result:
            scan=self.rtc_result
            d["rtc"]=(scan["level"],scan["tag"],scan["time"]+" · 仅本机样本 · 点击查看详情")
        else:
            d["rtc"]=recent.get("rtc",("idle","未检测","仅本机回环 · 不使用公网 STUN"))
        if running and a.get("udp") is not None and not (self.checking_all or self.rtc_busy):
            lvl,title,_=d["rtc"]
            d["rtc"]=(lvl,title,f"Claude UDP 端点 {a['udp']} 个 · 非泄露结论 · 点详情")
        if a.get("dns_sends"): d["dns"]=("warn","发送事件","发现匹配进程的 DNS 发送记录 · 未确认送达")
        if active:
            d["shield"]=("info","增强运行中","来源校验 · 握手域名与协议检查") if g.enhanced else ("warn","本次 V2.7","保留断连保护 · 下次默认恢复增强")
        elif self.terminal:
            d["shield"]=("idle","入口关闭","复验并确认启动后再启用增强防护")
        elif running:
            d["shield"]=("warn","未接管","未建立专用通道 · 仅被动观察")
        elif self.shield_test:
            d["shield"]=("info","模拟通过","防护自测 9/9 · 等待受控启动")
        else:
            d["shield"]=("idle","待启动","受控启动默认增强 · 仅限专用入口")
        if self.shield_test is False: d["shield"]=("bad","自测失败","请复查防护自测，实际状态见实时报告")
        d["live"]=self.live.summary()
        for k,(tag,label) in self.cells.items():
            level,title,info=d[k]
            bg,fg=COLORS[level]
            tag.config(text=title,bg=bg,fg=fg)
            label.config(text=info,fg=fg if level=="bad" else MUTED)
        free=not active and not self.busy and not self.pending_start
        self.paths.config(state="normal" if free else "disabled")
        self.full.config(text="正在检验…" if self.checking_all else "一键全部检验",
                         state="disabled" if self.busy or self.pending_start else "normal")
        self.results.config(state="normal" if self.snapshot else "disabled")
        self.fill.config(state="normal" if free and self.name.get() in self.choices and not self.ip.get() else "disabled",
                         text="查询中…" if self.probe_context and self.probe_context[3] else "一键填入")
        self.clear_node.config(state="normal" if free and self.name.get() else "disabled")
        self.nodes.config(state="readonly" if free else "disabled")
        self.entry.config(state="normal" if free else "disabled")
        self.launch.config(text="复验并启动" if self.terminal else "检查并启动")
        self.install.config(text="更新保护规则" if self.needs_update() else "规则已启用" if deployed else "重新部署" if previous else "开启断连保护")
        self.stop.config(bg="#a43727" if active else WHITE,fg=WHITE if active else GREEN)
        self.tray.connected=active
        for b,enabled in [(self.shield_button,not self.busy and not self.pending_start),(self.rtc_button,not self.busy and not self.pending_start),(self.selftest,free),(self.dns_button,not self.busy and not self.pending_start),(self.test,free and bool(self.name.get())),(self.save,free and bool(self.name.get() and self.ip.get())),
          (self.launch,free and ready and not running and self.checkcode not in (1,2)),(self.install,free and self.inputs_saved() and bool(self.images) and not running and not deployed),
          (self.back,free and not running),(self.stop,active),(self.inspect,not self.busy and not self.pending_start and bool(self.path))]:
            b.config(state="normal" if enabled else "disabled")

    def audit(self):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return
        d=self.dialog=tk.Toplevel(self.root)
        d.title("验收与日志")
        d.configure(bg=BASE)
        d.transient(self.root)
        d.geometry(f"+{self.root.winfo_rootx()+self.p(10)}+{self.root.winfo_rooty()+self.p(8)}")
        p=self.p
        data=self.cfg.copy()
        tk.Label(d,text="当前配置的实测记录",font=self.large,bg=BASE,fg=DARK).pack(anchor="w",padx=p(16),pady=p(10))
        tk.Label(d,text="选中项目后登记实测结论，注明抓包文件或日志时间。缺少证据时保留未验证。",bg=BASE,font=self.small,fg=MUTED).pack(anchor="w",padx=p(16))
        table=tk.Listbox(d,width=78,height=8,font=self.font,selectbackground=GREEN,bd=0,highlightthickness=0,activestyle="none",exportselection=False)
        table.pack(padx=p(16),pady=p(10))
        controls=tk.Frame(d,bg=BASE)
        controls.pack(fill="x",padx=p(16))
        log=tk.Text(d,height=9,width=78,wrap="word",font=self.small,bd=0,fg=MUTED,padx=p(8),pady=p(8))
        log.pack(padx=p(16),pady=p(12),fill="x")
        def refill():
            table.delete(0,"end")
            for k,(result,note) in guard.report(data).items():
                table.insert("end",f"  {result}      {k}      {note}")
            log.config(state="normal")
            log.delete("1.0","end")
            for e in reversed(guard.records()[-30:]):
                info=e["detail"]
                if e["event"]==dnscheck.EVENT and isinstance(info,dict):
                    info=info["tag"]+"   "+dnscheck.summary(info)
                log.insert("end",f"{e['time'][:19]}   {e['event']}   {info}\n")
            log.config(state="disabled")
        def record(result):
            idx=table.curselection()
            if not idx or not data:
                messagebox.showinfo("验收","请先保存配置并选中一个项目。",parent=d)
                return
            case=guard.CASES[idx[0]]
            note=simpledialog.askstring(case,"填写实测依据（日志时间、抓包路径或失败现象）",parent=d)
            if not note or not note.strip(): return
            guard.log("人工验收",dict(case=case,result=result,note=note[:250],scope=guard.scope(data)))
            refill()
        def export():
            path=guard.export(data)
            messagebox.showinfo("已导出",str(path)+"\n含本机路径、节点和 IP，分享前请脱敏。",parent=d)
        for text,fn in [("记录通过",lambda:record("通过")),("记录失败",lambda:record("失败")),("重置未验证",lambda:record("未验证")),("刷新",refill),("导出记录",export)]:
            tk.Button(controls,text=text,command=fn,bg=WHITE,fg=GREEN,relief="flat",font=self.small).pack(side="left",padx=p(3))
        refill()

    def show(self):
        if self.question:
            self.question["win"].lift()
            return
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.focus_force()

    def minimize(self,e):
        if e.widget is self.root and self.root.state()=="iconic" and self.tray.ready: self.root.after_idle(self.hide)

    def hide(self):
        if self.question: self.decide(False)
        self.pending_start=False
        if self.tray.ready: self.root.withdraw()
        else: self.quit()

    def quit(self):
        if self.question: self.decide(False)
        if self.busy:
            self.say("请等待当前操作结束再退出。")
            self.show()
            return
        if self.gate and not self.gate.stop.is_set():
            if not messagebox.askokcancel("退出","退出将断开专用通道。系统阻断规则仍会保留。",parent=self.root): return
            self.gate.close("工具退出")
        self.closed=True
        self.live.stop()
        self.tray.close()
        self.root.destroy()

    def tick(self):
        while self.tray.actions:
            action=self.tray.actions.popleft()
            {"show":self.show,"menu":self.tray.menu,"refresh":self.refresh,"restart":self.tray.add,"exit":self.quit,"disconnect":self.disconnect,"prepare":self.request_start}[action]()
            if self.closed: return
        while not self.q.empty(): self.receive(*self.q.get())
        if self.candidate and time.monotonic()-self.candidate[2]>120:
            self.candidate=None
            self.exit_row=None
            self.probe="候选结果已过期，请重新试查"
            if self.note.startswith("候选 IP"): self.say(self.probe)
            self.render()
        if self.question:
            q=self.question
            g=q["gate"]
            remaining=q["deadline"]-time.monotonic()
            if remaining<=0 or g.stop.is_set() or g.events.changed or not g.t.alive() or not self.ready() or self.obs.get("pids"):
                self.decide(False)
            else:
                q["timer"].config(text=f"{int(remaining)+1} 秒后自动取消。按 Esc 或关闭窗口可取消。")
        if self.gate and self.gate.stop.is_set() and not self.terminal:
            self.terminal=self.gate.reason
            if self.gate.exit_code is not None:
                short=self.gate.exit_seconds<15
                note=(f"入口接入 {self.gate.accepted} 次，已建隧道 {self.gate.count} 条。未自动重试。" if short else "需要时点击「复验并启动」。")
                self.say(self.terminal+"。专用通道已关闭。"+note,short or bool(self.gate.exit_code))
            else:
                self.say(self.terminal+"。请完全退出客户端，核对后再点击「复验并启动」。",True)
            self.render()
        current=self.live.summary()
        if self.data.get("live")!=current:
            old=self.data.get("live")
            self.render()
            if current[1] in ("非回环连接","有风险记录","监测中断") and not self.terminal and old!=current:
                self.say("实时监测 · "+current[2]+"。请查看实时报告。",True)
        if time.time()>=self.next_check: self.refresh()
        if not self.tray.ready and self.root.state()=="withdrawn": self.show()
        self.root.after(250,self.tick)

    def run(self):
        self.render()
        self.show()
        self.tick()
        if not self.pending_start and not locations.load() and not self.bound:
            self.root.after(250,lambda:locations.configure(self,route.read_nodes,first=True))
        try: self.root.mainloop()
        finally:
            self.tray.close()
            if self.gate: self.gate.close("工具退出")

def offline_check():
    # Exercise the packaged Tk resources and first-run UI without tray registration,
    # any external requests, system changes or triggering the installed client.
    import rollback
    class Dummy:
        def update(self,*a): pass
        def close(self): pass
    tray.Tray=Dummy
    App.refresh=lambda self:None
    root=tk.Tk()
    app=App(root)
    app.render()
    locations.configure(app,route.read_nodes,first=True)
    root.update_idletasks()
    ok=(not guard.settings() and not locations.load() and not guard.receipt()
        and not app.ip.get() and not app.name.get() and app.launch["state"]=="disabled"
        and app.path_dialog.winfo_exists() and len(app.cells)==12)
    app.path_dialog.destroy()
    app.quit()
    if not ok: return 11
    if len(shield.selftest())!=9: return 12
    if len(selfcheck.run())!=5: return 13
    return 0

if __name__=="__main__":
    if args==["--offline-check"]:
        try: sys.exit(offline_check())
        except Exception:
            if not getattr(sys,"frozen",False): raise
            sys.exit(14)
        finally: sandbox.cleanup()
    tray.user.SetProcessDPIAware()
    requested=sys.argv[1:]==["--launch-claude"]
    try:
        # Serialize only startup. Later invocations forward their intent to the tray.
        create_mutex=tray.api(tray.kernel,"CreateMutexW",tray.H,tray.H,tray.U,tray.S)
        mutex=tray.H(create_mutex(None,False,"Local\\"+tray.NAME+".startup"))
        if not mutex or tray.kernel.WaitForSingleObject(mutex,5000) not in (0,128):
            raise RuntimeError("监测工具正在启动，请稍后重试。")
        try:
            # Never route a fresh launch request to an older resident monitor.
            old=tray.find("Static",tray.NAME)
            if old and not tray.find(None,TITLE+"  ·  V2.9.0 便携版"):
                tray.already_open(False)
                messagebox.showinfo(TITLE,"已有其他版本或正在启动的窗口。请确认版本号，若为旧版，请点右下角「退出」后再打开。本次未发起 Claude 启动请求。")
                app=None
            else:
                app=None if tray.already_open(requested) else App(tk.Tk(),requested)
        finally:
            tray.kernel.ReleaseMutex(mutex)
            tray.kernel.CloseHandle(mutex)
        if app: app.run()
    except Exception as exc: messagebox.showerror(TITLE,"启动失败，请检查文件是否完整。\n"+str(exc))
