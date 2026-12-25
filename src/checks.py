"""One-shot diagnostics. No gate, installation, configuration write or client launch."""
import json
import time

import dnscheck
import guard
import rtc
import policy
import route
import selfcheck, shield


def routes():
    raw=policy.ps(r"""
$r=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop)
if(!$r.Count){throw 'No route snapshot'}
@{v4=@($r | Where-Object DestinationPrefix -eq '0.0.0.0/0').Count
  v6=@($r | Where-Object DestinationPrefix -eq '::/0').Count} | ConvertTo-Json -Compress
""")
    counts=json.loads(raw)
    v4,v6=counts["v4"],counts["v6"]
    return ("warn" if v6 or not v4 else "info","路由快照",
            f"IPv4 默认路由 {v4} 条，IPv6 {v6} 条 · 不能证明无旁路")


def describe(error):
    return str(error) if isinstance(error,RuntimeError) else "检查未完成，请重试（"+type(error).__name__+"）"


def run(name,ip,digest,progress,*,allow_prompt=True):
    rows={}
    result=dict(name=name,ip=ip,rows=rows,path="",images=(),code=3,obs={},dns=None,candidate=None)
    progress("1/7  定位桌面端，读取系统规则。Windows 可能请求只读核验授权")
    try:
        path=policy.target()
        paths=result["images"]=policy.images(path)
        result["path"]=path
        rows["target"]=("ok","已定位",policy.summary(paths)+"\n"+"\n".join(paths))
    except Exception:
        rows["target"]=("warn","未定位","无法确认桌面路径或内置 Code 签名，暂停受控启动")
    if result["path"]:
        try:
            result["code"]=policy.verify(path,allow_prompt,paths)
        except RuntimeError:
            rows["rules"]=("idle","未授权","已跳过管理员回读，未修改规则")
        except Exception:
            rows["rules"]=("warn","读取失败","无法读取 Windows 过滤平台规则")
    else:
        rows["rules"]=("idle","缺少路径","定位桌面端后才能核验规则")
    rows.setdefault("rules",{
        0:("ok","已回读",f"已回读 {4*len(result['images'])} 条规则，每个路径 4 条"),
        1:("warn","未部署","如需保护，保存并核对配置后单独开启断连保护"),
        2:("bad","不匹配","请完全退出客户端后，点击「更新保护规则」"),
        3:("idle","需授权","请使用「核验规则」授权只读检查")
    }.get(result["code"],("warn","读取失败","无法确认规则，请重试")))

    progress("2/7  检查固定节点与出口 IPv4")
    node=None
    if not name:
        rows["node"]=("idle","待选择","未选节点，跳过外网测试")
    else:
        try:
            chosen,_=guard.selected(name,"",True)
            stamp=route.fingerprint(chosen)
            if digest and digest!=stamp:
                raise RuntimeError("节点参数已变，请重新核对配置")
            node=chosen
            rows["node"]=("ok","固定节点",name)
        except Exception as e:
            rows["node"]=("bad","节点不可用",describe(e))
    expected=""
    if ip:
        try: expected=guard.valid_ip(ip)
        except RuntimeError as e: rows["exit"]=("bad","IP 无效",str(e))
    if node and "exit" not in rows:
        try:
            actual=guard.valid_ip(guard.test(node,"",lambda msg:progress("2/7  "+msg)))
            if not expected:
                result["candidate"]=(name,actual,time.monotonic(),stamp)
                rows["exit"]=("info","待比对","候选 "+actual+" · 可点「一键填入」")
            elif actual==expected:
                rows["exit"]=("ok","出口一致",actual+" · 与输入值一致")
            else:
                rows["exit"]=("bad","出口不符","实测 "+actual+" · 未改变允许值")
        except Exception as e:
            rows["exit"]=("warn","未完成",describe(e))
    rows.setdefault("exit",("idle","已跳过","请先选择有效固定节点"))
    progress("3/7  经指定节点检测线路 DNS · bash.ws")
    if node:
        try:
            r=result["dns"]=dnscheck.run(name,expected,pinned=node,persist=False)
            rows["probe_dns"]=(r["level"],r["tag"],f"观察到 {len(r['dns'])} 个解析器。"+
                               (" ".join(r["issues"]) or "仅代表本次线路测试"))
        except Exception as e:
            rows["probe_dns"]=("warn","未完成",describe(e))
        try: unchanged=route.fingerprint(route.nodes()[name])==stamp
        except Exception: unchanged=False
        if not unchanged:
            result.update(dns=None,candidate=None)
            rows["node"]=("bad","节点变化","节点已变化或不可读，请重新选择")
            rows["exit"]=rows["probe_dns"]=("warn","结果作废","节点变化，请重新检验")
    else:
        rows["probe_dns"]=("idle","已跳过","未使用系统代理替代所选节点")

    progress("4/7  断连保护自测 · 仅使用本机回环")
    try:
        checks=shield.selftest()
        cases=selfcheck.run()
        if len(cases)!=5: raise RuntimeError("本机回环测试未全部完成")
        rows["gate"]=("ok","自测通过",f"入口协议 {len(checks)} 项通过 · 本机模拟 5/5 · "+ "、".join(cases))
    except Exception as e:
        rows["gate"]=("bad","自测失败",describe(e))
    progress("5/7  读取 IPv4 和 IPv6 默认路由")
    try: rows["bypass"]=routes()
    except Exception: rows["bypass"]=("idle","无法读取","无法读取活动路由，请重试")
    progress("6/7  查看客户端连接和 DNS 日志状态")
    try: a=result["obs"]=guard.observe()
    except Exception: a={}
    if not a:
        rows["session"]=rows["dns"]=("idle","无法读取","客户端采样失败")
    else:
        if a["other"]:
            rows["session"]=("bad","需复查","观察到非专用入口 TCP 连接")
        elif not a["pids"]:
            rows["session"]=("idle","待运行","Claude 未运行，无法观察实际连接")
        elif policy.path_issue(result["images"],a):
            rows["session"]=("warn","路径待核对","无法确认实际进程与保护路径一致")
        elif a["tcp"]:
            rows["session"]=("info","已观察",f'专用入口 TCP 连接 {a["tcp"]} 条，仅代表采样时刻')
        else:
            rows["session"]=("idle","待连接","尚未看到专用入口连接")
        if a.get("dns_sends"):
            rows["dns"]=("warn","发送事件","观察到匹配进程的 DNS 发送记录，不能确认实际送达或绕行")
        elif a["queries"]:
            rows["dns"]=("warn","有请求","观察到客户端相关 DNS 事件，需抓包核对去向")
        elif a["dns"]!="已启用":
            rows["dns"]=("idle","日志"+a["dns"],"无法判断实际 DNS 去向，未更改系统日志设置")
        elif not a["pids"]:
            rows["dns"]=("idle","待运行","客户端未运行，DNS 日志已启用")
        else:
            rows["dns"]=("info","未见请求","本次日志采样未见关联请求，不能排除绕行")
    progress("7/7  本机 WebRTC 检测 · 仅回环 STUN")
    try:
        r=result["rtc"]=rtc.run(result["images"],a)
        rows["rtc"]=(r["level"],r["tag"],r["detail"])
    except Exception:
        rows["rtc"]=("idle","未验证","本机 WebRTC 检测未完成，请单独重试。")
    result["time"]=time.strftime("%H:%M:%S")
    return result


def summary(result):
    rows=list(result["rows"].values())
    alerts=sum(level in ("warn","bad") for level,_,_ in rows)
    pending=sum(level=="idle" for level,_,_ in rows)
    return f'共 {len(rows)} 项   ·   已取得结果 {len(rows)-alerts-pending}   ·   需关注 {alerts}   ·   缺少条件或证据 {pending}'
