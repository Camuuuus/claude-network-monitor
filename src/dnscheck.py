"""Manual proxy-side DNS test. Never call getaddrinfo for a public hostname."""
import http.client
import ipaddress
import json
import re
import time
import winreg
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import guard
import policy
import route

EVENT = "独立 DNS 检测"
SERVICE = "bash.ws"


def system_port():
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
        if not winreg.QueryValueEx(k, "ProxyEnable")[0]:
            raise RuntimeError("系统手动代理未开启。未发送测试请求，可选择具体节点重试。")
        spec = winreg.QueryValueEx(k, "ProxyServer")[0].strip()
    if "=" in spec:
        spec = dict(s.strip().lower().split("=", 1) for s in spec.split(";") if "=" in s).get("https","")
    u = urlsplit(spec if "://" in spec else "http://" + spec)
    if (u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost") or not u.port
        or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment):
        raise RuntimeError("没有可用的本机 HTTP 代理，已取消检测，不回退直连。")
    return u.port


def fetch(port, headers, host, path, timeout=7):
    if not (host == SERVICE or host.endswith("."+SERVICE)):
        raise ValueError("域名超出测试范围")
    conn = http.client.HTTPSConnection("127.0.0.1",port,timeout=timeout)
    try:
        conn.set_tunnel(host,443,headers=headers)
        conn.request("GET",path,headers={"Connection":"close","Cache-Control":"no-cache"})
        response=conn.getresponse()
        if response.status!=200: raise RuntimeError(f"测试服务返回 HTTP {response.status}")
        raw=response.read(65537)
        if len(raw)>65536: raise ValueError()
        return raw
    finally:
        conn.close()


def net_info(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{5,64}",token):
        raise ValueError()
    # Only return counts for the random DNS names. Do not export unrelated cache entries.
    script=r"""
    $dns=@()
    $ip=@()
    foreach($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
      if($n.OperationalStatus -ne 'Up' -or $n.NetworkInterfaceType -eq 'Loopback') {continue}
      if(($n.Name+' '+$n.Description) -match 'Clash|mihomo|Meta Tunnel|Wintun|TAP-Windows') {continue}
      $p=$n.GetIPProperties()
      $dns+=@($p.DnsAddresses | ForEach-Object {$_.IPAddressToString})
      $ip+=@($p.UnicastAddresses | ForEach-Object {$_.Address.IPAddressToString})
    }
    $hits=-1
    try {
      $hits=@(Get-DnsClientCache -ErrorAction Stop | Where-Object {$_.Entry.TrimEnd('.') -like '*.__TOKEN__.bash.ws'}).Count
    }catch{}
    @{dns=$dns;ips=$ip;hits=$hits}|ConvertTo-Json -Compress
    """
    return json.loads(policy.ps(script.replace("__TOKEN__",token),timeout=7))


def address(value):
    try:
        ip=ipaddress.ip_address(str(value).split("%")[0])
        if getattr(ip,"ipv4_mapped",None): ip=ip.ipv4_mapped
        return str(ip)
    except ValueError:
        return ""


def clean(value):
    if not isinstance(value,(str,int)) or isinstance(value,bool): return ""
    return " ".join(str(value).split())[:96]


def parse(records):
    if not isinstance(records,list): raise ValueError()
    items={"ip":{},"dns":{}}
    for row in records:
        if not isinstance(row,dict) or row.get("type") not in items: continue
        ip=address(row.get("ip"))
        if not ip or not ipaddress.ip_address(ip).is_global or ipaddress.ip_address(ip).is_multicast: continue
        items[row["type"]][ip]={"ip":ip,"country":clean(row.get("country_name") or row.get("country_code")),
                                "asn":clean(row.get("asn"))}
    return list(items["ip"].values()),list(items["dns"].values())


def assess(result, local):
    dns=result["dns"]
    exits=result["exits"]
    expected=result["expected"]
    configured={address(x) for x in local.get("dns",[])}-{""}
    nic={address(x) for x in local.get("ips",[])}-{""}
    active=[x["ip"] for x in exits]
    v4=[x for x in active if ":" not in x]
    v6=[x for x in active if ":" in x]
    warnings=[]
    errors=[]
    if expected and any(ip!=expected for ip in v4):
        errors.append("检测到的 IPv4 出口与允许值不符")
    if len(v4)>1: warnings.append("同次请求出现多个 IPv4 出口")
    if v6: warnings.append("测试服务看到了 IPv6 出口，请核对单 IPv4 限制")
    if nic.intersection(active):
        errors.append("出口与本机网卡地址相同，疑似旁路")
    if configured.intersection(x["ip"] for x in dns):
        warnings.append("解析器与本机网卡配置的 DNS 地址重合")
    if local.get("hits",-1)>0: warnings.append("本机 DNS 缓存中出现本次随机测试域名")
    isp=r"CHINANET|CHINA[ -]?(TELECOM|UNICOM|MOBILE)|CHINA169|CMNET|中国(移动|联通|电信)|\bAS(4134|4837|9808|9929)\b"
    if any(re.search(isp,x["asn"],re.I) for x in dns):
        warnings.append("观察到国内运营商解析器，请核对是否符合节点预期")
    result.update(nic_dns=sorted(configured),cache_hits=local.get("hits",-1),
                  local_read=bool(local),issues=errors+warnings)
    if errors: level,tag="bad","出口异常"
    elif warnings: level,tag="warn","需复查"
    elif not dns or not v4 or not local or local.get("hits",-1)<0: level,tag="idle","证据不足"
    else: level,tag="info","未见异常"
    result.update(level=level,tag=tag)
    return result


def probe(port,headers,scope,expected):
    def get(host,path,timeout=7):
        return fetch(port,headers,host,path,timeout)
    token=get(SERVICE,"/id").decode("ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{5,64}",token):
        raise RuntimeError("未得到有效的独立测试编号")
    def send(task):
        host,path=task
        try:
            get(host,path,5)
            return True
        except Exception:
            # The random hosts need only generate DNS questions. Their TLS
            # handshakes can fail; only the authenticated report is authoritative.
            return False
    jobs=[(f"ipv{x}.{SERVICE}","/myip/test/"+token) for x in (4,6)]
    jobs += [(f"{i}.{token}.{SERVICE}","/") for i in range(1,7)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        sent=list(pool.map(send,jobs))
    for wait in (.8,1.8):
        time.sleep(wait)
        raw=json.loads(get(SERVICE,"/dnsleak/test/"+token+"?json=2"))
        exits,dns=parse(raw)
        if dns and exits: break
    try: info=net_info(token)
    except Exception: info={}
    data=dict(time=guard.now(),scope=scope,expected=expected,exits=exits,dns=dns,
              ipv4_reply=sent[0],ipv6_reply=sent[1],service=SERVICE)
    return assess(data,info)


def run(name,expected,*,pinned=None,persist=True):
    if expected: expected=guard.valid_ip(expected)
    transport=None
    label=("固定节点 · "+name) if name else "当前系统代理"
    try:
        if name:
            node=pinned if pinned is not None else guard.selected(name,expected,True)[0]
            if node["name"]!=name: raise RuntimeError("所选节点不一致")
            transport=route.Transport(node,expected)
            transport.start()
            result=probe(transport.port,transport.headers,label,expected)
            if not transport.alive(): raise RuntimeError("检测期间专用内核已退出")
        else:
            port=system_port()
            result=probe(port,{},f"{label} · 127.0.0.1:{port}",expected)
            if port!=system_port(): raise RuntimeError("系统代理在检测期间变更，请重测")
    except Exception as e:
        detail=str(e) if isinstance(e,RuntimeError) else "未能取得测试结果，请检查代理或测试服务可用性。"
        result=dict(time=guard.now(),level="idle",tag="未完成",scope=label,expected=expected,
                    dns=[],exits=[],issues=[detail],cache_hits=-1,local_read=False)
    finally:
        if transport: transport.close()
    if persist: guard.log(EVENT,result)
    return result


def summary(data):
    return f"{data['scope']}   ·   {len(data['dns'])} 个解析器   ·   {data['time'][11:19]}"


def lines(data):
    out=[data["time"][:19].replace("T"," ")+"   ·   "+data["scope"],
         "结论    "+data["tag"]+"   /   仅限这次代理探测"]
    out.extend("提醒    "+note for note in data["issues"])
    out+=["","允许的 IPv4    "+(data.get("expected") or "未填写，未比对")]
    for version in (4,6):
        seen=[x for x in data["exits"] if ipaddress.ip_address(x["ip"]).version==version]
        if not seen: out.append(f"IPv{version} 出口    本次未取得，不能排除旁路")
        for x in seen: out.append(f"IPv{version} 出口    {x['ip']}  {x['country']}  {x['asn']}")
    out+=["",f"测试服务观察到的递归 DNS    {len(data['dns'])} 个"]
    if not data["dns"]: out.append("没有足够的解析记录，不能判定安全。")
    for x in data["dns"]:
        out.append("  "+x["ip"]+"   "+(x["country"] or "地区未知")+"   "+(x["asn"] or "运营商未知"))
    out+=["","本机活动网卡的 DNS    "+("、".join(data.get("nic_dns",[])) or "未取得"),
          "随机域名的本机缓存    "+("不可读" if data["cache_hits"]<0 else str(data["cache_hits"])+" 条"),
          "","独立测试使用 bash.ws，未调用 Claude。地区、运营商或地址重合只是线索。",
          "加密 DNS、其他进程与实际 Claude 流量未获验证，结果不改变放行状态。"]
    return "\n".join(out)
