"""Offline tests for the same CONNECT gateway used by the desktop monitor."""
import socket
import subprocess
import sys
import threading
import time

import route, shield


class LocalFixture:
    """A disposable process for lifetime tests and an in-memory local echo peer."""
    def __init__(self):
        self.listener=route.exclusive(0)
        self.port=self.listener.getsockname()[1]
        self.listener.listen(2)
        self.listener.settimeout(4)
        self.verified=time.monotonic()
        self.headers={"Proxy-Authorization":"test"}
        self.last_ip="192.0.2.1"
        self.failed=False
        self.block=threading.Event()
        self.block.set()
        cmd=([sys.executable,"--loopback-fixture"] if getattr(sys,"frozen",False) else
             [sys.executable,"-I","-S","-c","import time; time.sleep(15)"])
        self.process=subprocess.Popen(cmd,
              creationflags=subprocess.CREATE_NO_WINDOW,stdin=subprocess.DEVNULL,
              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        threading.Thread(target=self.echo,daemon=True).start()

    def echo(self):
        try:
            conn,_=self.listener.accept()
            with conn:
                conn.settimeout(4)
                route.header(conn)
                conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                while True:
                    chunk=conn.recv(256)
                    if not chunk: return
                    conn.sendall(chunk)
        except OSError: pass

    def verify(self):
        self.block.wait(5)
        if self.failed or not self.alive(): raise RuntimeError("模拟出口失败")
        self.verified=time.monotonic()

    def alive(self):
        return self.process.poll() is None

    def close(self):
        self.block.set()
        self.listener.close()
        if self.alive(): self.process.terminate()
        self.process.wait(3)


def check(ok,why):
    if not ok: raise RuntimeError("自测失败 · "+why)


def run():
    cases=[]
    for case in ("启动前代理已退出","运行中代理退出","模拟默认路由变化","模拟出口不符","模拟复验卡住"):
        proxy=LocalFixture()
        gate=route.Gate(proxy,lambda *a:None,selftest=True)
        try:
            if case=="启动前代理已退出":
                proxy.close()
                try: gate.start()
                except (RuntimeError,OSError): pass
                check(gate.socket is None and not proxy.alive(),case)
                cases.append(case)
                continue
            gate.start()
            addr=gate.socket.getsockname()
            check(addr[0]=="127.0.0.1",case)
            with socket.create_connection(addr,2) as client, socket.create_connection(addr,2) as half:
                # The domain is only a string inside a local CONNECT frame.
                # Both TCP endpoints are loopback, and the echo server never resolves it.
                client.sendall(b"CONNECT selfcheck.claude.ai:443 HTTP/1.1\r\n\r\n")
                check(b"200" in route.header(client)[0],"回环通道")
                hello=shield.hello_sample()
                client.sendall(hello)
                received=b""
                while len(received)<len(hello):
                    part=client.recv(len(hello)-len(received))
                    if not part: break
                    received+=part
                check(received==hello,"本地握手回送")
                half.sendall(b"CON")
                if case=="运行中代理退出":
                    proxy.process.terminate()
                elif case=="模拟默认路由变化":
                    gate.events.route_changed(None,None,2)
                elif case=="模拟出口不符":
                    proxy.failed=True
                    gate.RECHECK=.01
                else:
                    proxy.block.clear()
                    gate.RECHECK=.01
                    gate.DEADLINE=.8
                check(gate.closed.wait(3),case)
                check(gate.events.finished.wait(2),"监听释放")
                for stream in (client,half):
                    try: check(not stream.recv(32),"旧连接仍可使用")
                    except (ConnectionResetError,ConnectionAbortedError): pass
                check(gate.socket.fileno()==-1 and not proxy.alive(),"通道残留")
                try: gate.start()
                except (RuntimeError,OSError): pass
                check(gate.stop.is_set() and gate.socket.fileno()==-1,"未经复验重开")
                cases.append(case)
        finally:
            gate.close("本机自测结束")
            if proxy.alive(): proxy.close()
    return cases

if __name__=="__main__":
    print(run())
