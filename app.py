#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VPN 节点测速桌面应用：本地服务 + 浏览器界面，复用 vpn_speedtest 核心逻辑。
订阅链接只在内存中使用，不写入任何文件或日志。"""
import json, os, ssl, sys, threading, time, urllib.parse, webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# frozen 入口用绝对导入，避免 PyInstaller 打包后相对导入失败
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpn_speedtest as core


def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(base, name)
    if os.path.exists(p):
        return p
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    return os.path.join(exe_dir, name)


STATE = {"phase": "idle", "message": "", "done": 0, "total": 0,
         "current": "", "results": [], "error": ""}
LOCK = threading.Lock()


def set_state(**kw):
    with LOCK:
        STATE.update(kw)


def node_row(n):
    return {"name": n.name, "protocol": n.protocol,
            "success_rate": round(n.success_rate * 100) if n.attempts else None,
            "median_ms": round(n.median) if n.median is not None else None,
            "mbps": round(n.download_mbps, 1) if n.download_mbps is not None else None,
            "mb_s": round(n.download_mbps / 8, 2) if n.download_mbps is not None else None,
            "status": "可用" if n.results else (n.error or "不可用")}


def run_test(url):
    try:
        set_state(phase="fetch", message="正在拉取订阅…", done=0, total=0,
                  results=[], error="", current="")
        try:
            text = core.fetch_subscription(url)
        except ssl.SSLError:
            text = core.fetch_subscription(url, insecure=True)
        url = None  # 用完即弃，不保存
        nodes = core.parse_subscription(text)
        if not nodes:
            raise RuntimeError("没解析出节点，确认订阅格式是 Clash YAML")
        set_state(phase="core", message="正在启动独立测速内核…", total=len(nodes))
        core_path = resource_path("mihomo.exe")
        if not os.path.exists(core_path):
            core_path = core.find_or_download_core()
        if not core_path:
            raise RuntimeError("没找到 mihomo.exe，请确认它和应用在同一文件夹")
        api, proxy_port = core.start_standalone_core(text, core_path)
        set_state(phase="latency", message=f"解析到 {len(nodes)} 个节点，正在测延迟…")
        with ThreadPoolExecutor(max_workers=20) as pool:
            futs = [pool.submit(core.test_node_clash, n, api, "",
                                "https://www.gstatic.com/generate_204", 5, 5.0)
                    for n in nodes]
            done = 0
            for _ in as_completed(futs):
                done += 1
                set_state(done=done)
        candidates = sorted([n for n in nodes if n.results], key=lambda n: n.score)
        if not candidates:
            raise RuntimeError("没有延迟测试通过的节点")
        group, info = core.choose_selector_group(api, "", candidates, "")
        members = set(info.get("all") or [])
        candidates = [n for n in candidates if n.name in members]
        original = info.get("now")
        max_bytes = 20 * 1024 * 1024
        dl_url = f"https://speed.cloudflare.com/__down?bytes={max_bytes}"
        set_state(phase="download", total=len(candidates), done=0,
                  message=f"全部 {len(candidates)} 个节点逐个测下载速度…")
        try:
            for i, node in enumerate(candidates, 1):
                set_state(current=node.name, done=i - 1)
                try:
                    core.clash_request(api, "", f"/proxies/{urllib.parse.quote(group, safe='')}",
                                       method="PUT", payload={"name": node.name})
                    time.sleep(0.6)
                    mbps, _t, _e = core.download_once(proxy_port, dl_url, max_bytes, 10)
                    node.download_mbps = mbps
                except Exception as e:
                    node.download_error = type(e).__name__
                ranked = sorted(nodes, key=lambda n: (-(n.download_mbps or -1), n.score))
                set_state(done=i, results=[node_row(n) for n in ranked])
        finally:
            if original:
                try:
                    core.clash_request(api, "", f"/proxies/{urllib.parse.quote(group, safe='')}",
                                       method="PUT", payload={"name": original})
                except Exception:
                    pass
        ranked = sorted(nodes, key=lambda n: (-(n.download_mbps or -1), n.score))
        fastest = ranked[0]
        set_state(phase="done", current="",
                  message=f"测完了。下载最快：{fastest.name}"
                          f"（{fastest.download_mbps:.1f} Mbps ≈ {fastest.download_mbps/8:.1f} MB/s）",
                  results=[node_row(n) for n in ranked])
    except Exception as e:
        set_state(phase="error", error=f"{type(e).__name__}: {e}", message="测速失败")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # 不写日志，避免订阅链接落盘

    def _send(self, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/status":
            with LOCK:
                self._send(json.dumps(STATE, ensure_ascii=False))
        else:
            self._send(INDEX_HTML, "text/html; charset=utf-8")

    def do_POST(self):
        if self.path != "/api/start":
            return
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length) or b"{}")
        url = (payload.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            self._send(json.dumps({"ok": False, "error": "请粘贴订阅链接"}))
            return
        with LOCK:
            running = STATE["phase"] in ("fetch", "core", "latency", "download")
        if running:
            self._send(json.dumps({"ok": False, "error": "正在测速中"}))
            return
        threading.Thread(target=run_test, args=(url,), daemon=True).start()
        self._send(json.dumps({"ok": True}))


def main():
    port = core._free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    webbrowser.open(f"http://127.0.0.1:{port}/")
    print(f"VPN 节点测速已启动：http://127.0.0.1:{port}/ （关闭此窗口即退出）")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN 节点测速</title>
<style>
*{box-sizing:border-box;margin:0}
body{font-family:"Noto Sans SC","Source Han Sans SC",sans-serif;font-variant-numeric:tabular-nums;min-height:100vh;color:#1c2b33;padding:40px 20px 60px;position:relative;overflow-x:hidden;background:#eef3f1}
.glow{position:fixed;border-radius:50%;filter:blur(70px);pointer-events:none;z-index:0}
.g1{width:520px;height:520px;background:rgba(150,205,190,.55);top:-160px;left:-120px}
.g2{width:460px;height:460px;background:rgba(170,200,225,.5);top:10%;right:-160px}
.g3{width:420px;height:420px;background:rgba(215,225,190,.45);bottom:-180px;left:30%}
.g4{width:300px;height:300px;background:rgba(240,220,195,.4);bottom:20%;right:15%}
.wrap{position:relative;z-index:1;max-width:880px;margin:0 auto}
.card{background:rgba(255,255,255,.42);backdrop-filter:blur(26px) saturate(185%);-webkit-backdrop-filter:blur(26px) saturate(185%);border:1.4px solid rgba(255,255,255,.94);border-radius:28px;box-shadow:0 18px 50px rgba(60,90,95,.14),inset 0 1.5px 0 rgba(255,255,255,.95);padding:28px;margin-bottom:22px}
h1{font-size:28px;font-weight:700}
.sub{color:#5a6d72;margin-top:8px;font-size:15px;line-height:1.6}
.row{display:flex;gap:12px;margin-top:20px;flex-wrap:wrap}
input{flex:1;min-width:260px;font-size:16px;padding:14px 18px;border-radius:16px;border:1.4px solid rgba(255,255,255,.94);background:rgba(255,255,255,.55);outline:none;color:#1c2b33}
button{font-size:16px;font-weight:600;padding:14px 28px;border-radius:16px;cursor:pointer;border:1.4px solid rgba(255,255,255,.94);color:#fff;background:linear-gradient(160deg,rgba(70,165,150,.92),rgba(45,125,140,.92));box-shadow:inset 0 1.5px 0 rgba(255,255,255,.6),0 8px 24px rgba(45,125,140,.3)}
button:disabled{opacity:.55;cursor:wait}
.note{font-size:13px;color:#71848a;margin-top:12px}
.bar{height:10px;border-radius:5px;background:rgba(255,255,255,.5);overflow:hidden;margin-top:16px;display:none}
.bar i{display:block;height:100%;width:0;border-radius:5px;transition:width .4s;background:linear-gradient(90deg,rgba(70,165,150,.9),rgba(90,160,200,.9))}
#msg{margin-top:14px;font-size:15px;color:#33565c;min-height:22px}
table{width:100%;border-collapse:collapse;font-size:15px}
th{text-align:left;color:#5a6d72;font-weight:600;padding:10px 12px;border-bottom:1px solid rgba(255,255,255,.8)}
td{padding:11px 12px;border-bottom:1px solid rgba(255,255,255,.45)}
tr.fastest td{background:rgba(120,205,180,.28);font-weight:700}
.rank{color:#71848a}.empty{color:#71848a;text-align:center;padding:28px 0}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style></head><body>
<div class="glow g1"></div><div class="glow g2"></div><div class="glow g3"></div><div class="glow g4"></div>
<div class="wrap">
<div class="card"><h1>VPN 节点测速</h1>
<p class="sub">粘贴订阅链接，一键测全部节点的真实下载速度并排名。用自带内核，不需要打开 FlClash；请先关闭 FlClash 的系统代理和 TUN，避免流量绕两层测不准。</p>
<div class="row"><input id="url" type="password" placeholder="粘贴订阅链接（只在本机使用，不保存）" autocomplete="off"><button id="go">开始全测</button></div>
<p class="note">每节点最多下载 20 MB，24 个节点预计最多消耗约 480 MB 订阅流量。订阅链接不会写入任何文件。</p>
<div class="bar" id="bar"><i id="fill"></i></div><div id="msg"></div></div>
<div class="card"><table><thead><tr><th>#</th><th>节点</th><th>延迟</th><th>下载速度</th><th>成功率</th><th>状态</th></tr></thead>
<tbody id="rows"><tr><td colspan="6" class="empty">还没有结果，粘贴订阅链接后点「开始全测」</td></tr></tbody></table></div>
</div>
<script>
const $=id=>document.getElementById(id);let timer=null;
function render(s){
 $('msg').textContent=s.error?('出错：'+s.error):(s.message+(s.current?' 正在测：'+s.current:''));
 const running=['fetch','core','latency','download'].includes(s.phase);
 $('go').disabled=running;$('go').textContent=running?'测速中…':'开始全测';
 $('bar').style.display=s.total?'block':'none';
 if(s.total)$('fill').style.width=Math.round(s.done/s.total*100)+'%';
 if(s.results&&s.results.length){
  $('rows').innerHTML=s.results.map((r,i)=>'<tr class="'+(i===0&&r.mbps!=null?'fastest':'')+'"><td class="rank">'+(i+1)+'</td><td>'+r.name+'</td><td>'+(r.median_ms!=null?r.median_ms+' ms':'-')+'</td><td>'+(r.mbps!=null?r.mbps+' Mbps（'+r.mb_s+' MB/s）':'-')+'</td><td>'+(r.success_rate!=null?r.success_rate+'%':'-')+'</td><td>'+r.status+'</td></tr>').join('');
 }
 if(!running&&timer){clearInterval(timer);timer=null;}
}
async function poll(){const r=await fetch('/api/status');render(await r.json());}
$('go').onclick=async()=>{
 const url=$('url').value.trim();if(!url){$('msg').textContent='先粘贴订阅链接';return;}
 const r=await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url})});
 const d=await r.json();if(!d.ok){$('msg').textContent=d.error;return;}
 $('url').value='';timer=setInterval(poll,800);poll();
};
poll();
</script></body></html>"""
