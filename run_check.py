#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GitHub Actions 巡检入口：覆盖 check_sites.py 的推送与告警台账逻辑。

只影响 GitHub 侧（平台侧仍跑本地 check_sites.py），差异如下：
1. 推送通道只保留 ntfy；微信（Server酱）通道已于 2026-12-29 注销，不再调用。
   并把 cs.push_wechat 置为不可用的空实现，即使被误调也不会发出任何请求。
2. 告警标题统一加【GitHub】前缀，与平台侧【豆包】前缀区分。
3. 修复告警台账的恢复判定：原实现用「站点是否出现在本轮结果里」判断，
   而正常站点每轮都会出现在结果里，导致 active 告警永远无法转为已恢复
   （已造成 2026-12-29 07:04 迹源新站硬故障恢复后台账仍挂 active）。
   现改为「该站点本轮等级为 OK 才算恢复」，恢复后写入 resolved 并推一条已恢复。
4. 新增「节点劣化」升级判定：同一站点 3 小时内 HARD ≥2 次即升级告警（优先级 5）。
5. 新增故障取证：HARD 时用 headless Chrome 抓一张访客视角截图，存 shots/ 随仓库提交。
6. 截图改成真截屏（2026-12-29 二次改）：原 `--screenshot` 命令要等页面加载完成才落图，
   站点连接超时时 Chrome 卡在等网络被杀、出不来图（12-29 12:04 wujietoushi 实盘即此情况，
   shots/ 为空）。现改为经 DevTools 协议（CDP）连接本机 Chrome：发起导航后不等 load 完成，
   到点直接 Page.captureScreenshot 抓当前合成画面，任何状态下都能落一张真实 PNG。
   导航挂起时 Page.navigate 不回响应，故导航用「只发不收」；页面正文探针超时则跳过额外等待。
   CDP 通道本身不可用时退回老式 --screenshot；仍失败才写同名 .txt 网络探测取证。
"""
import base64
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timedelta

import check_sites as cs

PREFIX = "【GitHub】"

SHOT_DIR = os.path.join(cs.BASE_DIR, "shots")
HARD_HISTORY = os.path.join(cs.BASE_DIR, "hard_history.json")
ESCALATE_WINDOW_HOURS = 3
ESCALATE_HARD_COUNT = 2


def _find_browser():
    cands = [os.environ.get("CHROME_BIN"), "google-chrome", "google-chrome-stable",
             "chromium", "chromium-browser"]
    for b in cands:
        if b and shutil.which(b):
            return shutil.which(b)
    return None


def _slug(url):
    host = re.sub(r"^https?://", "", url or "").split("/")[0]
    return re.sub(r"[^0-9A-Za-z]+", "_", host).strip("_") or "site"


class _WS:
    """极简 WebSocket 客户端（仅用于连本机 Chrome 的 DevTools 端口，纯标准库）。"""

    def __init__(self, url, timeout=6):
        # ws://127.0.0.1:PORT/devtools/page/XXXX
        rest = url.split("://", 1)[1]
        hostport, path = rest.split("/", 1)
        host, port = hostport.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            "GET /%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, hostport, key)
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise IOError("ws handshake closed")
            buf += chunk
        head, self.buf = buf.split(b"\r\n\r\n", 1)
        if b"101" not in head.split(b"\r\n")[0]:
            raise IOError("ws handshake failed: %r" % head[:120])

    def send(self, text):
        payload = text.encode()
        n = len(payload)
        mask = os.urandom(4)
        if n < 126:
            hdr = struct.pack("!BB", 0x81, 0x80 | n)
        elif n < 65536:
            hdr = struct.pack("!BBH", 0x81, 0x80 | 126, n)
        else:
            hdr = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(hdr + mask + masked)

    def _read_exact(self, n):
        out = self.buf
        while len(out) < n:
            chunk = self.sock.recv(max(65536, n - len(out)))
            if not chunk:
                raise IOError("ws closed")
            out += chunk
        self.buf = out[n:]
        return out[:n]

    def recv(self):
        parts = []
        while True:
            b0, b1 = self._read_exact(2)
            fin = b0 & 0x80
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._read_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._read_exact(8))[0]
            masked = b1 & 0x80
            mask = self._read_exact(4) if masked else None
            data = self._read_exact(ln) if ln else b""
            if mask:
                data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
            parts.append(data)
            if fin:
                return b"".join(parts)

    def post(self, method, params=None):
        """只发不收：导航到挂起站点时 Page.navigate 不会回响应。"""
        self.send(json.dumps({"id": int(time.time() * 1000000) % 100000000,
                              "method": method, "params": params or {}}))

    def call(self, method, params=None, want_id=None, timeout=25):
        mid = want_id or int(time.time() * 1000) % 1000000
        self.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(self.recv().decode())
            if msg.get("id") == mid:
                return msg
        raise IOError("cdp timeout on %s" % method)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _cdp_shot(exe, url, out, wait_s=8, extra_wait_s=14):
    """真实截图：导航后等到时间点就抓当前画面，不等 load 完成。返回 (ok, info)。"""
    port = _free_port()
    prof = tempfile.mkdtemp(prefix="chr-")
    cmd = [exe, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
           "--hide-scrollbars", "--mute-audio", "--no-first-run", "--disable-extensions",
           "--window-size=1280,900", "--user-data-dir=" + prof,
           "--remote-debugging-port=%d" % port, "about:blank"]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ws = None
    try:
        wsurl = None
        for _ in range(120):
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d/json/list" % port, timeout=1) as r:
                    for t in json.loads(r.read().decode()):
                        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                            wsurl = t["webSocketDebuggerUrl"]
                            break
                if wsurl:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        if not wsurl:
            return False, {"error": "devtools 未就绪"}

        ws = _WS(wsurl)
        ws.call("Page.enable")
        try:
            ws.call("Emulation.setDeviceMetricsOverride",
                    {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
        except Exception:
            pass
        t0 = time.time()
        ws.post("Page.navigate", {"url": url})

        state = {}
        def probe():
            try:
                r = ws.call("Runtime.evaluate", {"expression":
                    "JSON.stringify({rs:document.readyState,t:document.title,"
                    "n:(document.body?document.body.innerText:'').length})",
                    "returnByValue": True}, timeout=6)
                return json.loads(r["result"]["result"]["value"])
            except Exception:
                return {}

        time.sleep(wait_s)
        state = probe()
        if state and not state.get("n"):
            time.sleep(extra_wait_s)
            state = probe() or state
        try:
            ws.call("Page.stopLoading", timeout=3)
        except Exception:
            pass
        res = ws.call("Page.captureScreenshot", {"format": "png", "fromSurface": True}, timeout=20)
        data = res.get("result", {}).get("data")
        if not data:
            return False, {"error": "capture 无数据", "state": state}
        raw = base64.b64decode(data)
        if len(raw) < 1000:
            return False, {"error": "截图过小 %d B" % len(raw), "state": state}
        with open(out, "wb") as f:
            f.write(raw)
        return True, {"bytes": len(raw), "elapsed": round(time.time() - t0, 1),
                      "readyState": state.get("rs"), "textLen": state.get("n"),
                      "title": (state.get("t") or "")[:40]}
    except Exception as e:  # noqa
        return False, {"error": "%s: %s" % (type(e).__name__, e)}
    finally:
        if ws:
            ws.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


LAST_SHOT_INFO = {}


def capture_shot(url, slug, ts):
    """真实截图：经 DevTools 协议到点抓当前画面，返回相对仓库根的路径（失败返回 None）。"""
    exe = _find_browser()
    if not exe:
        return None
    os.makedirs(SHOT_DIR, exist_ok=True)
    out = os.path.join(SHOT_DIR, f"{slug}_{ts}.png")
    ok, info = _cdp_shot(exe, url, out)
    LAST_SHOT_INFO.clear()
    LAST_SHOT_INFO.update(info if isinstance(info, dict) else {})
    if ok and os.path.exists(out) and os.path.getsize(out) > 2000:
        return os.path.join("shots", os.path.basename(out))
    # 兜底：CDP 通道不可用时退回老式 --screenshot
    try:
        cmd = [exe, "--headless=new", "--no-sandbox", "--disable-gpu",
               "--disable-dev-shm-usage", "--hide-scrollbars",
               "--window-size=1280,900", "--virtual-time-budget=6000",
               "--screenshot=" + out, url]
        subprocess.run(cmd, capture_output=True, timeout=30)
        if os.path.exists(out) and os.path.getsize(out) > 2000:
            return os.path.join("shots", os.path.basename(out))
    except Exception:  # noqa
        pass
    return None


def _probe_network(url):
    """对故障 URL 做 DNS / TCP / curl 三级探测，返回文本行列表（单步失败不影响整份取证）。"""
    from urllib.parse import urlparse
    lines = []
    try:
        u = urlparse(url)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 80)
    except Exception as e:  # noqa
        return [f"URL 解析异常：{type(e).__name__}: {e}"]

    ips = []
    try:
        t0 = time.time()
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        ips = sorted({i[4][0] for i in infos})
        lines.append(f"DNS 解析：成功 -> {', '.join(ips)}（{(time.time() - t0) * 1000:.0f} ms）")
    except Exception as e:  # noqa
        lines.append(f"DNS 解析：失败 {type(e).__name__}: {e}")

    for ip in ips[:3]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(8)
        t0 = time.time()
        try:
            s.connect((ip, port))
            lines.append(f"TCP {ip}:{port} 连通（{(time.time() - t0) * 1000:.0f} ms）")
        except Exception as e:  # noqa
            lines.append(f"TCP {ip}:{port} 失败 {type(e).__name__}（{(time.time() - t0) * 1000:.0f} ms）")
        finally:
            try:
                s.close()
            except Exception:  # noqa
                pass

    if shutil.which("curl"):
        try:
            p = subprocess.run(
                ["curl", "-sS", "-o", "/dev/null", "-L", "--max-time", "15",
                 "-A", cs.UA, "-w",
                 "http_code=%{http_code} time_total=%{time_total}s redirect=%{url_effective}",
                 url],
                capture_output=True, text=True, timeout=25)
            out = (p.stdout or "").strip()
            err = (p.stderr or "").strip().replace("\n", " ")[:200]
            lines.append(f"curl 探测：{out or '无输出'}"
                         + (f" | curl 退出码 {p.returncode}" if p.returncode else "")
                         + (f" | stderr {err}" if err else ""))
        except Exception as e:  # noqa
            lines.append(f"curl 探测：异常 {type(e).__name__}: {e}")
    else:
        lines.append("curl 探测：跳过（无 curl）")
    return lines


def write_evidence(r, slug, ts, now):
    """截图失败时落文本取证文件，返回相对仓库根的路径（失败返回 None）。"""
    try:
        os.makedirs(SHOT_DIR, exist_ok=True)
        out = os.path.join(SHOT_DIR, f"{slug}_{ts}.txt")
        lines = [
            "站点监测 · 故障取证",
            "=" * 40,
            f"站点：{r.get('name')}",
            f"URL：{r.get('url')}",
            f"等级：{r.get('level')}",
            f"检测时间：{now}（+8 为北京时间）",
            f"HTTP 状态码：{r.get('http_code')}",
            f"最终 URL：{r.get('final_url')}",
            f"本轮判定：{'；'.join(r.get('findings', [])) or '未记录'}",
            f"3 小时内硬故障次数：{r.get('hard_count_3h', 1)}"
            f"（历史时间点：{'、'.join(r.get('hard_ts', [])) or '-'}）",
            "",
            "说明：截图未取到（CDP 与 --screenshot 两条通道都失败），以本文件作为本轮取证。",
            "",
            "— 网络探测 —",
        ]
        lines += _probe_network(r.get("url") or "")
        lines += ["", "— 本轮原始结果 —", json.dumps(r, ensure_ascii=False, indent=2)]
        open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        return os.path.join("shots", os.path.basename(out))
    except Exception:  # noqa
        return None


def _evidence_line(r):
    p = r.get("shot")
    if not p:
        return "取证：截图未取到，文本取证也失败"
    if r.get("shot_kind") == "txt":
        return f"取证文件（截图未取到，已留文本证据）：{p}"
    if r.get("shot_blank"):
        return f"截图（白屏：页面未渲染出任何内容）：{p}"
    return f"截图：{p}"


def record_hard(name, detail, now_dt):
    """登记一次 HARD，返回 3 小时窗口内的次数与时间点。"""
    try:
        hist = json.load(open(HARD_HISTORY, encoding="utf-8"))
    except Exception:  # noqa
        hist = {}
    cutoff = now_dt - timedelta(hours=ESCALATE_WINDOW_HOURS)
    keep = []
    for it in hist.get(name, []):
        try:
            t = datetime.strptime(it.get("ts", ""), "%Y-%m-%d %H:%M:%S")
        except Exception:  # noqa
            continue
        if t >= cutoff:
            keep.append(it)
    keep.append({"ts": now_dt.strftime("%Y-%m-%d %H:%M:%S"), "detail": detail[:300]})
    hist[name] = keep
    try:
        json.dump(hist, open(HARD_HISTORY, "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
    except Exception:  # noqa
        pass
    return len(keep), [x["ts"] for x in keep]


def notify(title, msg):
    """仅 ntfy 单通道推送，返回 (是否成功, 说明)。"""
    if not title.startswith(("【豆包】", PREFIX)):
        title = PREFIX + title
    p = 5 if ("⚠️" in title or "🚨" in title or "硬故障" in title or "节点劣化" in title) else 4
    return cs.push_ntfy(title, msg, p)


def _enrich(r, now_dt):
    """给 HARD 结果补上升级判定与取证（截图优先，截图失败落文本取证）。"""
    if r.get("level") != "HARD":
        return
    cnt, ts_list = record_hard(r["name"], "；".join(r.get("findings", [])), now_dt)
    r["hard_count_3h"] = cnt
    r["hard_ts"] = ts_list
    if cnt >= ESCALATE_HARD_COUNT:
        r["escalation"] = {"label": "节点劣化", "count": cnt,
                           "window_hours": ESCALATE_WINDOW_HOURS}
    slug = _slug(r.get("url"))
    ts = now_dt.strftime("%Y%m%d_%H%M%S")
    shot = capture_shot(r.get("url"), slug, ts)
    if shot:
        r["shot"] = shot
        r["shot_kind"] = "png"
        if not LAST_SHOT_INFO.get("textLen"):
            r["shot_blank"] = True
    else:
        ev = write_evidence(r, slug, ts, now_dt.strftime("%Y-%m-%d %H:%M:%S UTC"))
        if ev:
            r["shot"] = ev
            r["shot_kind"] = "txt"


def _esc_body(r, now):
    e = r.get("escalation", {})
    lines = [
        "【升级告警·节点劣化】",
        f"站点：{r['name']}",
        f"URL：{r.get('url')}",
        f"判定：{e.get('window_hours')}小时窗口内第 {e.get('count')} 次硬故障（阈值 ≥2 次）",
        f"历史时间点：{'、'.join(r.get('hard_ts', []))}",
        f"本轮现象：{'；'.join(r.get('findings', []))}",
    ]
    if r.get("shot"):
        lines.append(_evidence_line(r))
    lines += [f"发现时间：{now}",
              "建议：优先怀疑 CDN/源站节点劣化，联系服务商或临时切换落地页，勿只当作网络抖动"]
    return "\n".join(lines)


def reconcile_alerts(results, now):
    now_dt = datetime.now()
    for r in results:
        _enrich(r, now_dt)

    st = cs.load_alerts()
    active = st.get("active", [])
    pushed, notes = [], []
    level = {r["name"]: r["level"] for r in results}

    for r in results:
        name = r["name"]
        if r["level"] == "OK":
            continue
        hit = next((a for a in active if a["site"] == name), None)
        if hit:
            hit["last_seen"] = now
            hit["rounds"] = hit.get("rounds", 1) + 1
            hit["level"] = r["level"]
            hit.pop("wechat_ok", None)
            if r.get("shot"):
                hit["last_shot"] = r["shot"]
            if r.get("escalation") and not hit.get("escalated"):
                ok, detail = notify(f"🚨节点劣化｜{name}｜3小时内第{r['escalation']['count']}次硬故障",
                                    _esc_body(r, now))
                hit["escalated"] = True
                pushed.append(f"{name}（升级·节点劣化）ntfy={ok}")
                notes.append(detail)
            else:
                notes.append(f"{name} 持续异常第 {hit['rounds']} 次，不重复推送")
            continue

        if r.get("escalation"):
            typ = "节点劣化"
            title = f"🚨节点劣化｜{name}｜3小时内第{r['escalation']['count']}次硬故障"
            body = _esc_body(r, now)
        else:
            typ = "硬故障" if r["level"] == "HARD" else "内容变化"
            title = f"⚠️站点告警｜{name}｜{typ}"
            body = "\n".join([
                f"站点：{name}",
                f"URL：{r.get('url')}",
                f"类型：{typ}",
                f"现象：{'；'.join(r.get('findings', [])) or '见脚本输出'}",
                _evidence_line(r),
                f"发现时间：{now}",
                "建议：立即人工打开页面确认，必要时暂停投放或切换落地页",
            ])
        ok, detail = notify(title, body)
        active.append({"site": name, "url": r.get("url"), "level": r["level"],
                       "first_seen": now, "last_seen": now, "rounds": 1,
                       "ntfy_ok": ok,
                       "escalated": bool(r.get("escalation")),
                       "last_shot": r.get("shot")})
        pushed.append(f"{name}（{typ}）ntfy={ok}")
        notes.append(detail)

    still = []
    for a in active:
        lv = level.get(a["site"])
        if lv != "OK":
            # 仍异常，或本轮未参与巡检（如站点已暂停监测）：保留台账，不判定恢复
            still.append(a)
            continue
        title = f"✅已恢复｜{a['site']}"
        body = "\n".join([f"站点：{a['site']}", f"URL：{a.get('url', '')}",
                          f"异常首次：{a.get('first_seen')}", f"恢复时间：{now}",
                          "当前状态：已回到基线"])
        ok, detail = notify(title, body)
        notes.append(f"{a['site']} 已恢复 ntfy={ok}")
        st.setdefault("resolved", []).append(dict(a, recovered_at=now))

    st["active"] = still
    cs.save_alerts(st)
    return pushed, notes


def _wechat_disabled(*args, **kwargs):
    """微信推送功能已注销（2026-12-29）：即使被误调用也不会发出任何请求。"""
    return False, "微信通道已注销"


cs.push_wechat = _wechat_disabled
cs.notify = notify
cs.reconcile_alerts = reconcile_alerts

if __name__ == "__main__":
    sys.exit(cs.main())
