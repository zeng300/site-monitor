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
6. 取证兜底（2026-12-29 补）：站点连接超时时 Chrome 会卡在等待网络被 kill、出不来图
   （12-29 12:04 wujietoushi 实盘即此情况，shots/ 为空）。现将截图超时压到 30s，
   截图失败时自动落一份同名 .txt 取证文件（DNS / TCP / curl 探测结果 + 本轮 findings），
   保证任何故障都留得下证据。
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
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


def capture_shot(url, slug, ts):
    """headless 截图，返回相对仓库根的路径（失败返回 None）。"""
    exe = _find_browser()
    if not exe:
        return None
    try:
        os.makedirs(SHOT_DIR, exist_ok=True)
        out = os.path.join(SHOT_DIR, f"{slug}_{ts}.png")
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
            "说明：headless 截图未取到（站点连接超时/加载挂起时 Chrome 不会落图），以本文件作为本轮取证。",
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
