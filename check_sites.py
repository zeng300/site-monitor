#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""站点巡检（GitHub Actions 版）。退出码恒为 0，状态看 run_log.jsonl。"""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile, time
import urllib.request, urllib.parse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_FILE = os.path.join(BASE_DIR, "baseline.json")
ITUNES_STATE = os.path.join(BASE_DIR, "appstore_state.json")
ALERT_STATE = os.path.join(BASE_DIR, "alert_state.json")
RUN_LOG = os.path.join(BASE_DIR, "run_log.jsonl")

NTFY_TOPIC = "yzs-monitor-9x4k7qp2wd"

BLOCK_PATTERNS = [
    "此 App 不可用", "不再提供此 App", "已从 App Store 移除", "无法连接 App Store",
    "域名已过期", "域名过期", "网站被拦截", "危险网站", "访问被拒绝", "该网站暂时无法访问",
    "未备案", "备案信息", "主机已到期", "空间已到期", "账户已欠费", "This domain", "suspended",
    "Account Suspended", "domain for sale", "域名出售", "404 Not Found", "502 Bad Gateway",
]

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

# —— 跨境链路加固（2027-01-01）——
# 三个落地页共用同一台百度云加速节点（国内实测均解析到 42.81.31.35）。
# 用 --resolve 固定 IP 可跳过跨境 DNS 冷解析抖动；若连接层失败（解析/建连/TLS 握手），
# 自动回落真实 DNS 再试，避免节点换 IP 后误报成站点故障。
PIN_IP_ENABLED = True
NODE_IP = "42.81.31.35"
PIN_IP = {h: NODE_IP for h in ("wvwpcly.lengyankj.com",
                               "wvwwj.wujietoushi.com",
                               "wvwpc.hongzhiapp.com")}

# curl -w 模板：状态码与最终 URL + 分段耗时（毫秒级由 _parse_timing 换算）
TIMING_FMT = ("%{http_code} %{url_effective}\t%{time_namelookup}\t%{time_connect}\t"
              "%{time_appconnect}\t%{time_starttransfer}\t%{time_total}\t"
              "%{size_download}\t%{remote_ip}")


def normalize(html):
    t = re.sub(r"<script.*?</script>|<style.*?</style>", " ", html, flags=re.S | re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def _add_note(r, s):
    old = (r.get("note") or "").strip()
    r["note"] = (old + "；" + s) if old else s


def _pin_args(url):
    """落地页走固定 IP：返回 curl 的 --resolve 参数（无需固定时返回空列表）。"""
    if not PIN_IP_ENABLED:
        return []
    try:
        u = urllib.parse.urlparse(url)
        host = (u.hostname or "").lower()
        ip = PIN_IP.get(host)
        if not ip:
            return []
        port = u.port or (443 if u.scheme == "https" else 80)
        return ["--resolve", "%s:%d:%s" % (host, port, ip)]
    except Exception:
        return []


def _parse_timing(s):
    """解析 curl -w 输出为计时字典（dns/conn/tls/ttfb 换算成毫秒）。"""
    t = {}
    parts = (s or "").split("\t")
    try:
        code_s, final_url = parts[0].split(" ", 1)
        t["final_url"] = final_url
        if code_s.isdigit():
            t["code"] = int(code_s)
        for key, raw in zip(("dns_ms", "conn_ms", "tls_ms", "ttfb_ms"), parts[1:5]):
            try:
                t[key] = int(float(raw) * 1000)
            except Exception:
                pass
        try:
            t["total_s"] = round(float(parts[5]), 3)
        except Exception:
            pass
        try:
            t["size"] = int(float(parts[6]))
        except Exception:
            pass
        if len(parts) > 7:
            t["ip"] = parts[7].strip()
    except Exception:
        pass
    return t


def fetch(url, timeout, retries):
    """抓取页面，返回 (code, final_url, body, err, timings)。"""
    last_err, code, final_url, body = None, None, url, ""
    timings = {}
    pin = PIN_IP_ENABLED
    for i in range(retries):
        tmp = tempfile.mktemp(suffix=".html")
        cmd = ["curl", "-sL", "--compressed", "--ipv4", "--max-time", str(timeout),
               "-A", UA, "-H", "Accept-Language: zh-CN,zh;q=0.9",
               "-o", tmp, "-w", TIMING_FMT]
        pinned = _pin_args(url) if pin else []
        cmd += pinned + [url]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
            meta = (out.stdout or "").strip()
            if meta:
                t = _parse_timing(meta)
                if t:
                    t["pinned_ip"] = bool(pinned)
                    timings = t
                    code = t.get("code")
                    final_url = t.get("final_url") or url
            if os.path.exists(tmp):
                body = open(tmp, "rb").read().decode("utf-8", "ignore")
                os.remove(tmp)
            if code:
                return code, final_url, body, None, timings
            last_err = "curl 返回码 %s" % out.returncode
            if pinned and out.returncode in (6, 7, 28, 35):
                # 固定 IP 可能已失效（节点换 IP），回落真实 DNS 再试
                pin = False
                timings["dns_fallback"] = True
                last_err += "（固定 IP 未通，回落真实 DNS 重试）"
        except Exception as e:
            last_err = "%s: %s" % (type(e).__name__, e)
        time.sleep(2 * (i + 1))
    return code, final_url, body, last_err or "请求失败", timings


def fetch_json(url, timeout, retries):
    last_err, code, body = None, None, ""
    for i in range(retries):
        tmp = tempfile.mktemp(suffix=".json")
        cmd = ["curl", "-sL", "--compressed", "--ipv4", "--max-time", str(timeout), "-A", UA,
               "-H", "Accept: application/json", "-o", tmp, "-w", "%{http_code}", url]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
            s = (out.stdout or "").strip()
            code = int(s) if s.isdigit() else None
            if os.path.exists(tmp):
                body = open(tmp, "rb").read().decode("utf-8", "ignore")
                os.remove(tmp)
            if code and code < 400:
                try:
                    return code, json.loads(body), None
                except Exception as e:
                    last_err = f"接口返回非 JSON：{e}"
            else:
                last_err = f"HTTP {code}"
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
        time.sleep(2 * (i + 1))
    return code, None, last_err or "请求失败"


def check_itunes(item, timeout, retries):
    r = {"name": item["name"], "url": item["url"], "findings": [], "level": "OK", "check_mode": "itunes_api"}
    code, data, err = fetch_json(item["api"], timeout, retries)
    r["http_code"] = code
    if err or data is None:
        r["level"] = "HARD"
        r["findings"].append(f"App 信息接口无法访问（重试{retries}次）：{err}")
        return r

    cnt = data.get("resultCount", 0)
    r["result_count"] = cnt
    if not cnt:
        r["level"] = "HARD"
        r["findings"].append("resultCount=0：App 已从 App Store 下架 / 该地区不可见")
        return r

    info = data["results"][0]
    r["track_name"] = info.get("trackName")
    r["seller"] = info.get("sellerName")
    r["version"] = info.get("version")
    base = item.get("baseline", {})

    if info.get("trackName") != base.get("track_name"):
        r["level"] = "HARD"
        r["findings"].append(f"App 名称变更：「{info.get('trackName')}」（基线「{base.get('track_name')}」）")
    if info.get("sellerName") != base.get("seller_name"):
        r["level"] = "HARD"
        r["findings"].append(f"开发者变更：「{info.get('sellerName')}」（基线「{base.get('seller_name')}」）")
    if base.get("price") is not None and info.get("price") != base.get("price"):
        if r["level"] == "OK":
            r["level"] = "SOFT"
        r["findings"].append(f"价格变更：{info.get('price')}（基线 {base.get('price')}）")

    st = {}
    try:
        st = json.load(open(ITUNES_STATE, encoding="utf-8"))
    except Exception:
        pass
    ver = info.get("version")
    if ver and ver != st.get("version"):
        if st.get("version"):
            r["findings"].append(f"版本已更新 {st['version']} → {ver}（{str(info.get('currentVersionReleaseDate'))[:10]}，正常发版，仅记录）")
        try:
            json.dump({"version": ver, "release_date": info.get("currentVersionReleaseDate"),
                       "updated_at": time.strftime("%Y-%m-%d %H:%M:%S")},
                      open(ITUNES_STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        except Exception:
            pass
    return r


def _post(url, data, headers, timeout=15):
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "ignore")


def push_ntfy(title, msg, priority=4):
    try:
        payload = json.dumps({"topic": NTFY_TOPIC, "title": title, "message": msg,
                              "priority": priority, "tags": ["warning"]}).encode("utf-8")
        _post("https://ntfy.sh/", payload, {"Content-Type": "application/json"})
        return True, "ntfy ok"
    except Exception as e:
        return False, f"ntfy 失败：{type(e).__name__}: {e}"


def push_wechat(title, msg):
    key = os.environ.get("SERVERCHAN_SENDKEY", "").strip()
    if not key:
        return False, "未配置 SERVERCHAN_SENDKEY，跳过微信"
    m = re.match(r"^sctp(\d+)t", key)
    if not m:
        return False, "SERVERCHAN_SENDKEY 格式不正确"
    try:
        body = urllib.parse.urlencode({"title": title, "desp": msg}).encode()
        out = _post(f"https://{m.group(1)}.push.ft07.com/send/{key}.send", body,
                    {"Content-Type": "application/x-www-form-urlencoded"})
        ok = '"code":0' in out.replace(" ", "")
        return ok, out[:200]
    except Exception as e:
        return False, f"微信推送失败：{type(e).__name__}: {e}"


def notify(title, msg):
    p = 5 if ("⚠️" in title or "硬故障" in title) else 4
    ok1, m1 = push_ntfy(title, msg, p)
    ok2, m2 = push_wechat(title, msg)
    return ok1, ok2, f"{m1} | {m2}"


def load_alerts():
    try:
        return json.load(open(ALERT_STATE, encoding="utf-8"))
    except Exception:
        return {"active": [], "resolved": []}


def save_alerts(st):
    st["resolved"] = st.get("resolved", [])[-20:]
    try:
        json.dump(st, open(ALERT_STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    except Exception:
        pass


def reconcile_alerts(results, now):
    st = load_alerts()
    active = st.get("active", [])
    pushed, notes = [], []
    seen = set()

    for r in results:
        name = r["name"]
        if r["level"] == "OK":
            continue
        seen.add(name)
        hit = next((a for a in active if a["site"] == name), None)
        if hit:
            hit["last_seen"] = now
            hit["rounds"] = hit.get("rounds", 1) + 1
            notes.append(f"{name} 持续异常第 {hit['rounds']} 次，不重复推送")
            continue
        typ = "硬故障" if r["level"] == "HARD" else "内容变化"
        title = f"⚠️站点告警｜{name}｜{typ}"
        body = "\n".join([
            f"站点：{name}",
            f"URL：{r.get('url')}",
            f"类型：{typ}",
            f"现象：{'；'.join(r.get('findings', [])) or '见脚本输出'}",
            f"发现时间：{now}",
            "建议：立即人工打开页面确认，必要时暂停投放或切换落地页",
        ])
        ok1, ok2, detail = notify(title, body)
        active.append({"site": name, "url": r.get("url"), "level": r["level"],
                       "first_seen": now, "last_seen": now, "rounds": 1,
                       "ntfy_ok": ok1, "wechat_ok": ok2})
        pushed.append(f"{name}（{typ}）ntfy={ok1} 微信={ok2}")
        notes.append(detail)

    still = []
    for a in active:
        if any(r["name"] == a["site"] for r in results):
            still.append(a)
            continue
        title = f"✅已恢复｜{a['site']}"
        body = "\n".join([f"站点：{a['site']}", f"URL：{a.get('url','')}",
                          f"异常首次：{a.get('first_seen')}", f"恢复时间：{now}",
                          "当前状态：已回到基线"])
        notify(title, body)
        st.setdefault("resolved", []).append(dict(a, recovered_at=now))

    st["active"] = still
    save_alerts(st)
    return pushed, notes


def _append_run_log(summary):
    try:
        rec = {
            "checked_at": summary["checked_at"],
            "overall": summary["overall"],
            "counts": summary["counts"],
            "sites": [
                {"name": r.get("name"), "level": r.get("level"), "http_code": r.get("http_code"),
                 "text_len": r.get("text_len"), "version": r.get("version"),
                 "findings": r.get("findings", []), "note": r.get("note", ""),
                 "timing": r.get("timing"), "recheck": r.get("recheck")}
                for r in summary["results"]
            ],
        }
        with open(RUN_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=int, default=25)
    ap.add_argument("--retries", type=int, default=3)
    ap.add_argument("--no-notify", action="store_true")
    args = ap.parse_args()

    base = json.load(open(BASE_FILE, encoding="utf-8"))
    results = []
    for item in base["sites"]:
        if item.get("enabled", True) is False:
            continue
        name, url = item["name"], item["url"]
        if item.get("check_mode") == "itunes_api":
            results.append(check_itunes(item, args.timeout, args.retries))
            continue
        r = {"name": name, "url": url, "findings": [], "level": "OK"}
        code, final_url, body, err, timings = fetch(url, args.timeout, args.retries)
        r.update(http_code=code, final_url=final_url)
        if timings:
            r["timing"] = timings

        if err or code is None:
            r["level"] = "HARD"
            r["findings"].append(f"无法访问（重试{args.retries}次）：{err}")
        elif code >= 400:
            r["level"] = "HARD"
            r["findings"].append(f"HTTP {code}")
        else:
            text = normalize(body)
            # 正文骤短复核：< 基线 30% 时当场再抓一次，两次都短才按原规则判定
            short_th = int(float(item.get("text_len") or 0) * 0.3)
            if short_th and len(text) < short_th:
                first_len = len(text)
                time.sleep(3)
                c2, fu2, b2, err2, t2 = fetch(url, args.timeout, args.retries)
                second_len = len(normalize(b2)) if (c2 and b2) else 0
                r["recheck"] = {"first_len": first_len, "second_len": second_len,
                                "verdict": "两次均偏短（需人工确认）", "timing2": t2}
                if second_len >= short_th:
                    body = b2
                    text = normalize(b2)
                    r["recheck"]["verdict"] = "传输截断（复核已恢复）"
                    _add_note(r, "首次正文仅 %d 字，复核恢复到 %d 字，判为传输截断，不计为内容变化"
                              % (first_len, second_len))
                else:
                    _add_note(r, "正文两次均偏短（%d / %d 字），按原规则判定"
                              % (first_len, second_len))
            r["text_len"] = len(text)
            r["md5"] = hashlib.md5(text.encode()).hexdigest()[:12]
            title = (re.findall(r"<title[^>]*>(.*?)</title>", body, re.S | re.I) or [""])[0].strip()
            r["title"] = title

            host = re.sub(r"^https?://", "", final_url).split("/")[0].lower()
            allow = [h.lower() for h in item.get("allow_hosts", [])]
            if allow and not any(host.endswith(h) for h in allow):
                r["level"] = "HARD"
                r["findings"].append(f"跳转到白名单外域名：{host}")

            hits = [p for p in BLOCK_PATTERNS if p.lower() in body.lower()]
            if hits:
                r["level"] = "HARD"
                r["findings"].append("命中拦截/失效页特征：" + "、".join(hits[:4]))

            for kw in item.get("must_titles", []):
                if kw not in title:
                    r["level"] = "HARD" if item.get("title_is_hard") else r["level"]
                    r["findings"].append(f"标题不含预期关键词「{kw}」（当前：{title[:40]}）")

            missing = [kw for kw in item.get("must_keywords", []) if kw not in body]
            if missing:
                r["level"] = "HARD" if item.get("keyword_is_hard") else r["level"]
                r["findings"].append("正文缺失关键内容：" + "、".join(missing))

            lo, hi = item.get("text_len_range", [0, 10 ** 9])
            if not (lo <= len(text) <= hi) and r["level"] == "OK":
                r["level"] = "SOFT"
                r["findings"].append(f"正文体量异常：{len(text)} 字（基线 {lo}~{hi}）")
            elif r["md5"] != item.get("md5") and r["md5"] in item.get("alt_md5", []) and r["level"] == "OK":
                _add_note(r, "命中已知变体指纹（CDN 多版本并存），不计为内容变化")
            elif r["md5"] != item.get("md5") and r["level"] == "OK":
                r["level"] = "SOFT"
                r["findings"].append("正文指纹与基线不一致（内容有改动）")
        results.append(r)

    hard = [r for r in results if r["level"] == "HARD"]
    soft = [r for r in results if r["level"] == "SOFT"]
    summary = {
        "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "overall": "HARD" if hard else ("SOFT" if soft else "OK"),
        "counts": {"hard": len(hard), "soft": len(soft), "ok": len(results) - len(hard) - len(soft)},
        "results": results,
    }

    if not args.no_notify:
        pushed, notes = reconcile_alerts(results, time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()))
        if pushed:
            summary["notify"] = {"pushed": pushed, "notes": notes}

    _append_run_log(summary)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"巡检时间 {summary['checked_at']} | 总体：{summary['overall']}")
        for r in results:
            print(f"[{r['level']}] {r['name']}  HTTP={r.get('http_code')}  "
                  f"len={r.get('text_len','-')}  {str(r.get('title',''))[:30]}")
            for f in r["findings"]:
                print("      · " + f)
        for p in summary.get("notify", {}).get("pushed", []):
            print("  推送：" + p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
