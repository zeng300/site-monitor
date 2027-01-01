#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""异常触发的分钟级复测（watch mode），由 workflow 在 run_check.py 之后调用。

背景：主巡检每小时一轮，能发现"挂没挂"，但抓不到"几分钟自愈"的短故障，也量不出
持续时长。GitHub cron 最小粒度 5 分钟且常延迟，不能拿它做分钟级检测；所以在同一个
job 内、发现异常后自己复测。

行为：
  1. 读 run_log.jsonl 最后一条，若存在 curl 28 形态的硬故障才继续，否则直接退出；
  2. 按 1/2/3/4/5/7/10/15/20/30 分钟复测异常站，单次 --connect-timeout 5 --max-time 10；
  3. 每 5 分钟顺带打一次同节点对照站，用来证明"故障限于单站"（报障关键证据）；
  4. 恢复即停，产出 incidents/<host>_<utc>.json|.md（首次失败/最后失败/恢复时间/
     持续时长/成功失败次数/逐次分段耗时/对照站结果）；
  5. 恢复时只推一条 ntfy 轻提示，并把台账该条闭环，避免下一轮重复推"已恢复"。

用法：
  python3 follow_watch.py                       # 追 run_log 末条里的 curl 28 故障
  python3 follow_watch.py --max-minutes 20      # 缩短上限
  python3 follow_watch.py --offsets 1,2,3       # 自定义时间点（分钟）
  python3 follow_watch.py --dry-run             # 只判定要不要追踪，不等待
"""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile, time
import urllib.parse

import check_sites as cs


def _fmt_off(o):
    """分钟点显示：整分钟不带小数点。"""
    return str(int(o)) if float(o).is_integer() else ("%g" % o)


def _now_pair():
    """返回 (UTC 串, 北京时间串)。"""
    t = time.time()
    return (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + "Z",
            time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t + 8 * 3600)))


def probe(url, timeout=10, connect_timeout=5):
    """单次轻量探测：状态码 + 分段耗时 + remote_ip + 正文体量/标题/指纹。"""
    ts_utc, ts_bj = _now_pair()
    rec = {"ts_utc": ts_utc, "ts_bj": ts_bj, "url": url}
    tmp = tempfile.mktemp(suffix=".html")
    cmd = ["curl", "-sS", "--compressed", "--ipv4",
           "--connect-timeout", str(connect_timeout), "--max-time", str(timeout),
           "-A", cs.UA, "-H", "Accept-Language: zh-CN,zh;q=0.9",
           "-o", tmp, "-w", cs.TIMING_FMT]
    pinned = cs._pin_args(url)
    cmd += pinned + [url]
    err = ""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 8)
        rec["curl_exit"] = out.returncode
        meta = (out.stdout or "").strip()
        t = cs._parse_timing(meta) if meta else {}
        if "code" in t:
            rec["http_code"] = t["code"]
        for k in ("final_url", "dns_ms", "conn_ms", "tls_ms", "ttfb_ms", "total_s", "size", "ip"):
            if k in t:
                rec[k] = t[k]
        rec["pinned_ip"] = bool(pinned)
        stderr = (out.stderr or "").strip().splitlines()
        err = stderr[0][:160] if stderr else ""
    except Exception as e:
        rec["curl_exit"] = -1
        err = "%s: %s" % (type(e).__name__, str(e)[:80])
    if os.path.exists(tmp):
        raw = open(tmp, "rb").read()
        os.remove(tmp)
        rec["body_bytes"] = len(raw)
        text = cs.normalize(raw.decode("utf-8", "ignore"))
        rec["text_len"] = len(text)
        if text:
            rec["md5"] = hashlib.md5(text.encode()).hexdigest()[:12]
        rec["title"] = (re.findall(r"<title[^>]*>(.*?)</title>",
                                   raw.decode("utf-8", "ignore"), re.S | re.I) or [""])[0].strip()[:60]
    if err:
        rec["curl_error"] = err
    code = rec.get("http_code")
    rec["ok"] = bool(rec.get("curl_exit") == 0 and code and code < 400)
    return rec


def pick_control(target, base):
    """挑同节点的另一个落地页作对照（固定 IP 名单内的站点）。"""
    for item in base.get("sites", []):
        if item.get("check_mode") == "itunes_api" or item.get("enabled", True) is False:
            continue
        if item.get("url") == target.get("url"):
            continue
        host = (urllib.parse.urlparse(item["url"]).hostname or "").lower()
        if cs.PIN_IP.get(host):
            return item
    return None


def last_round_targets(log_path=None):
    """读 run_log 末条，返回 curl 28 形态的硬故障站点列表。"""
    log_path = log_path or os.path.join(cs.BASE_DIR, "run_log.jsonl")
    if not os.path.exists(log_path):
        return []
    last = None
    with open(log_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                last = line
    if not last:
        return []
    try:
        rec = json.loads(last)
    except Exception:
        return []
    out = []
    for s in rec.get("sites", []):
        if str(s.get("level", "")).upper() != "HARD":
            continue
        txt = " ".join(s.get("findings") or [])
        if "28" in txt or "无法访问" in txt:
            out.append(s)
    return out


def write_incident(inc):
    d = os.path.join(cs.BASE_DIR, "incidents")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        return None
    stamp = re.sub(r"[^0-9]", "", inc["first_failure_utc"])[:14]
    host = re.sub(r"[^0-9A-Za-z]+", "_", (urllib.parse.urlparse(inc["url"]).hostname or "site"))
    name = "%s_%s" % (host, stamp)
    jpath = os.path.join(d, name + ".json")
    try:
        json.dump(inc, open(jpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    except Exception:
        return None
    lines = ["# 故障追踪记录｜%s" % inc["site"], "",
             "- URL：%s" % inc["url"],
             "- 首次失败（主巡检）：%s（北京 %s）" % (inc["first_failure_utc"], inc["first_failure_bj"]),
             "- 最后失败：%s（北京 %s）" % (inc.get("last_failure_utc") or "-", inc.get("last_failure_bj") or "-"),
             "- 恢复时间：%s（北京 %s）" % (inc.get("recovered_at_utc") or "未恢复", inc.get("recovered_at_bj") or "-"),
             "- 持续时长：%s" % inc["duration_human"],
             "- 复测：成功 %d / 失败 %d（时间点 %s 分钟）"
             % (inc["ok_count"], inc["fail_count"], "，".join(_fmt_off(o) for o in inc["offsets"])),
             "- 同节点对照站：%s（%s）" % (inc.get("control_site") or "未取到",
                                      "全程正常" if inc.get("control_all_ok") else
                                      ("存在异常" if inc.get("control_all_ok") is False else "未测")),
             "", "## 复测明细", "",
             "| 北京time | curl | HTTP | dns | conn | tls | ttfb | total | ip | 字节 | 字数 |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for p in inc["probes"]:
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            p["ts_bj"], p.get("curl_exit"), p.get("http_code", "-"), p.get("dns_ms", "-"),
            p.get("conn_ms", "-"), p.get("tls_ms", "-"), p.get("ttfb_ms", "-"),
            p.get("total_s", "-"), p.get("ip", "-"), p.get("body_bytes", "-"), p.get("text_len", "-")))
    if inc.get("controls"):
        lines += ["", "## 同节点对照站（同一时刻另一域名）", "",
                  "| 北京time | 对照站 | HTTP | 字数 |", "|---|---|---|---|"]
        for c in inc["controls"]:
            lines.append("| %s | %s | %s | %s |" % (c["ts_bj"], c.get("control_site", "-"),
                                                    c.get("http_code", "-"), c.get("text_len", "-")))
    try:
        open(os.path.join(d, name + ".md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    except Exception:
        pass
    return jpath


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-minutes", type=int, default=30)
    ap.add_argument("--offsets", default="1,2,3,4,5,7,10,15,20,30")
    ap.add_argument("--control-every", type=int, default=5)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-notify", action="store_true")
    args = ap.parse_args()

    try:
        offsets = sorted(float(x) for x in args.offsets.split(",") if x.strip())
    except Exception:
        offsets = [1, 2, 3, 4, 5, 7, 10, 15, 20, 30]
    offsets = [o for o in offsets if o <= args.max_minutes]

    targets = last_round_targets()
    if not targets:
        print("follow: 上一轮无 curl 28 类硬故障，跳过追踪")
        return 0

    base = json.load(open(cs.BASE_FILE, encoding="utf-8"))
    url_map = {i["name"]: i.get("url") for i in base.get("sites", [])}
    targets = [dict(t, url=url_map.get(t["name"])) for t in targets]
    targets = [t for t in targets if t.get("url")]
    if not targets:
        print("follow: 末条硬故障站点在 baseline 中找不到对应 URL，跳过")
        return 0
    if args.dry_run:
        print("follow: 待追踪 %d 站：%s" % (len(targets), "、".join(t["name"] for t in targets)))
        return 0

    start = time.time()
    for t in targets:
        control = pick_control(t, base)
        first_utc, first_bj = _now_pair()
        inc = {"site": t["name"], "url": t["url"], "offsets": offsets,
               "first_failure_utc": first_utc, "first_failure_bj": first_bj,
               "probes": [], "controls": [], "ok_count": 0, "fail_count": 0,
               "control_site": control["name"] if control else None,
               "main_round_http_code": t.get("http_code")}
        recovered = False
        for off in offsets:
            wait = start + off * 60 - time.time()
            if wait > 0:
                time.sleep(wait)
            p = probe(t["url"])
            p["offset_min"] = off
            inc["probes"].append(p)
            if p["ok"]:
                inc["ok_count"] += 1
                inc["recovered_at_utc"], inc["recovered_at_bj"] = p["ts_utc"], p["ts_bj"]
                recovered = True
                break
            inc["fail_count"] += 1
            inc["last_failure_utc"], inc["last_failure_bj"] = p["ts_utc"], p["ts_bj"]
            if control and off >= args.control_every:
                c = probe(control["url"])
                c["control_site"] = control["name"]
                c["offset_min"] = off
                inc["controls"].append(c)

        if recovered:
            dur = max(0.0, time.time() - start)
            inc["duration_s"] = int(dur)
            inc["duration_human"] = "约 %d 分 %d 秒" % (dur // 60, dur % 60)
        else:
            inc["duration_s"] = int(min((time.time() - start) / 60.0, args.max_minutes) * 60)
            inc["duration_human"] = "≥ %d 分钟未恢复（追踪上限，转入下一轮主巡检）" % args.max_minutes
        inc["recovered"] = recovered
        inc["control_all_ok"] = (all(c["ok"] for c in inc["controls"]) if inc["controls"] else None)
        inc["record"] = write_incident(inc)

        print("追踪：%s 首次失败 %s → %s，持续 %s（成功 %d / 失败 %d）记录 %s"
              % (inc["site"], inc["first_failure_bj"], inc.get("recovered_at_bj") or "未恢复",
                 inc["duration_human"], inc["ok_count"], inc["fail_count"], inc["record"]))

        # 恢复：推一条轻提示，并把台账闭环（避免下一轮重复推"已恢复"）
        if recovered:
            try:
                if not args.no_notify:
                    cs.push_ntfy("✅已恢复｜" + inc["site"],
                                 "\n".join([f"站点：{inc['site']}", f"URL：{inc['url']}",
                                            f"首次失败：{inc['first_failure_bj']}（北京）",
                                            f"恢复时间：{inc['recovered_at_bj']}（北京）",
                                            f"持续时长：{inc['duration_human']}",
                                            f"复测：成功 {inc['ok_count']} / 失败 {inc['fail_count']}"]),
                                 4)
                st = cs.load_alerts()
                still = []
                for a in st.get("active", []):
                    if a.get("site") == inc["site"] and a.get("url") == inc["url"]:
                        st.setdefault("resolved", []).append(dict(a,
                                     recovered_at=inc["recovered_at_utc"].replace("Z", " UTC"),
                                                                  duration_s=inc["duration_s"]))
                    else:
                        still.append(a)
                st["active"] = still
                cs.save_alerts(st)
            except Exception as e:
                print("follow: 恢复处理异常 %s: %s" % (type(e).__name__, e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
