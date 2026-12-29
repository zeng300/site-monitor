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
"""
import sys

import check_sites as cs

PREFIX = "【GitHub】"


def notify(title, msg):
    """仅 ntfy 单通道推送，返回 (是否成功, 说明)。"""
    if not title.startswith(("【豆包】", PREFIX)):
        title = PREFIX + title
    p = 5 if ("⚠️" in title or "硬故障" in title) else 4
    return cs.push_ntfy(title, msg, p)


def reconcile_alerts(results, now):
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
        ok, detail = notify(title, body)
        active.append({"site": name, "url": r.get("url"), "level": r["level"],
                       "first_seen": now, "last_seen": now, "rounds": 1,
                       "ntfy_ok": ok})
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
