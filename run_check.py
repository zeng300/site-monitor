#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GitHub Actions 巡检入口。

作用：给本侧发出的告警标题统一加【GitHub】前缀，与豆包平台侧任务推送的
【豆包】前缀区分开（两边可能同时报同一故障）。
其余逻辑全部复用 check_sites.py，不改动其判定规则。
"""
import sys

import check_sites as cs

_orig_notify = cs.notify


def notify(title, msg):
    if not title.startswith(("【豆包】", "【GitHub】")):
        title = "【GitHub】" + title
    return _orig_notify(title, msg)


cs.notify = notify

if __name__ == "__main__":
    sys.exit(cs.main())
