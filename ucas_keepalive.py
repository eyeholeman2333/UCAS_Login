#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UCAS 校园网保活守护脚本
定时检测外网连通性，掉线则自动调用 ucas_srun_login.login() 重新登录。

用法：
  python3 ucas_keepalive.py                # 默认每 30 秒检测一次
  python3 ucas_keepalive.py --interval 60  # 自定义检测间隔（秒）

后台常驻：
  nohup python3 ucas_keepalive.py > keepalive.log 2>&1 &
"""

import argparse
import sys
import time
from datetime import datetime

import requests
import urllib3

import ucas_srun_login as srun

urllib3.disable_warnings()

# 用 generate_204 这类“探针”地址判断是否真正联通外网：
# 真正联通时返回 204 且无重定向；被 portal 劫持时会 200/302 跳到登录页。
CHECK_URLS = [
    "http://www.gstatic.com/generate_204",
    "http://connect.rom.miui.com/generate_204",
    "http://edge.microsoft.com/captiveportal/generate_204",
]


def log(msg):
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}", flush=True)


def is_online(timeout=5):
    for url in CHECK_URLS:
        try:
            r = requests.get(url, timeout=timeout, allow_redirects=False, verify=False)
            if r.status_code == 204:
                return True
            # 有内容或发生跳转，说明被认证门户拦截 = 未联网
            if r.status_code in (200, 301, 302, 307) and (
                r.text or "Location" in r.headers
            ):
                return False
        except requests.RequestException:
            continue
    return False


def ensure_login(max_retries=3):
    for attempt in range(1, max_retries + 1):
        log(f"尝试登录（第 {attempt}/{max_retries} 次）...")
        try:
            if srun.login():
                return True
        except Exception as e:
            log(f"登录异常: {e}")
        time.sleep(5)
    return False


def main():
    parser = argparse.ArgumentParser(description="UCAS 校园网保活守护")
    parser.add_argument(
        "--interval", type=int, default=30, help="检测间隔秒数（默认 30）"
    )
    parser.add_argument(
        "--check-timeout", type=int, default=5, help="单次连通性检测超时秒数（默认 5）"
    )
    args = parser.parse_args()

    log("=" * 50)
    log(f"UCAS 校园网保活守护启动，检测间隔 {args.interval}s")
    log(f"账号: {srun.USERNAME}")
    log("=" * 50)

    while True:
        try:
            if is_online(timeout=args.check_timeout):
                log("✓ 在线")
            else:
                log("✗ 检测到掉线，开始重新登录")
                if ensure_login():
                    time.sleep(3)
                    log("✓ 重新登录后已联网" if is_online() else "⚠ 登录返回成功但仍未联通，下个周期重试")
                else:
                    log("⚠ 多次登录失败，下个周期重试")
            time.sleep(args.interval)
        except KeyboardInterrupt:
            log("收到中断信号，退出守护。")
            sys.exit(0)
        except Exception as e:
            log(f"主循环异常: {e}，{args.interval}s 后继续")
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
