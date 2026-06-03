#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UCAS 校园网深澜认证登录脚本
适配 portal.ucas.ac.cn

加密算法对齐 srun（深澜）官方前端 JS：
  - 密码: HMAC-MD5(password, key=token)
  - info: {SRBX1} + 自定义 base64( xencode(json, token) )  (xxtea 变体)
  - chksum: SHA1(token+username+token+hmd5+token+ac_id+token+ip+token+n+token+type+token+info)
"""

import requests
import json
import hashlib
import hmac
import time
import math
import re
import sys
import urllib3

urllib3.disable_warnings()

# ==================== 修改这里 ====================
USERNAME = ""
PASSWORD = ""
AC_ID = "1"
N = "200"
TYPE = "1"
# =================================================

INIT_URL = "https://portal.ucas.ac.cn"
GET_CHALLENGE_API = "https://portal.ucas.ac.cn/cgi-bin/get_challenge"
SRUN_PORTAL_API = "https://portal.ucas.ac.cn/cgi-bin/srun_portal"

# 深澜专用 base64 字母表
_PADCHAR = "="
_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"


# ---------- xencode (xxtea 变体) ----------
def _ordat(msg, idx):
    return ord(msg[idx]) if len(msg) > idx else 0


def _sencode(msg, key):
    l = len(msg)
    pwd = []
    for i in range(0, l, 4):
        pwd.append(
            _ordat(msg, i)
            | _ordat(msg, i + 1) << 8
            | _ordat(msg, i + 2) << 16
            | _ordat(msg, i + 3) << 24
        )
    if key:
        pwd.append(l)
    return pwd


def _lencode(msg, key):
    l = len(msg)
    ll = (l - 1) << 2
    if key:
        m = msg[l - 1]
        if m < ll - 3 or m > ll:
            return ""
    for i in range(l):
        msg[i] = (
            chr(msg[i] & 0xFF)
            + chr(msg[i] >> 8 & 0xFF)
            + chr(msg[i] >> 16 & 0xFF)
            + chr(msg[i] >> 24 & 0xFF)
        )
    return "".join(msg)[:ll] if key else "".join(msg)


def get_xencode(msg, key):
    if msg == "":
        return ""
    pwd = _sencode(msg, True)
    pwdk = _sencode(key, False)
    if len(pwdk) < 4:
        pwdk = pwdk + [0] * (4 - len(pwdk))
    n = len(pwd) - 1
    z = pwd[n]
    c = 0x86014019 | 0x183639A0
    q = math.floor(6 + 52 / (n + 1))
    d = 0
    while q > 0:
        d = d + c & (0x8CE0D9BF | 0x731F2640)
        e = d >> 2 & 3
        p = 0
        while p < n:
            y = pwd[p + 1]
            m = z >> 5 ^ y << 2
            m = m + ((y >> 3 ^ z << 4) ^ (d ^ y))
            m = m + (pwdk[(p & 3) ^ e] ^ z)
            pwd[p] = pwd[p] + m & (0xEFB8D130 | 0x10472ECF)
            z = pwd[p]
            p += 1
        y = pwd[0]
        m = z >> 5 ^ y << 2
        m = m + ((y >> 3 ^ z << 4) ^ (d ^ y))
        m = m + (pwdk[(p & 3) ^ e] ^ z)
        pwd[n] = pwd[n] + m & (0xBB390742 | 0x44C6F8BD)
        z = pwd[n]
        q -= 1
    return _lencode(pwd, False)


# ---------- 自定义 base64 ----------
def _getbyte(s, i):
    x = ord(s[i])
    if x > 255:
        raise ValueError("INVALID_CHARACTER_ERR")
    return x


def get_base64(s):
    if len(s) == 0:
        return s
    x = []
    imax = len(s) - len(s) % 3
    for i in range(0, imax, 3):
        b10 = (_getbyte(s, i) << 16) | (_getbyte(s, i + 1) << 8) | _getbyte(s, i + 2)
        x.append(_ALPHA[(b10 >> 18)])
        x.append(_ALPHA[((b10 >> 12) & 63)])
        x.append(_ALPHA[((b10 >> 6) & 63)])
        x.append(_ALPHA[(b10 & 63)])
    i = imax
    rest = len(s) - imax
    if rest == 1:
        b10 = _getbyte(s, i) << 16
        x.append(_ALPHA[(b10 >> 18)] + _ALPHA[((b10 >> 12) & 63)] + _PADCHAR + _PADCHAR)
    elif rest == 2:
        b10 = (_getbyte(s, i) << 16) | (_getbyte(s, i + 1) << 8)
        x.append(
            _ALPHA[(b10 >> 18)]
            + _ALPHA[((b10 >> 12) & 63)]
            + _ALPHA[((b10 >> 6) & 63)]
            + _PADCHAR
        )
    return "".join(x)


def get_md5(password, token):
    return hmac.new(token.encode(), password.encode(), hashlib.md5).hexdigest()


def get_sha1(value):
    return hashlib.sha1(value.encode()).hexdigest()


def get_ip():
    try:
        r = requests.get(INIT_URL, timeout=5, verify=False)
        m = re.search(r'ip\s*[:=]\s*"([0-9.]+)"', r.text)
        if m:
            return m.group(1)
    except Exception:
        pass
    import socket

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def get_token(ip, username):
    cb = f"jQuery{int(time.time() * 1000)}"
    params = {
        "callback": cb,
        "username": username,
        "ip": ip,
        "_": int(time.time() * 1000),
    }
    try:
        r = requests.get(GET_CHALLENGE_API, params=params, timeout=10, verify=False)
        t = r.text
        s, e = t.find("("), t.rfind(")")
        if s != -1 and e != -1:
            data = json.loads(t[s + 1 : e])
            return data.get("challenge", "")
    except Exception as e:
        print(f"获取 token 失败: {e}")
    return ""


def login():
    print("=" * 40)
    print("UCAS 深澜校园网登录")
    print("=" * 40)

    ip = get_ip()
    if not ip:
        print("错误：无法获取 IP")
        return False
    print(f"当前 IP: {ip}")

    token = get_token(ip, USERNAME)
    if not token:
        print("错误：无法获取 token")
        return False
    print(f"Token: {token[:16]}...")

    hmd5 = get_md5(PASSWORD, token)

    info_obj = {
        "username": USERNAME,
        "password": PASSWORD,
        "ip": ip,
        "acid": AC_ID,
        "enc_ver": "srun_bx1",
    }
    info_json = json.dumps(info_obj, separators=(",", ":"))
    i_enc = "{SRBX1}" + get_base64(get_xencode(info_json, token))

    chkstr = token + USERNAME
    chkstr += token + hmd5
    chkstr += token + AC_ID
    chkstr += token + ip
    chkstr += token + N
    chkstr += token + TYPE
    chkstr += token + i_enc
    chksum = get_sha1(chkstr)

    cb = f"jQuery{int(time.time() * 1000)}"
    params = {
        "callback": cb,
        "action": "login",
        "username": USERNAME,
        "password": "{MD5}" + hmd5,
        "ac_id": AC_ID,
        "ip": ip,
        "chksum": chksum,
        "info": i_enc,
        "n": N,
        "type": TYPE,
        "os": "Linux",
        "name": "Linux",
        "double_stack": "0",
        "_": int(time.time() * 1000),
    }

    try:
        r = requests.get(SRUN_PORTAL_API, params=params, timeout=10, verify=False)
        t = r.text
        s, e = t.find("("), t.rfind(")")
        if s != -1 and e != -1:
            data = json.loads(t[s + 1 : e])
            if data.get("error") == "ok":
                print("\n✅ 登录成功！")
                print(f"提示: {data.get('suc_msg', 'N/A')}")
                return True
            else:
                print(f"\n❌ 登录失败: {data.get('error_msg', data)}")
                return False
        else:
            print(f"\n❌ 解析失败: {t[:200]}")
            return False
    except Exception as e:
        print(f"\n❌ 异常: {e}")
        return False


if __name__ == "__main__":
    success = login()
    sys.exit(0 if success else 1)
