import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import socket
import ssl
import sys
import time
import uuid
import warnings
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Deque, Dict, List, Optional, Set, Tuple

import aiohttp
from aiohttp import web
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

warnings.filterwarnings("ignore")
os.environ.setdefault("PYTHONUNBUFFERED", "1")

try:
    from aiohttp_socks import ProxyConnector
    _HAS_SOCKS = True
except Exception:
    ProxyConnector = None
    _HAS_SOCKS = False

if sys.platform == "win32":
    os.system("")

for _st in (sys.stdout, sys.stderr):
    try:
        _st.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    except Exception:
        pass

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")
IP_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b")

C = {
    "reset": "\033[0m",
    "green": "\033[1;92m",
    "cyan": "\033[1;96m",
    "blue": "\033[1;94m",
    "white": "\033[1;97m",
    "gray": "\033[90m",
    "gold": "\033[1;93m",
    "red": "\033[1;91m",
}

WEB_LOGS: Deque[Dict[str, str]] = deque(maxlen=600)
WEB_STATE: Dict[str, Any] = {
    "running": False,
    "target_uid": "",
    "stats": {},
    "task": None,
}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GEN_HKEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
GEN_AKEY = GEN_HKEY.encode("utf-8")

BD_IPS = [
    "103.145.210.140",
    "103.191.178.178",
    "103.205.180.12",
    "103.108.144.50",
    "103.112.52.88",
]
IND_IPS = [
    "117.198.121.182",
    "27.59.130.179",
    "49.36.112.45",
    "106.215.142.88",
    "152.58.114.23",
    "103.87.140.66",
]

OB56_MR_GGRE = bytes.fromhex(
    "47475245010101006d020000b260ee08e1f86b4c57f9c70f86bba26ed5d1436bcf52e142db3249d905eded757764991ca31a8373cdd26eab91b80f3f1f6f262f4f10b895d7b6937ddba30a27197453890e9da49373f736c679b8254e2f8e1623e91084a5fdd5374fe478ff99e010834553fddeb0bec4018d142e49df9bb236675b67e852f92a43586f7a7d4d0d7a197a1d4da32714dab4d069ad53214e2c33b3877420a12459738c4c619cbd815fa878bbd104776bb3e1ac7818d5397b04a666ac57f682763ff2df31bc2f846ddc7904f3dce1bda0c4b01f9698e9166f98c84f92640abe3f6317834a42e5c12573b46842c1a6ea8fe6ca9c006dca48a2087e1f983dfb5692771e4a0b15b337ad669b1d08b40862b176bace5331b49a767375b1a8469012aa70a67b55fe71b72478201d0b3ac7269c064c960361e92ee7ba8a42cc6b582bf9b965fb388fa9172ad44c4b073ac23c02080a6bcd106b691ffdf4c7cf71e42f2063fcf196e9bddc5e85be1fe5048eb1b31b460efbb46d76195eef9904c4cba326f2e17ff51fec17dd965aa06dadd4ab07d6966e4a7c38e8afd66dfde56c872bb87516a8f7313c797e4d80e5ad4a5f7afad95c1e0449254adae052e71a3fb98399f93ab30848e0d23252dd45e6fd41bc5fa7303dfb846a8fd713a0032a0b0ae96dfba1bbe41d20abd8099e2cb7fccc329d25bd153029139ef05d090a5093ea557693c0a8d491395b8a23ca844b3887dd5dfc29ac06f4b9be87883a793211b973465e2644c4f5de02b8ab01571401203fc2740423826858cc6da0194c195d27aac4ec4b9d23d506c1501d06440aca3fc180926d75d4a004d3dff21eb4ea1e8c86e6c9627248eff953e1d192d5c8efc006a7e512388ef2ebdb72ee3ad42d719f28e8f994e12ebf4c79f2ffe3abd7408ccd2236a7b89b2606247a732c10c4"
)

BASE_CFG: Dict[str, Any] = json.loads(r'''{
  "region": "BD",
  "lang": "bn",
  "tz_offset": 21600,
  "major_login": {
    "release_version": "OB56",
    "app_version": "1.135.3",
    "app_version_code": "2019121489",
    "unity_version": "2018.4.12f1",
    "login_base": "https://loginbp.ppmainecoonghj.com",
    "client_servers": [
      "https://clientbp.ppmainecoonghj.com",
      "https://clientbp.ggblueshark.com"
    ],
    "fallback_online": "148.222.85.55:39698",
    "fallback_chat": "202.81.106.105:39800",
    "aes_key_b64": "ND4hP0RNRio0VSs6VCQuNA==",
    "aes_iv_b64": "dHJ1MSplTiF0SUMuYn1qfg==",
    "f102_b64": "SlIXF1haXwhIUw4XDlgRDRc6XQUIVFxzCRQHahUHUltDa1oBYg==",
    "f108_b64": "R0dSRQEBAQB0AgAAocAy2pc5/KnUJnWzauLYux62I2Pbnpqs9eMbabukKfGWryqNB/xhMkFxj3thQQn6Otc3907QfYECcZYGq+Sgi5U1tO3ryCDzKnG17GwTaRuV/ybcP8BMe1aWF0O6OYWAzIL+ZTAF9BegWBT02ackpLDIiVTBQcdl3n7kgzz3LbVstlsEFED7yFy5AetqjDkZiWReGCM9QOtIhBHXHNqa8Ce5dG0FqNTq+nN9ud1Kh27ujMtafXaumsPHhqLmAbwOvVBpajSzsODmunS0YIzXOzpROs2p7dwF0j2tdLSEDZnhx6u32IDBUZgGEkumOu2kKlZY5FtzEdWn0OHR4XyVu4PJ8jxtX/oy7yqhMUCEcn//lXBPUZTi95zQLF3VQHox+t5l9TJG1/HyZy662Oy9XO8vVTWPIDB7gGQvK2lLs0u1Gj7r9hX54NyBV/Fa3qT7EYfa6vERQcX0KZvf6/XagC/8qi0sHc2g7Loq8vuVoDqTpgGJUI8dVaPodZ/BLxWJpAvndvlBJQEno6TFDPs8UnIgEYHGFaR5/3OyafTQrUJ+yVef7HFM5Ggh2xKF86psSsCMGNIJ3R22ZcSX8kkm+2P/wpkja8EriwqO7HsC+hvSoNFjtSUgcGqWrtpbcVFErW9DdgrBuOZNVRPE6wp7648fxFrMkqj3zud/7j40EalPuBkhqzR6YShNIDGJlneg7+EaT6QKRuU/89nh4zPeIV7qqxbY8WiFxF8aEc8o1P49CPWNNKCjJrubxDdPxevz+N94FjCwTRBnkTl8JqN/iRrrFyK3LDwheJ8HU9Y9UIsnBdYqS1Zxrvro6QLAQd6gS9v3FSOoW7uzeY4WITMBfUdRZlzR9vOVndXUjXhzVBuMCt5XMelLgXf2sIk=",
    "gld_f108_b64": "R0dSRQEBAQB0AgAACvxSrSjJYjIPwJpQPAIP9BlZKx/1fJSGGGpB9FDYIenNhi2evkYRUcPiM4EU+nE/SJwDPJEUy2c3V5oOOYTZ5T0y7nPaOdH1XVEAqeQMifIPnZ1A/1JL7u7RooGzsPPP/Bzf4t9CfBdLDGgZEEmkVohs3/zsV8DBefhyrKzZePUF2PzzHjnp+wWdcsbkH2efqHjr6avTWNpwDmqe/N6rgJj/aaF8f6679eY0ms+0n67Gm/jzWAimS6HU6071woh8HxKe+B0Au0nfx2QL+ekzx3AtpNzqKtYGmIGQjxjd6hqQqx5tERvXxs7WGR1DTuvj4I6s2tziJGboo8h2BS+jdp1LZvrol/ELusBfj75BGb04ooc5iN6qYbQeuXg/KtdJCICsm9J2+/eW/B8xy/7JyAf+BeG6ADw+8ANreTggYJbJXEdYweTofXHkZ8l8ecZ/PJWOO2e0DaxN7oOnBYprH4HvhR7e0g2RrvWVqYERgq+e0oVjXusL88mzDgsfEOV/9EtW124+VF4/zo95kQXosp8v8bE4I8fTInL6rydVFGZAc3R8KhwMQ7ct2aN8YQ6aPKssmuf3HGDnQU0VTG2k+aYrcVcxzyTH6fSargA+Au3shReleAK2O4vywfywVLD92u7wA7/ZsEJOeyUv34VfEE4960tg/FsTqa9os6Yjh6A4NlBqwUyUOmLhF/JWul5J2r9/EDyzuMJ5rzVdxHGjMMe8pgt8yL7+nHQ6vLYMAMZC9NUZnVLWBZvmIDxHSxkob+sDx/ddGDKUbTfiiTv2mHdN1xLepD6rtOcOx2+jM+lVz8wEvWzpAC0EMRZAKJdu784dlAV4em3gHwRAXbeaZp2u1Q14xLwrfayJ+sxNroYre2pLl5Y0k8sbnDU=",
    "bak_f102_b64": "QlAWEgBdXgBKVw9EXgcWDkpuDwIPXQ99XA98C1NdbQ8CYg==",
    "bak_f108_b64": "R0dSRQEBAQB6AgAAz/iDOlvuWQblSRxjjm+hFKdE4+XhMerIIxCnaIR/uDWKgXSJwZRWJaE0RWjHVOrTb4jyUxO1dJ7sqqo6gfkda/Lvq1euxh9FkmGTPUasCDXxVpBoRdK/Cja8Lcv67NUvOYRR8CepYBA8VpKSlsJ5u0KKL7h31RpFOFPaba4Ipc9xd/+ZC3itz44T5Ow3up1lc/P8uzPyTEVc3wYv7D/5wvkg2+xAvSfxcD2/JYxqM1z8xqHaDqbY8TmMPDDLcWZP2lFbgepXS9Xp0X4PSJOh/Lya0Dl0dq4pxhgda9qu9ROd2mEg8juhVlTtu/m2Vq2Ikt6+jiyhS+YMWe+OAq+FIcP8e2ynK+aaASSZKmFJzjcgMQU6DekR0Laf2rXrMRHnvKQhTscMdw3OAlSWcw3g4GdOOpV0hyWWGTs5mqSseKd7qRSZu57d1Q1bt2t07ZuzT/3frRRcqoxifgmxuYRccaOLxLhVHXBqi8t5BqHbRqjii5MRDmSq/hnGX8oihxs0ehuxJ07zSqPcpaE1OAOZaZcAI1ZZaEcPAhYn+EBi6NaoalJ/1h6L8OX+anaga/M49DaasOvh8ZaNgUztdQTMx/5q+Gux6zouJD7e3DjXK0G0FMOYUA0xMhR7mRxYnNEJax09d3ws+ugHbwROGBLN/GRa9O6sqlfryGNq5TkMUrcgZ1TtVnS5TN8SSHj1ZoLPwQtMnCaVp0r7Y6R7EGrXZojPk2VU2dyjvPINo8X1KELcdEnDLEMju3SHU+tYOTA8SC47JUcatPdcUHNUpHjx8MbKtgHU5jZTxbx1bdXNaH1HsIJb2gtyj67zap22DNLo4t/gAalPxfd3MRfBPKfZfqNXjvOTPObbj1OUZlrr69TqNLfgCXRFGSVdoY4OjBHNPlQ=",
    "custom_major_login_hex": "",
    "fallback_online_list": [
      "148.222.85.55:39698"
    ],
    "login_bases": [
      "https://loginbp.ppmainecoonghj.com",
      "https://loginbp.ggblueshark.com"
    ]
  },
  "regions": {
    "BD": {
      "region": "BD",
      "lang": "bn",
      "tz_offset": 21600,
      "release_version": "OB56",
      "app_version": "1.135.3",
      "app_version_code": "2019121489",
      "unity_version": "2018.4.12f1",
      "login_base": "https://loginbp.ppmainecoonghj.com",
      "login_bases": [
        "https://loginbp.ppmainecoonghj.com",
        "https://loginbp.ggblueshark.com"
      ],
      "client_servers": [
        "https://clientbp.ppmainecoonghj.com",
        "https://clientbp.ggblueshark.com"
      ],
      "fallback_online": "148.222.85.55:39698",
      "fallback_online_list": [
        "148.222.85.55:39698"
      ],
      "fallback_chat": "202.81.106.105:39800",
      "dead_online_prefixes": [
        "202.81.106."
      ]
    },
    "IND": {
      "region": "IND",
      "lang": "hi",
      "tz_offset": 19800,
      "release_version": "OB56",
      "app_version": "1.135.1",
      "app_version_code": "2019121489",
      "unity_version": "2018.4.12f1",
      "login_base": "https://loginbp.ppmainecoonghj.com",
      "login_bases": [
        "https://loginbp.ppmainecoonghj.com",
        "https://loginbp.ggblueshark.com"
      ],
      "client_servers": [
        "https://clientbp.freefireind.in",
        "https://clientbp.ppmainecoonghj.com",
        "https://clientbp.ggblueshark.com"
      ],
      "fallback_online": "143.92.116.5:39698",
      "fallback_online_list": [
        "143.92.116.5:39698"
      ],
      "fallback_chat": "202.181.78.210:39800",
      "dead_online_prefixes": []
    }
  },
  "follow": {
    "endpoint": "/Follow",
    "unfollow_endpoint": "/Unfollow",
    "target_field": 1,
    "success_field": 1,
    "payload_hex": "",
    "is_encrypted": false
  }
}''')

PROXY_SCRAPE_URLS: List[Tuple[str, str]] = [
    ("socks5", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=2500&country=all"),
    ("http", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=2500&country=all&ssl=yes"),
    ("socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
]


def _make_ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


_FAST_SSL = _make_ssl_ctx()
_BLOBS_CACHE: Dict[Tuple[str, str, str], Dict[str, bytes]] = {}
_SHARED_FOLLOW_PROFILE: Optional[Tuple[str, str, str]] = None
_FOLLOW_LOCK: Optional[asyncio.Lock] = None


def clr(text: str, color: str) -> str:
    return f"{C.get(color, '')}{text}{C['reset']}"


def _box_w() -> int:
    try:
        cols = shutil.get_terminal_size((54, 24)).columns
    except Exception:
        cols = 54
    return max(38, min(cols - 2, 58))


def _vlen(text: str) -> int:
    return len(ANSI_RE.sub("", text))


def _fit(text: str, width: int) -> str:
    if _vlen(text) <= width:
        return text
    return ANSI_RE.sub("", text)[: max(1, width - 1)] + "…"


def _btop(title: str, w: int) -> str:
    b, r = C["cyan"], C["reset"]
    lbl = f" ✦ {title} ✦ "
    left = max(1, (w - _vlen(lbl)) // 2)
    right = max(0, w - _vlen(lbl) - left)
    return f"{b}╔{'═' * left}{r}{lbl}{b}{'═' * right}╗{r}"


def _bmid(w: int) -> str:
    return f"{C['cyan']}╠{'═' * w}╣{C['reset']}"


def _brow(content: str, w: int) -> str:
    b, r = C["cyan"], C["reset"]
    ct = _fit(content, w)
    return f"{b}║{r}{ct}{' ' * max(0, w - _vlen(ct))}{b}║{r}"


def _bcenter(content: str, w: int) -> str:
    b, r = C["cyan"], C["reset"]
    ct = _fit(content, w)
    pad_n = max(0, w - _vlen(ct))
    lp = pad_n // 2
    rp = pad_n - lp
    return f"{b}║{r}{' ' * lp}{ct}{' ' * rp}{b}║{r}"


def _bbot(w: int) -> str:
    return f"{C['cyan']}╚{'═' * w}╝{C['reset']}"


def _clear() -> None:
    try:
        if sys.stdout.isatty():
            os.system("cls" if sys.platform == "win32" else "clear")
    except Exception:
        pass


def render_banner(
    target_uid: str = "",
    region: str = "BD",
    acc_cnt: int = 0,
    px_cnt: int = 0,
    status: str = "READY",
    mode_lbl: str = "FOLLOW",
    clear: bool = False,
) -> None:
    if clear:
        _clear()
    w = _box_w()
    u_disp = target_uid if target_uid else "WAITING UID"
    reg_u = str(region or "BD").upper()
    reg_col = "gold" if reg_u == "IND" else "green"
    st_col = "green" if status in ("ONLINE", "RUNNING") else "gold"
    print()
    print(_btop(clr("ZX FOLLOW PRO", "white"), w))
    if w >= 48:
        print(_bcenter(clr("███████╗██╗  ██╗  ███████╗ ██████╗ ██╗     ██╗     ", "green"), w))
        print(_bcenter(clr("╚══███╔╝╚██╗██╔╝  ██╔════╝██╔═══██╗██║     ██║     ", "green"), w))
        print(_bcenter(clr("  ███╔╝  ╚███╔╝   █████╗  ██║   ██║██║     ██║     ", "cyan"), w))
        print(_bcenter(clr(" ███╔╝   ██╔██╗   ██╔══╝  ██║   ██║██║     ██║     ", "cyan"), w))
        print(_bcenter(clr("███████╗██╔╝ ██╗  ██║     ╚██████╔╝███████╗███████╗", "blue"), w))
        print(_bcenter(clr("╚══════╝╚═╝  ╚═╝  ╚═╝      ╚═════╝ ╚══════╝╚══════╝", "gray"), w))
        print(_bmid(w))
        print(_brow(f"  {clr('◆ REGION :', 'gray')} {clr(reg_u, reg_col)}   {clr('◆ ACCOUNTS :', 'gray')} {clr(str(acc_cnt), 'cyan')}   {clr('◆ PROXY :', 'gray')} {clr(str(px_cnt), 'gold')}", w))
        print(_brow(f"  {clr('◆ TARGET :', 'gray')} {clr(u_disp, 'white')}   {clr('◆ ACTION :', 'gray')} {clr(mode_lbl, 'gold')}", w))
        print(_brow(f"  {clr('◆ STATUS :', 'gray')} {clr('● ' + status, st_col)}   {clr('◆ GUARD :', 'gray')} {clr('ANTI-429 PROXY', 'green')}", w))
    else:
        print(_bcenter(clr(f"ZX FOLLOW PRO · {reg_u}", "green"), w))
        print(_bmid(w))
        print(_brow(f"  {clr('UID:', 'gray')} {clr(u_disp, 'white')}  {clr('ACCS:', 'gray')} {clr(str(acc_cnt), 'cyan')}", w))
        print(_brow(f"  {clr('PX:', 'gray')} {clr(str(px_cnt), 'gold')}  {clr('STATUS:', 'gray')} {clr(status, st_col)}", w))
    print(_bbot(w), flush=True)


def log_msg(msg: str, level: str = "green") -> None:
    ts = time.strftime("%H:%M:%S")
    WEB_LOGS.append({"t": ts, "level": level, "msg": str(msg)})
    icon = clr("✓", "green") if level == "green" else (clr("✕", "red") if level == "red" else (clr("★", "gold") if level == "gold" else clr("◆", "cyan")))
    col = C.get(level, C["white"])
    print(f"  {C['gray']}[{ts}]{C['reset']}  {icon}  {col}{msg}{C['reset']}", flush=True)


def clean_hex(raw: str) -> bytes:
    c = re.sub(r"[^0-9a-fA-F]", "", str(raw or ""))
    if len(c) % 2 != 0:
        c = c[:-1]
    return bytes.fromhex(c) if c else b""


def aes_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, AES.block_size))


def aes_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    if not data or len(data) % 16 != 0:
        return b""
    try:
        return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), AES.block_size)
    except Exception:
        return b""


def encode_varint(n: int) -> bytes:
    n = int(n)
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | 0x80 if n else b)
        if not n:
            break
    return bytes(out)


def encode_proto(fields: Dict[int, Any]) -> bytes:
    out = bytearray()
    for k in sorted(int(x) for x in fields):
        v = fields[k]
        if v is None:
            continue
        if isinstance(v, bool):
            out.extend(encode_varint((k << 3) | 0) + encode_varint(1 if v else 0))
        elif isinstance(v, int):
            out.extend(encode_varint((k << 3) | 0) + encode_varint(v))
        elif isinstance(v, (str, bytes, bytearray)):
            b = v.encode("utf-8") if isinstance(v, str) else bytes(v)
            out.extend(encode_varint((k << 3) | 2) + encode_varint(len(b)) + b)
        elif isinstance(v, dict):
            nb = encode_proto(v)
            out.extend(encode_varint((k << 3) | 2) + encode_varint(len(nb)) + nb)
    return bytes(out)


def read_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int]:
    val = shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            return None, pos
    return None, pos


def parse_pb_loose(buf: bytes) -> Tuple[Dict[int, Any], Dict[int, bytes]]:
    out: Dict[int, Any] = {}
    raw_map: Dict[int, bytes] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = read_varint(buf, pos)
        if not key:
            break
        fn, wt = key >> 3, key & 7
        if fn == 0:
            break
        if wt == 0:
            v, pos = read_varint(buf, pos)
            if v is None:
                break
            out[fn] = v
        elif wt == 2:
            ln, pos = read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                break
            raw = buf[pos : pos + ln]
            pos += ln
            raw_map[fn] = raw
            try:
                s = raw.decode("utf-8")
                out[fn] = s if "\ufffd" not in s else raw.hex()
            except Exception:
                out[fn] = raw.hex()
        elif wt == 5:
            pos += 4
        elif wt == 1:
            pos += 8
        else:
            break
    return out, raw_map


def parse_response(raw: bytes, key: bytes, iv: bytes) -> Tuple[Dict[int, Any], Dict[int, bytes]]:
    if not raw:
        return {}, {}
    cands = [raw]
    dec = aes_decrypt(raw, key, iv)
    if dec:
        cands.insert(0, dec)
    best_t: Dict[int, Any] = {}
    best_r: Dict[int, bytes] = {}
    for buf in cands:
        for off in (0, 64, 48, 32, 80, 16, 8):
            if off >= len(buf):
                continue
            t, r = parse_pb_loose(buf[off:])
            if (8 in t or 1 in t or 4 in t) and len(t) >= len(best_t):
                best_t, best_r = t, r
                if 8 in t and 22 in r and 23 in r:
                    return best_t, best_r
    return best_t, best_r


def jwt_info(tok: str) -> Dict[str, Any]:
    try:
        p = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)).decode("utf-8"))
    except Exception:
        return {}


def find_jwt(raw: bytes, key: bytes, iv: bytes) -> str:
    m = JWT_RE.search(raw or b"")
    if m:
        return m.group(0).decode("utf-8", errors="ignore")
    dec = aes_decrypt(raw, key, iv)
    if dec:
        m2 = JWT_RE.search(dec)
        if m2:
            return m2.group(0).decode("utf-8", errors="ignore")
    return ""


def is_socks(px: Optional[str]) -> bool:
    return bool(px and px.lower().startswith(("socks4://", "socks5://")))


def normalize_proxy(raw: str) -> Optional[str]:
    line = (raw or "").lstrip("\ufeff").strip()
    if not line or line.startswith(("#", "//", ";")):
        return None
    line = line.strip("\"'`,;")
    tok = re.split(r"[\s,|;]+", line)[0].strip().strip("\"'`,;")
    if not tok:
        return None
    low = tok.lower()
    if low.startswith(("http://", "https://", "socks5://", "socks4://", "socks5h://", "socks4a://")):
        p = tok.replace("socks5h://", "socks5://").replace("socks4a://", "socks4://").replace("https://", "http://")
        if is_socks(p) and not _HAS_SOCKS:
            return None
        return p
    if "@" in tok:
        return f"http://{tok}"
    parts = tok.split(":")
    if len(parts) == 2 and parts[1].isdigit():
        return f"http://{parts[0]}:{parts[1]}"
    if len(parts) == 4:
        if parts[1].isdigit():
            return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
        if parts[3].isdigit():
            return f"http://{parts[0]}:{parts[1]}@{parts[2]}:{parts[3]}"
    return None


def short_px(px: Optional[str]) -> str:
    if not px:
        return "DIRECT"
    s = px.split("://", 1)[-1]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    return s


@asynccontextmanager
async def open_proxy_session(
    proxy: Optional[str],
    base_session: aiohttp.ClientSession,
    timeout_sec: float = 5.5,
    connect_sec: float = 2.5,
) -> AsyncIterator[Tuple[aiohttp.ClientSession, Optional[str]]]:
    if is_socks(proxy) and _HAS_SOCKS and ProxyConnector is not None:
        tm = aiohttp.ClientTimeout(total=timeout_sec, sock_connect=min(connect_sec, timeout_sec), sock_read=timeout_sec)
        conn = ProxyConnector.from_url(proxy, ssl=_FAST_SSL, rdns=True, limit=6)
        async with aiohttp.ClientSession(connector=conn, timeout=tm) as s:
            yield s, None
    else:
        yield base_session, proxy


async def http_req(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[Any] = None,
    proxy: Optional[str] = None,
    timeout_sec: float = 5.5,
    connect_sec: Optional[float] = None,
) -> Tuple[int, bytes]:
    c_lim = min(2.5 if connect_sec is None else connect_sec, timeout_sec)
    tm = aiohttp.ClientTimeout(total=timeout_sec, sock_connect=c_lim, sock_read=timeout_sec)
    try:
        if is_socks(proxy):
            if not _HAS_SOCKS or ProxyConnector is None:
                return 0, b""
            conn = ProxyConnector.from_url(proxy, ssl=_FAST_SSL, rdns=True, limit=2)
            async with aiohttp.ClientSession(connector=conn, timeout=tm) as s:
                async with s.request(method, url, headers=headers, data=data, ssl=_FAST_SSL) as r:
                    return r.status, await r.read()
        async with session.request(method, url, headers=headers, data=data, proxy=proxy, timeout=tm, ssl=_FAST_SSL) as r:
            return r.status, await r.read()
    except Exception:
        return 0, b""


class FollowProxyPool:
    def __init__(self, base_dir: str) -> None:
        self.base_dir = base_dir
        self.proxies: Deque[str] = deque()
        self.verified: List[str] = []
        self.bad_set: Set[str] = set()
        self.rate_until: Dict[str, float] = {}
        self.fail_counts: Dict[str, int] = {}
        self.lock = asyncio.Lock()
        self._cursor = 0
        self.load_files()

    def load_files(self) -> int:
        names = ("proxy.txt", "Proxy.txt", "proxies.txt", "live_proxy.txt")
        found: List[str] = []
        seen: Set[str] = set()
        for d in (self.base_dir, os.getcwd()):
            if not d or not os.path.isdir(d):
                continue
            for fn in names:
                fp = os.path.join(d, fn)
                if not os.path.isfile(fp):
                    continue
                try:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        for ln in f:
                            n = normalize_proxy(ln)
                            if n and n not in seen:
                                seen.add(n)
                                found.append(n)
                except Exception:
                    pass
        s5 = [p for p in found if p.startswith("socks5://")]
        s4 = [p for p in found if p.startswith("socks4://")]
        h1 = [p for p in found if p.startswith("http://") and not p.endswith(":80")]
        h8 = [p for p in found if p.startswith("http://") and p.endswith(":80")]
        ordered = s5 + s4 + h1 + h8
        self.proxies = deque(ordered)
        return len(ordered)

    def count(self) -> int:
        return len(self.verified) + len(self.proxies)

    async def scrape_backup(self, session: aiohttp.ClientSession) -> int:
        async def _pull(proto: str, url: str) -> List[str]:
            if proto.startswith("socks") and not _HAS_SOCKS:
                return []
            st, buf = await http_req(session, "GET", url, headers={"User-Agent": "ZX-FOLLOW/3.0"}, timeout_sec=3.0, connect_sec=1.5)
            if st != 200 or not buf:
                return []
            hits = IP_PORT_RE.findall(buf.decode("utf-8", errors="ignore"))
            random.shuffle(hits)
            return [f"{proto}://{h}" for h in hits[:150]]

        res = await asyncio.gather(*(_pull(p, u) for p, u in PROXY_SCRAPE_URLS), return_exceptions=True)
        added = 0
        async with self.lock:
            existing = set(self.proxies) | set(self.verified) | self.bad_set
            for lst in res:
                if isinstance(lst, list):
                    for px in lst:
                        if px not in existing:
                            existing.add(px)
                            self.proxies.append(px)
                            added += 1
        return added

    async def acquire(self) -> Optional[str]:
        async with self.lock:
            now = time.monotonic()
            for k in [p for p, ts in self.rate_until.items() if now >= ts]:
                self.rate_until.pop(k, None)
                if k not in self.bad_set and k not in self.proxies and k not in self.verified:
                    self.proxies.append(k)

            if self.verified:
                n_v = len(self.verified)
                for i in range(n_v):
                    idx = (self._cursor + i) % n_v
                    cand = self.verified[idx]
                    if now >= self.rate_until.get(cand, 0.0):
                        self._cursor = (idx + 1) % n_v
                        return cand

            for _ in range(len(self.proxies)):
                px = self.proxies.popleft()
                if px in self.bad_set:
                    continue
                self.proxies.append(px)
                if now >= self.rate_until.get(px, 0.0):
                    return px

            if self.bad_set and not self.proxies and not self.verified:
                revived = list(self.bad_set)
                self.bad_set.clear()
                self.fail_counts.clear()
                self.proxies.extend(revived)
                return self.proxies[0] if self.proxies else None
        return None

    async def mark_good(self, px: Optional[str]) -> None:
        if not px:
            return
        async with self.lock:
            self.fail_counts[px] = 0
            self.bad_set.discard(px)
            if px not in self.verified:
                self.verified.append(px)

    async def mark_429(self, px: Optional[str], cooldown: float = 45.0) -> None:
        if not px:
            return
        async with self.lock:
            self.rate_until[px] = time.monotonic() + cooldown

    async def mark_bad(self, px: Optional[str], hard: bool = False) -> None:
        if not px:
            return
        async with self.lock:
            cnt = self.fail_counts.get(px, 0) + (2 if hard else 1)
            self.fail_counts[px] = cnt
            if cnt >= 2:
                self.bad_set.add(px)
                if px in self.verified:
                    self.verified.remove(px)


def apply_region_profile(cfg: Dict[str, Any], region: str) -> Dict[str, Any]:
    reg = "IND" if str(region or "").upper() in ("IND", "IN", "INDIA") else "BD"
    prof = (cfg.get("regions") or {}).get(reg) or {}
    cfg["region"] = reg
    cfg["lang"] = str(prof.get("lang", "hi" if reg == "IND" else "bn"))
    cfg["tz_offset"] = int(prof.get("tz_offset", 19800 if reg == "IND" else 21600))
    ml = cfg.setdefault("major_login", {})
    for k in (
        "release_version",
        "app_version",
        "app_version_code",
        "unity_version",
        "login_base",
        "login_bases",
        "client_servers",
        "fallback_online",
        "fallback_chat",
    ):
        if k in prof:
            ml[k] = list(prof[k]) if isinstance(prof[k], list) else prof[k]
    return cfg


def _ml_blobs(cfg: Dict[str, Any]) -> Dict[str, bytes]:
    ml = cfg["major_login"]
    ck = (ml["aes_key_b64"], ml["aes_iv_b64"], ml["f108_b64"][:16])
    cached = _BLOBS_CACHE.get(ck)
    if cached is not None:
        return cached
    blobs = {
        "key": base64.b64decode(ml["aes_key_b64"]),
        "iv": base64.b64decode(ml["aes_iv_b64"]),
        "f102": base64.b64decode(ml["f102_b64"]),
        "f108": base64.b64decode(ml["f108_b64"]),
        "gld_f108": base64.b64decode(ml["gld_f108_b64"]),
        "bak_f102": base64.b64decode(ml["bak_f102_b64"]),
        "bak_f108": base64.b64decode(ml["bak_f108_b64"]),
    }
    _BLOBS_CACHE[ck] = blobs
    return blobs


def _login_fields(
    cfg: Dict[str, Any],
    blobs: Dict[str, bytes],
    dev_uuid: str,
    ip: str,
    sync_str: str,
    open_id: str,
    access_token: str,
    use_bak: bool = False,
) -> Dict[int, Any]:
    ml = cfg["major_login"]
    region = str(cfg.get("region", "BD")).upper()
    if region == "IND":
        hf_ind = "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066"
        app_v_ind = str(ml.get("app_version") or "1.135.1")
        app_vc_ind = str(ml.get("app_version_code") or "2019121489")
        if not use_bak:
            return {
                3: sync_str, 4: "free fire india", 5: 4, 7: app_v_ind,
                8: "Android OS 13 / API-33 (TP1A.220905.001/BDFTUZUH)", 9: "Handheld",
                10: "airtel", 11: "CarrierDataNetwork", 12: 720, 13: 2400, 14: "395",
                15: "ARM64 FP ASIMD AES | 2920 | 10", 16: 6002, 17: "Mali-G57 MC2",
                18: "OpenGL ES 3.2 v1.r38p1", 19: f"Google|{dev_uuid}", 20: ip,
                21: "hi", 22: open_id, 23: "4", 24: "Handheld",
                25: "samsung SM-G998B", 26: "IND", 29: access_token, 30: 1,
                41: "airtel", 42: "CarrierDataNetwork", 57: "1ac4b80ecf0478a44203bf8fac6120f5",
                60: 116073, 61: 94565, 62: 4090, 63: 734, 64: 94565, 65: 116073, 66: 94565, 67: 116073,
                73: 2, 74: "/data/app/~~BdftuZUhKyiCERUV7PY6TA==/com.dts.freefiremax-com14274==/lib/arm64",
                76: 2, 77: "12760f284c07ec1243857a39fa5167ca|/data/app/~~BdftuZUhKyiCERUV7PY6TA==/com.dts.freefiremax-com65529==/base.apk",
                78: 2, 79: 2, 81: "64", 83: app_vc_ind, 85: 3, 86: "OpenGLES3",
                87: 8191, 88: 4, 92: 12461, 93: "android_max",
                94: "kSItGiHXB9e/HhVq7jmeIGXZ8PRYo/p0a/d7Tw6qV9YlZhlIEESMyHtu",
                95: 111207, 96: '{"cur_rate":[60,45],"support_etc2":true}', 97: 1,
                99: "4", 100: "4", 102: blobs["f102"], 104: 7461, 105: 1,
                106: hf_ind, 107: "1.1686d744a88f55b9", 108: blobs["f108"],
            }
        return {
            3: sync_str, 4: "free fire india", 5: 4, 7: app_v_ind,
            8: "Android OS 14 / API-34 (UP1A.231005.007/P7UH_JDC)", 9: "Handheld",
            10: "Vi India", 11: "CarrierDataNetwork", 12: 1080, 13: 2400, 14: "409",
            15: "ARM64 FP ASIMD AES VMH | 2671 | 12", 16: 6066, 17: "Adreno (TM) 740",
            18: "OpenGL ES 3.2 v1.r46p1", 19: f"Google|{dev_uuid}", 20: ip,
            21: "en", 22: open_id, 23: "4", 24: "Handheld",
            25: "Redmi 22111317I", 26: "IND", 29: access_token, 30: 1,
            41: "Vi India", 42: "CarrierDataNetwork", 57: "9339db50fdb5349809b320837049ad65",
            60: 214745, 61: 54225, 62: 6119, 63: 5776, 64: 54225, 65: 214745, 66: 54225, 67: 214745,
            73: 2, 74: "/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com57824==/lib/arm64",
            76: 2, 77: "d0ca54066a38e8a771a23d6cb4e71597|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com24324==/base.apk",
            78: 2, 79: 2, 81: "64", 83: app_vc_ind, 85: 3, 86: "OpenGLES3",
            87: 8191, 88: 4, 92: 18185, 93: "android",
            94: "GdroGVI40Q3btOoldL/oObsd+Gsu+eicDM0bPKf36QfLXuUxT4ybceAl",
            95: 111207, 96: '{"cur_rate":[60,45,90],"support_etc2":true}', 97: 1,
            99: "4", 100: "4", 102: blobs["f102"], 104: 7461, 105: 1,
            106: hf_ind, 107: "1.1686d744a88f55b9", 108: blobs["f108"],
        }

    lib_p = "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64"
    apk_p = "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk"
    hf_106 = "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685"
    if use_bak:
        return {
            3: sync_str, 4: "free fire", 5: 1, 7: ml["app_version"],
            8: "Android OS 13 / API-33 (TP1A.220624.014)", 9: "Handheld",
            10: "WIFI", 11: "WIFI", 12: 1610, 13: 720, 14: "272",
            15: "ARM64 FP ASIMD AES | 5606 | 8", 16: 7659, 17: "Adreno (TM) 610",
            18: "OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)",
            19: f"Google|{dev_uuid}", 20: ip, 21: "en", 22: open_id, 23: "4",
            24: "Handheld", 25: "samsung SM-A155F", 26: region, 29: access_token,
            30: 1, 41: "WIFI", 42: "WIFI", 57: "7428b253defc164018c604a1ebbfebdf",
            60: 105308, 61: 71075, 62: 2425, 64: 71203, 65: 105308, 66: 71203, 67: 105308,
            73: 2, 74: lib_p, 76: 1, 77: apk_p, 78: 3, 79: 2, 81: "64",
            83: ml["app_version_code"], 85: 3, 86: "OpenGLES2", 87: 4095, 88: 4,
            92: 10123, 93: "android",
            94: "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0=",
            95: 21111207, 96: '{"cur_rate":null,"support_etc2":false}', 97: 1,
            99: "4", 100: "4", 102: blobs["bak_f102"], 104: 49863,
            105: 1, 106: hf_106, 107: "1.108e74e66cea27d2", 108: blobs["bak_f108"],
        }
    return {
        3: sync_str, 4: "free fire", 5: 1, 7: ml["app_version"],
        8: "Android OS 9 / API-28 (TP1A.220624.014/S908EXXS2BWA2)", 9: "Handheld",
        10: "AT&T", 11: "WIFI", 12: 1280, 13: 720, 14: "240",
        15: "ARMv7 VFPv3 NEON | 2000 | 2", 16: 2998, 17: "Adreno (TM) 540",
        18: "OpenGL ES 3.2 (4.5.0 NVIDIA 560.94)", 19: f"Google|{dev_uuid}",
        20: ip, 21: "en", 22: open_id, 23: "4", 24: "Handheld",
        25: "samsung SM-S908E", 26: region, 29: access_token, 30: 1,
        41: "AT&T", 42: "WIFI", 57: "7428b253defc164018c604a1ebbfebdf",
        60: 128886, 61: 113791, 62: 7998, 63: 5785, 64: 120361, 65: 128886, 66: 120361, 67: 128886,
        73: 1, 74: lib_p, 76: 1, 77: apk_p, 78: 3, 79: 2, 81: "64",
        83: ml["app_version_code"], 85: 3, 86: "OpenGLES2", 87: 4095, 88: 4,
        92: 9622, 93: "android",
        94: "KqsHT1hO1xhyQE4gOz5eq2jezkBXoumfV0v2eLvK19diMOQRnISUlcWJWKey66B09v/TlkvzDswFhx5cm+ApsbUHZxg=",
        95: 61111207, 96: '{"cur_rate":null,"support_etc2":false}', 97: 1, 98: 1,
        99: "4", 100: "4", 102: blobs["f102"], 104: 66549,
        105: 1, 106: hf_106, 107: "1.d730388340c30660", 108: blobs["f108"],
    }


def unity_headers(cfg: Dict[str, Any], ts_v: int, auth_v: str, host_v: str, dalvik: bool = False) -> Dict[str, str]:
    ml = cfg["major_login"]
    uver = ml["unity_version"]
    ua = "Dalvik/2.1.0 (Linux; U; Android 13; A063 Build/TKQ1.221220.001)" if dalvik else f"UnityPlayer/{uver} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
    return {
        "Host": host_v,
        "User-Agent": ua,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": auth_v,
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": ml["release_version"],
        "X-GA": "v1 1",
        "X-GA-SV": str(ts_v),
        "X-Unity-Version": uver,
    }


async def _signed_post(
    session: aiohttp.ClientSession,
    url: str,
    body: dict,
    ua: str,
    proxy: Optional[str],
    timeout_sec: float = 5.0,
) -> Tuple[int, dict]:
    raw = json.dumps(body, separators=(",", ":"))
    sig = hmac.new(GEN_AKEY, raw.encode("utf-8"), hashlib.sha256).hexdigest()
    st, buf = await http_req(
        session,
        "POST",
        url,
        headers={
            "User-Agent": ua,
            "Authorization": f"Signature {sig}",
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/json; charset=utf-8",
            "Host": "100067.connect.garena.com",
        },
        data=raw.encode("utf-8"),
        proxy=proxy,
        timeout_sec=timeout_sec,
        connect_sec=2.2,
    )
    try:
        j = json.loads(buf.decode("utf-8", errors="ignore")) if buf else {}
        return st, (j if isinstance(j, dict) else {})
    except Exception:
        return st, {}


async def _post_with_proxy_retry(
    session: aiohttp.ClientSession,
    pool: FollowProxyPool,
    url: str,
    headers: Dict[str, str],
    body: bytes,
    use_proxy: bool,
    prefer_px: Optional[str] = None,
    timeout_sec: float = 5.0,
    max_tries: int = 4,
) -> Tuple[int, bytes, Optional[str]]:
    if not use_proxy:
        st, buf = await http_req(session, "POST", url, headers=headers, data=body, proxy=None, timeout_sec=timeout_sec)
        if st not in (0, 403, 429, 502, 503, 504):
            return st, buf, None
        if pool.count() == 0:
            return st, buf, None

    last_st, last_buf, last_px = 0, b"", prefer_px
    for attempt in range(max_tries):
        px = prefer_px if (attempt == 0 and prefer_px) else await pool.acquire()
        if px is None:
            st, buf = await http_req(session, "POST", url, headers=headers, data=body, proxy=None, timeout_sec=timeout_sec)
            return st, buf, None
        st, buf = await http_req(session, "POST", url, headers=headers, data=body, proxy=px, timeout_sec=timeout_sec)
        last_st, last_buf, last_px = st, buf, px
        if st == 429:
            await pool.mark_429(px, cooldown=45.0)
            continue
        if st in (0, 403, 407, 502, 503, 504):
            await pool.mark_bad(px, hard=(st in (0, 407)))
            continue
        await pool.mark_good(px)
        return st, buf, px
    return last_st, last_buf, last_px


async def login_account(
    session: aiohttp.ClientSession,
    pool: FollowProxyPool,
    cfg: Dict[str, Any],
    uid: str,
    password: str,
    use_proxy: bool = True,
) -> Tuple[Optional[Dict[str, Any]], str]:
    ml = cfg["major_login"]
    blobs = _ml_blobs(cfg)
    key, iv = blobs["key"], blobs["iv"]
    region = str(cfg.get("region", "BD")).upper()
    lang = str(cfg.get("lang", "hi" if region == "IND" else "bn"))
    tz_off = int(cfg.get("tz_offset", 19800 if region == "IND" else 21600))
    dev_uuid = str(uuid.uuid4())
    ip = random.choice(IND_IPS if region == "IND" else BD_IPS)
    ua = f"GarenaMSDK/4.0.44(samsung SM-A155F;Android 13;{lang};{region};app {ml['app_version']} {ml['app_version_code']};)"

    tg_body = {
        "client_id": 100067,
        "client_secret": GEN_HKEY,
        "client_type": 2,
        "device_id": f"02-{dev_uuid}",
        "password": password,
        "response_type": "token",
        "uid": int(uid),
    }

    open_id = ""
    access_token = ""
    win_px: Optional[str] = None
    last_err = "token:grant failed"

    if not use_proxy:
        st_d, j_d = await _signed_post(session, "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant", tg_body, ua, None, timeout_sec=4.5)
        td = j_d.get("data") if isinstance(j_d.get("data"), dict) else j_d
        if st_d == 200 and td.get("open_id") and td.get("access_token"):
            open_id = str(td["open_id"])
            access_token = str(td["access_token"])
        else:
            last_err = f"token:grant HTTP {st_d}"

    if not open_id or not access_token:
        for _ in range(5):
            px = await pool.acquire()
            if px is None:
                if use_proxy:
                    st_d, j_d = await _signed_post(session, "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant", tg_body, ua, None, timeout_sec=4.5)
                    td = j_d.get("data") if isinstance(j_d.get("data"), dict) else j_d
                    if st_d == 200 and td.get("open_id") and td.get("access_token"):
                        open_id = str(td["open_id"])
                        access_token = str(td["access_token"])
                    else:
                        last_err = f"token:grant HTTP {st_d}"
                break
            async with open_proxy_session(px, session, timeout_sec=4.8, connect_sec=2.2) as (px_s, req_px):
                st_t, j_t = await _signed_post(px_s, "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant", tg_body, ua, req_px, timeout_sec=4.5)
            td = j_t.get("data") if isinstance(j_t.get("data"), dict) else j_t
            if st_t == 200 and td.get("open_id") and td.get("access_token"):
                open_id = str(td["open_id"])
                access_token = str(td["access_token"])
                win_px = px
                await pool.mark_good(px)
                break
            last_err = f"token:grant HTTP {st_t} ({short_px(px)})"
            if st_t == 429:
                await pool.mark_429(px, cooldown=45.0)
            elif st_t in (0, 403, 407, 502, 503, 504):
                await pool.mark_bad(px, hard=(st_t in (0, 407)))
            else:
                break

    if not open_id or not access_token:
        return None, last_err

    login_bases: List[str] = []
    for lb in [ml.get("login_base", "")] + list(ml.get("login_bases") or []):
        s_lb = str(lb or "").strip().rstrip("/")
        if s_lb.startswith("http") and s_lb not in login_bases:
            login_bases.append(s_lb)
    if not login_bases:
        login_bases = ["https://loginbp.ppmainecoonghj.com", "https://loginbp.ggblueshark.com"]

    for v_idx, use_bak in enumerate((False, True)):
        lb = login_bases[v_idx % len(login_bases)]
        lhost = lb.replace("https://", "").split("/")[0]
        ts_now = int(datetime.now(timezone.utc).timestamp())
        s_str = datetime.fromtimestamp(ts_now + tz_off, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        ml_body = aes_encrypt(
            encode_proto(_login_fields(cfg, blobs, dev_uuid, ip, s_str, open_id, access_token, use_bak=use_bak)),
            key,
            iv,
        )
        st_ml, ml_buf, used_px = await _post_with_proxy_retry(
            session,
            pool,
            f"{lb}/MajorLogin",
            unity_headers(cfg, ts_now, "Bearer", lhost),
            ml_body,
            use_proxy=use_proxy,
            prefer_px=win_px,
            timeout_sec=5.0,
            max_tries=4,
        )
        if st_ml != 200 or not ml_buf:
            last_err = f"MajorLogin HTTP {st_ml}"
            continue
        tree, rmap = parse_response(ml_buf, key, iv)
        jwt_tok = tree.get(8) if isinstance(tree.get(8), str) else find_jwt(ml_buf, key, iv)
        if not jwt_tok:
            last_err = "MajorLogin no JWT"
            continue
        meta = jwt_info(jwt_tok)
        aid = str(meta.get("account_id") or tree.get(1) or "").strip()
        raw_srv = tree.get(10) if isinstance(tree.get(10), str) else ""
        srv_url = raw_srv.rstrip("/") if raw_srv.startswith("http") else ml["client_servers"][0]
        sess_k = rmap.get(22) if len(rmap.get(22, b"")) == 16 else key
        sess_v = rmap.get(23) if len(rmap.get(23, b"")) == 16 else iv
        nick = str(meta.get("nickname") or f"ZX{uid[-4:]}")
        return {
            "uid": uid,
            "password": password,
            "account_id": aid,
            "name": nick,
            "jwt_token": jwt_tok,
            "server_url": srv_url,
            "http_key": key,
            "http_iv": iv,
            "sess_key": sess_k,
            "sess_iv": sess_v,
            "proxy": used_px or win_px,
        }, "OK"

    return None, last_err


def _verify_follow_resp(raw_resp: bytes, key: bytes, iv: bytes, sess_k: bytes, sess_v: bytes) -> Tuple[bool, str]:
    if not raw_resp:
        return True, "OK"
    dec = aes_decrypt(raw_resp, key, iv)
    if not dec:
        dec = aes_decrypt(raw_resp, sess_k, sess_v)
    buf = dec if dec else raw_resp
    low = buf.decode("utf-8", errors="ignore").lower()
    if "already" in low:
        return True, "ALREADY"
    for kw in ("error", "fail", "invalid", "denied", "limit", "not found", "forbidden"):
        if kw in low:
            hits = [h.decode("utf-8", "ignore") for h in re.findall(rb"[\x20-\x7e]{4,}", buf)]
            return False, (hits[0][:30] if hits else kw)
    try:
        fields, _ = parse_pb_loose(buf)
        if isinstance(fields, dict) and fields:
            v1 = fields.get(1)
            if isinstance(v1, int) and v1 > 100:
                return False, f"ERR_{v1}"
    except Exception:
        pass
    return True, "OK"


async def execute_uid_follow(
    session: aiohttp.ClientSession,
    pool: FollowProxyPool,
    cfg: Dict[str, Any],
    acc: Dict[str, Any],
    target_uid: str,
    unfollow: bool = False,
    use_proxy: bool = True,
) -> Tuple[bool, str, Optional[str]]:
    global _SHARED_FOLLOW_PROFILE, _FOLLOW_LOCK

    uid_clean = str(target_uid or "").strip()
    if not uid_clean.isdigit():
        return False, "INVALID_UID", acc.get("proxy")
    uid_int = int(uid_clean)

    srv_url = str(acc["server_url"]).rstrip("/")
    host = srv_url.replace("https://", "").split("/")[0]
    http_k, http_v = acc["http_key"], acc["http_iv"]
    sess_k, sess_v = acc["sess_key"], acc["sess_iv"]

    if unfollow:
        candidates: List[Tuple[str, str, str, Dict[int, Any]]] = [
            ("/Unfollow", "unity", "u1", {1: uid_int}),
            ("/UnsubscribeWorkshopAuthor", "unity", "u1", {1: uid_int}),
            ("/Unfollow", "dalvik", "u1", {1: uid_int}),
        ]
    else:
        candidates = [
            ("/Follow", "unity", "f1", {1: uid_int}),
            ("/SubscribeWorkshopAuthor", "unity", "f1", {1: uid_int}),
            ("/SubscribeWorkshopAuthor", "unity", "f1+1", {1: uid_int, 2: 1}),
            ("/FollowWorkshopAuthor", "unity", "f1", {1: uid_int}),
            ("/Follow", "dalvik", "f1", {1: uid_int}),
        ]

    cand_map: Dict[Tuple[str, str, str], Dict[int, Any]] = {
        (ep, hs, stg): flds for ep, hs, stg, flds in candidates
    }

    async def _send_one(prof: Tuple[str, str, str]) -> Tuple[bool, int, str, Optional[str], Tuple[str, str, str]]:
        ep, hs, _stg = prof
        body = aes_encrypt(encode_proto(cand_map[prof]), http_k, http_v)
        hdrs = unity_headers(cfg, int(time.time()), f"Bearer {acc['jwt_token']}", host, dalvik=(hs == "dalvik"))
        hdrs["Content-Length"] = str(len(body))
        st, resp_raw, px_u = await _post_with_proxy_retry(
            session, pool, f"{srv_url}{ep}", hdrs, body,
            use_proxy=use_proxy, prefer_px=acc.get("proxy"), timeout_sec=4.5, max_tries=4,
        )
        if st == 200:
            ok_v, msg_v = _verify_follow_resp(resp_raw, http_k, http_v, sess_k, sess_v)
            if ok_v:
                return True, 200, msg_v, px_u, prof
            return False, 200, msg_v, px_u, prof
        dec_e = aes_decrypt(resp_raw, http_k, http_v) if resp_raw else b""
        raw_e = dec_e if dec_e else (resp_raw or b"")
        hits = [h.decode("utf-8", "ignore") for h in re.findall(rb"[\x20-\x7e]{4,}", raw_e)]
        hint = f" {hits[0][:24]}" if hits else ""
        return False, st, f"HTTP {st}{hint}", px_u, prof

    if _SHARED_FOLLOW_PROFILE is not None and _SHARED_FOLLOW_PROFILE in cand_map:
        ok_c, _st_c, msg_c, px_c, _ = await _send_one(_SHARED_FOLLOW_PROFILE)
        return ok_c, msg_c, px_c

    if _FOLLOW_LOCK is None:
        _FOLLOW_LOCK = asyncio.Lock()

    async with _FOLLOW_LOCK:
        if _SHARED_FOLLOW_PROFILE is not None and _SHARED_FOLLOW_PROFILE in cand_map:
            ok_c, _st_c, msg_c, px_c, _ = await _send_one(_SHARED_FOLLOW_PROFILE)
            return ok_c, msg_c, px_c

        last_err = "FAILED"
        last_px = acc.get("proxy")
        for ep, hs, stg, _ in candidates:
            prof = (ep, hs, stg)
            ok_p, st_p, msg_p, px_p, win_p = await _send_one(prof)
            last_px = px_p
            if ok_p:
                _SHARED_FOLLOW_PROFILE = win_p
                return True, msg_p, px_p
            last_err = msg_p
            if st_p in (401, 429):
                break
        return False, last_err, last_px


def load_accounts_from_files(base_dir: str, region_filter: str = "") -> Tuple[List[Dict[str, str]], List[str]]:
    out: List[Dict[str, str]] = []
    seen: Set[str] = set()
    used_files: List[str] = []

    def _add(u: str, p: str) -> None:
        u, p = str(u or "").strip(), str(p or "").strip()
        if u.isdigit() and p and u not in seen:
            seen.add(u)
            out.append({"uid": u, "password": p})

    for fn in ("accounts.txt", "account.txt", "account_21p.txt", "accs.txt"):
        fp = os.path.join(base_dir, fn)
        if not os.path.isfile(fp):
            continue
        before = len(out)
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    s = ln.lstrip("\ufeff").strip()
                    if not s or s.startswith(("#", "//")):
                        continue
                    for sep in (":", "|", ",", " "):
                        if sep in s:
                            parts = [x.strip() for x in s.split(sep, 1)]
                            if len(parts) == 2 and parts[0].isdigit() and parts[1]:
                                _add(parts[0], parts[1])
                                break
        except Exception:
            pass
        if len(out) > before:
            used_files.append(fn)

    js_path = os.path.join(base_dir, "accounts.json")
    if os.path.isfile(js_path):
        before = len(out)
        try:
            data = json.load(open(js_path, "r", encoding="utf-8"))
            if isinstance(data, list):
                for row in data:
                    if not isinstance(row, dict):
                        continue
                    if region_filter and row.get("region") and str(row.get("region")).upper() != region_filter.upper():
                        continue
                    _add(row.get("uid", ""), row.get("password", ""))
        except Exception:
            pass
        if len(out) > before:
            used_files.append("accounts.json")

    return out, used_files


def load_done_uids(done_path: str, target_uid: str) -> Set[str]:
    done: Set[str] = set()
    if not os.path.isfile(done_path):
        return done
    try:
        with open(done_path, "r", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                s = ln.strip()
                if "|" in s:
                    t_k, u_k = s.split("|", 1)
                    if t_k.strip() == target_uid:
                        done.add(u_k.strip())
    except Exception:
        pass
    return done


def append_done_uid(done_path: str, target_uid: str, uid: str) -> None:
    try:
        with open(done_path, "a", encoding="utf-8") as f:
            f.write(f"{target_uid}|{uid}\n")
    except Exception:
        pass


async def run_follow_batch(
    accounts: List[Dict[str, str]],
    target_uid: str,
    region: str = "BD",
    use_proxy: bool = True,
    workers_n: int = 6,
    delay_sec: float = 0.20,
    unfollow: bool = False,
    force_all: bool = False,
    base_dir: str = BASE_DIR,
    pool_override: Optional[FollowProxyPool] = None,
) -> Dict[str, int]:
    cfg = json.loads(json.dumps(BASE_CFG))
    apply_region_profile(cfg, region)
    pool = pool_override if pool_override is not None else FollowProxyPool(base_dir)

    done_path = os.path.join(base_dir, "followed_done.txt")
    already_done = set() if (force_all or unfollow) else load_done_uids(done_path, target_uid)
    todo = [a for a in accounts if a["uid"] not in already_done]

    stats = {"total": len(accounts), "skipped": len(accounts) - len(todo), "ok": 0, "fail": 0}
    if not todo:
        log_msg(f"All {len(accounts)} accounts already followed UID {target_uid} (use --force to re-run).", "gold")
        return stats

    act_lbl = "UNFOLLOW" if unfollow else "FOLLOW"
    conn = aiohttp.TCPConnector(family=socket.AF_INET, ssl=_FAST_SSL, limit=120, limit_per_host=0, ttl_dns_cache=300)
    sem = asyncio.Semaphore(max(1, min(20, int(workers_n))))
    file_lock = asyncio.Lock()

    async with aiohttp.ClientSession(connector=conn) as session:
        if use_proxy and pool.count() == 0:
            log_msg("proxy.txt empty -> loading live backup proxies...", "gold")
            got_p = await pool.scrape_backup(session)
            log_msg(f"Loaded {got_p} backup proxies for anti-429 rotation.", "cyan")

        async def _process_one(idx: int, row: Dict[str, str]) -> None:
            uid = row["uid"]
            pwd = row["password"]
            async with sem:
                acc, l_err = await login_account(session, pool, cfg, uid, pwd, use_proxy=use_proxy)
                if acc is None:
                    stats["fail"] += 1
                    log_msg(f"[{idx:02d}/{len(todo)}] {uid}  │  LOGIN FAIL ({l_err})", "red")
                    return

                ok_f, msg_f, px_f = await execute_uid_follow(
                    session=session,
                    pool=pool,
                    cfg=cfg,
                    acc=acc,
                    target_uid=target_uid,
                    unfollow=unfollow,
                    use_proxy=use_proxy,
                )
                via = short_px(px_f)
                if ok_f:
                    stats["ok"] += 1
                    if not unfollow:
                        async with file_lock:
                            append_done_uid(done_path, target_uid, uid)
                    log_msg(f"[{idx:02d}/{len(todo)}] {acc['name']:<10} │  {uid}  │  {act_lbl} {msg_f} ({via})", "green")
                else:
                    stats["fail"] += 1
                    log_msg(f"[{idx:02d}/{len(todo)}] {acc['name']:<10} │  {uid}  │  {act_lbl} FAIL ({msg_f} | {via})", "red")
                if delay_sec > 0:
                    await asyncio.sleep(delay_sec)

        await asyncio.gather(*(_process_one(i, r) for i, r in enumerate(todo, 1)), return_exceptions=True)

    return stats


async def _prompt(label: str) -> str:
    loop = asyncio.get_running_loop()
    return (await loop.run_in_executor(None, lambda: input(label))).strip()


async def main() -> None:
    args = sys.argv[1:]
    cli_region = ""
    cli_uid = ""
    workers_n = 6
    delay_sec = 0.20
    unfollow_mode = any(a in ("--unfollow", "-u") for a in args)
    force_all = any(a in ("--force", "-f") for a in args)
    no_proxy = any(a in ("--direct", "--no-proxy") for a in args)

    i = 0
    while i < len(args):
        a = args[i]
        al = a.lower()
        if al in ("--ind", "--india"):
            cli_region = "IND"
        elif al == "--bd":
            cli_region = "BD"
        elif al in ("--region", "-r") and i + 1 < len(args):
            i += 1
            cli_region = args[i].strip().upper()
        elif al in ("--workers", "-w") and i + 1 < len(args):
            i += 1
            if args[i].isdigit():
                workers_n = max(1, min(20, int(args[i])))
        elif not a.startswith("-") and a.strip().isdigit() and not cli_uid:
            cli_uid = a.strip()
        i += 1

    pool = FollowProxyPool(BASE_DIR)
    accs_all, acc_files = load_accounts_from_files(BASE_DIR)
    mode_lbl = "UNFOLLOW" if unfollow_mode else "FOLLOW"
    render_banner(target_uid=cli_uid, region=cli_region or "BD", acc_cnt=len(accs_all), px_cnt=pool.count(), status="READY", mode_lbl=mode_lbl, clear=True)

    if not accs_all:
        sample_p = os.path.join(BASE_DIR, "accounts.txt")
        if not os.path.isfile(sample_p):
            with open(sample_p, "w", encoding="utf-8") as f:
                f.write("")
        log_msg("accounts.txt is empty! Add uid:password lines to accounts.txt and run again.", "gold")
        return

    if cli_region in ("BD", "IND", "IN", "INDIA"):
        chosen_reg = "IND" if cli_region in ("IND", "IN", "INDIA") else "BD"
    else:
        w = _box_w()
        print()
        print(_btop(clr("SELECT REGION", "white"), w))
        print(_brow(f"  {clr('[1]', 'green')} BD   {clr('· Bangladesh Server', 'gray')}", w))
        print(_brow(f"  {clr('[2]', 'gold')} IND  {clr('· India Server (FF MAX / IND)', 'gray')}", w))
        print(_bbot(w))
        r_in = (await _prompt(f"\n  {clr('❯', 'cyan')} {clr('REGION', 'white')} {clr('[1=BD]', 'gray')} {clr('»', 'green')} ")).upper()
        chosen_reg = "IND" if r_in in ("2", "IND", "IN", "INDIA") else "BD"

    if cli_uid:
        target_uid = cli_uid
    else:
        target_uid = ""
        while not target_uid.isdigit():
            target_uid = await _prompt(f"\n  {clr('╭─❯', 'cyan')} {clr('ENTER TARGET UID', 'white')} {clr('»', 'green')} ")
            if not target_uid.isdigit():
                log_msg("Enter a valid numeric Target UID (digits only).", "red")

    if not no_proxy and not cli_uid:
        w = _box_w()
        print()
        print(_btop(clr("PROXY MODE (ANTI-429)", "white"), w))
        print(_brow(f"  {clr('[1]', 'green')} PROXY ROTATION  {clr(f'({pool.count()} proxies loaded)', 'cyan')}", w))
        print(_brow(f"  {clr('[2]', 'gold')} DIRECT + PROXY FALLBACK  {clr('(Fast on clean IP)', 'gray')}", w))
        print(_bbot(w))
        p_in = await _prompt(f"\n  {clr('❯', 'cyan')} {clr('MODE', 'white')} {clr('[1=PROXY]', 'gray')} {clr('»', 'green')} ")
        if p_in.strip() == "2":
            no_proxy = True

    accs_reg, acc_files = load_accounts_from_files(BASE_DIR, region_filter=chosen_reg)
    if not accs_reg:
        accs_reg = accs_all

    render_banner(target_uid=target_uid, region=chosen_reg, acc_cnt=len(accs_reg), px_cnt=pool.count(), status="ONLINE", mode_lbl=mode_lbl, clear=True)
    print()
    log_msg(f"TARGET UID: {target_uid}  │  {len(accs_reg)} ACCOUNTS  │  PROXY: {'ON' if not no_proxy else 'FALLBACK'} ({pool.count()})", "cyan")

    t0 = time.monotonic()
    stats = await run_follow_batch(
        accounts=accs_reg,
        target_uid=target_uid,
        region=chosen_reg,
        use_proxy=(not no_proxy),
        workers_n=workers_n,
        delay_sec=delay_sec,
        unfollow=unfollow_mode,
        force_all=force_all,
        base_dir=BASE_DIR,
        pool_override=pool,
    )
    dt = time.monotonic() - t0
    w = _box_w()
    print()
    print(_btop(clr("ZX FOLLOW SUMMARY", "white"), w))
    print(_brow(f"  {clr('◆ TARGET UID :', 'gray')} {clr(target_uid, 'white')}   {clr('◆ TIME :', 'gray')} {clr(f'{dt:.1f}s', 'cyan')}", w))
    print(_brow(f"  {clr('◆ FOLLOW OK  :', 'gray')} {clr(str(stats['ok']), 'green')}   {clr('◆ FAILED :', 'gray')} {clr(str(stats['fail']), 'red')}", w))
    print(_bbot(w))
    print()


# =========================
# WEB DASHBOARD + BACKGROUND JOB
# =========================

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="bn">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>S9X SABBIR - Live Follow Tool</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; }
        body { min-height: 100vh; background: linear-gradient(135deg, #f0f7ff 0%, #e0eeff 50%, #f8fbff 100%); display: flex; align-items: center; justify-content: center; padding: 20px; color: #0f172a; }
        .container { width: 100%; max-width: 460px; background: rgba(255,255,255,0.92); backdrop-filter: blur(16px); border: 1px solid rgba(59,130,246,0.2); border-radius: 24px; padding: 32px 26px; box-shadow: 0 20px 45px -12px rgba(37,99,235,0.14), 0 0 0 1px rgba(255,255,255,0.8) inset; animation: fadeIn 0.5s ease-out; }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: translateY(0); } }
        .header { text-align: center; margin-bottom: 28px; }
        .logo-wrapper { width: 96px; height: 96px; margin: 0 auto 14px; padding: 4px; border-radius: 50%; background: linear-gradient(135deg, #3b82f6, #0ea5e9, #93c5fd); box-shadow: 0 10px 25px rgba(59,130,246,0.28); display: flex; align-items: center; justify-content: center; }
        .logo-wrapper a { display: block; width: 100%; height: 100%; border-radius: 50%; overflow: hidden; background: #fff; }
        .logo-wrapper img { width: 100%; height: 100%; object-fit: cover; display: block; }
        .brand-title { font-size: 26px; font-weight: 800; letter-spacing: 0.8px; background: linear-gradient(90deg, #1d4ed8, #0284c7); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 6px; }
        .status-badge { display: inline-flex; align-items: center; gap: 6px; padding: 5px 12px; background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 999px; font-size: 12px; font-weight: 600; color: #1d4ed8; }
        .pulse-dot { width: 8px; height: 8px; background: #22c55e; border-radius: 50%; box-shadow: 0 0 0 0 rgba(34,197,94,0.7); animation: pulse 1.8s infinite; }
        @keyframes pulse { 0% { box-shadow: 0 0 0 0 rgba(34,197,94,0.6); } 70% { box-shadow: 0 0 0 7px rgba(34,197,94,0); } 100% { box-shadow: 0 0 0 0 rgba(34,197,94,0); } }
        .form-group { margin-bottom: 18px; }
        .form-label { display: block; font-size: 13px; font-weight: 600; color: #334155; margin-bottom: 8px; }
        .input-wrapper { position: relative; display: flex; align-items: center; }
        .input-icon { position: absolute; left: 14px; width: 18px; height: 18px; color: #3b82f6; pointer-events: none; }
        .uid-input { width: 100%; padding: 14px 16px 14px 44px; border: 1.5px solid #cbd5e1; border-radius: 14px; font-size: 15px; font-weight: 600; color: #0f172a; background: #f8fafc; outline: none; transition: all 0.25s ease; }
        .uid-input::placeholder { color: #94a3b8; font-weight: 400; }
        .uid-input:focus { background: #fff; border-color: #2563eb; box-shadow: 0 0 0 4px rgba(37,99,235,0.12); }
        .start-btn { width: 100%; padding: 14px 20px; border: none; border-radius: 14px; background: linear-gradient(135deg, #2563eb 0%, #0ea5e9 100%); color: #fff; font-size: 15px; font-weight: 700; letter-spacing: 0.4px; cursor: pointer; display: flex; align-items: center; justify-content: center; gap: 8px; box-shadow: 0 10px 22px -6px rgba(37,99,235,0.5); transition: all 0.2s ease; }
        .start-btn:hover:not(:disabled) { transform: translateY(-2px); box-shadow: 0 14px 26px -6px rgba(37,99,235,0.6); }
        .start-btn:active:not(:disabled) { transform: translateY(0); }
        .start-btn:disabled { opacity: 0.7; cursor: not-allowed; }
        .log-section { margin-top: 24px; border: 1px solid #dbeafe; background: #f8fbff; border-radius: 16px; overflow: hidden; }
        .log-header { display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; background: #eff6ff; border-bottom: 1px solid #dbeafe; }
        .log-title { display: flex; align-items: center; gap: 7px; font-size: 12px; font-weight: 700; color: #1e40af; text-transform: uppercase; letter-spacing: 0.5px; }
        .clear-btn { background: transparent; border: none; color: #3b82f6; font-size: 11px; font-weight: 600; cursor: pointer; padding: 2px 6px; border-radius: 6px; transition: background 0.2s; }
        .clear-btn:hover { background: #dbeafe; }
        .log-body { height: 175px; overflow-y: auto; padding: 12px 14px; font-family: 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace; font-size: 12px; line-height: 1.65; display: flex; flex-direction: column; gap: 6px; }
        .log-body::-webkit-scrollbar { width: 5px; }
        .log-body::-webkit-scrollbar-thumb { background: #bfdbfe; border-radius: 10px; }
        .log-entry { display: flex; gap: 8px; align-items: flex-start; animation: slideIn 0.25s ease; }
        @keyframes slideIn { from { opacity: 0; transform: translateX(-6px); } to { opacity: 1; transform: translateX(0); } }
        .log-time { color: #64748b; flex-shrink: 0; }
        .log-info { color: #1e3a8a; }
        .log-green { color: #15803d; font-weight: 600; }
        .log-gold { color: #b45309; }
        .log-red { color: #b91c1c; }
        .log-cyan { color: #0369a1; }
        .footer { text-align: center; margin-top: 20px; font-size: 11px; color: #64748b; font-weight: 500; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo-wrapper">
                <a href="https://ibb.co/B5rVPHP3" target="_blank" rel="noopener">
                    <img src="https://i.ibb.co/RkbpSGSb/logo.png" alt="logo" border="0">
                </a>
            </div>
            <h1 class="brand-title">S9X SABBIR</h1>
            <div class="status-badge">
                <span class="pulse-dot"></span>
                <span id="statusText">System Ready</span>
            </div>
        </div>

        <div class="form-group">
            <label for="targetUid" class="form-label">Target UID</label>
            <div class="input-wrapper">
                <svg class="input-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                    <circle cx="12" cy="7" r="4"></circle>
                </svg>
                <input type="text" id="targetUid" class="uid-input" placeholder="Enter Target UID (e.g. 123456789)" inputmode="numeric">
            </div>
        </div>

        <button id="startBtn" class="start-btn" onclick="startProcess()">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
                <polygon points="5 3 19 12 5 21 5 3"></polygon>
            </svg>
            <span id="btnText">START</span>
        </button>

        <div class="log-section">
            <div class="log-header">
                <div class="log-title">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                        <polyline points="4 17 10 11 4 5"></polyline>
                        <line x1="12" y1="19" x2="20" y2="19"></line>
                    </svg>
                    <span>Live Logs</span>
                </div>
                <button class="clear-btn" onclick="clearLogs()">Clear</button>
            </div>
            <div id="logBox" class="log-body"></div>
        </div>

        <div class="footer">
            &copy; 2026 S9X SABBIR &bull; Live Follow
        </div>
    </div>

    <script>
        let rendered = 0;
        let running = false;

        function escapeHtml(s) {
            return String(s).replace(/[&<>"']/g, function(m) {
                return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]);
            });
        }

        function renderLogs(logs) {
            const logBox = document.getElementById('logBox');
            if (logs.length < rendered) {
                logBox.innerHTML = '';
                rendered = 0;
            }
            for (let i = rendered; i < logs.length; i++) {
                const l = logs[i];
                const entry = document.createElement('div');
                entry.className = 'log-entry';
                entry.innerHTML = '<span class="log-time">[' + escapeHtml(l.t) + ']</span><span class="log-' + escapeHtml(l.level) + '">' + escapeHtml(l.msg) + '</span>';
                logBox.appendChild(entry);
            }
            rendered = logs.length;
            logBox.scrollTop = logBox.scrollHeight;
        }

        async function poll() {
            try {
                const r = await fetch('/status', { cache: 'no-store' });
                const j = await r.json();
                running = !!j.running;
                renderLogs(j.logs || []);

                const btn = document.getElementById('startBtn');
                const btnText = document.getElementById('btnText');
                const statusText = document.getElementById('statusText');

                if (running) {
                    btn.disabled = true;
                    btnText.textContent = 'RUNNING...';
                    statusText.textContent = 'Running · Target ' + (j.target_uid || '');
                } else {
                    btn.disabled = false;
                    btnText.textContent = 'START';
                    statusText.textContent = 'System Ready';
                }
            } catch (e) {}
        }

        async function startProcess() {
            if (running) return;
            const uidInput = document.getElementById('targetUid');
            const uid = uidInput.value.trim();
            if (!uid || !/^\d+$/.test(uid)) {
                alert('Please enter a valid numeric Target UID!');
                uidInput.focus();
                return;
            }

            const r = await fetch('/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ uid: uid })
            });
            const j = await r.json().catch(() => ({}));
            if (!r.ok) {
                alert(j.error || 'Start failed');
                return;
            }
            poll();
        }

        async function clearLogs() {
            await fetch('/clear', { method: 'POST' });
            document.getElementById('logBox').innerHTML = '';
            rendered = 0;
        }

        poll();
        setInterval(poll, 1000);
    </script>
</body>
</html>"""


def create_web_app() -> web.Application:
    app = web.Application()

    async def handle_index(request: web.Request) -> web.Response:
        return web.Response(text=HTML_PAGE, content_type="text/html")

    async def handle_status(request: web.Request) -> web.Response:
        return web.json_response({
            "running": bool(WEB_STATE.get("running")),
            "target_uid": WEB_STATE.get("target_uid", ""),
            "stats": WEB_STATE.get("stats", {}),
            "logs": list(WEB_LOGS),
        })

    async def handle_clear(request: web.Request) -> web.Response:
        WEB_LOGS.clear()
        return web.json_response({"ok": True})

    async def handle_start(request: web.Request) -> web.Response:
        try:
            data = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON"}, status=400)

        uid = str((data or {}).get("uid", "")).strip()
        region = str((data or {}).get("region") or os.environ.get("REGION", "BD")).upper()

        if not uid.isdigit():
            return web.json_response({"error": "Target UID must be numeric"}, status=400)

        if region not in ("BD", "IND"):
            region = "BD"

        if WEB_STATE.get("running"):
            return web.json_response({"error": "A follow job is already running"}, status=409)

        WEB_STATE["running"] = True
        WEB_STATE["target_uid"] = uid
        WEB_STATE["stats"] = {}

        WEB_STATE["task"] = asyncio.create_task(_run_web_job(uid, region))
        return web.json_response({"ok": True, "uid": uid, "region": region})

    app.router.add_get("/", handle_index)
    app.router.add_get("/status", handle_status)
    app.router.add_post("/start", handle_start)
    app.router.add_post("/clear", handle_clear)
    return app


async def _run_web_job(uid: str, region: str) -> None:
    stats = {"total": 0, "skipped": 0, "ok": 0, "fail": 0}

    try:
        log_msg(f"WEB JOB START · target={uid} · region={region}", "cyan")

        accounts, _ = load_accounts_from_files(BASE_DIR, region_filter=region)
        if not accounts:
            accounts, _ = load_accounts_from_files(BASE_DIR)

        if not accounts:
            log_msg("accounts.txt is empty! Add uid:password lines to accounts.txt.", "red")
            WEB_STATE["stats"] = stats
            return

        pool = FollowProxyPool(BASE_DIR)
        log_msg(f"Loaded {len(accounts)} accounts · {pool.count()} proxies", "gold")

        stats = await run_follow_batch(
            accounts=accounts,
            target_uid=uid,
            region=region,
            use_proxy=True,
            workers_n=6,
            delay_sec=0.20,
            unfollow=False,
            force_all=False,
            base_dir=BASE_DIR,
            pool_override=pool,
        )

        WEB_STATE["stats"] = stats
        log_msg(f"WEB JOB DONE · ok={stats.get('ok', 0)} fail={stats.get('fail', 0)}", "green")

    except Exception as e:
        log_msg(f"WEB JOB ERROR: {e}", "red")
        WEB_STATE["stats"] = stats

    finally:
        WEB_STATE["running"] = False


if __name__ == "__main__":
    try:
        if "--web" in sys.argv[1:] or os.environ.get("PORT"):
            app = create_web_app()
            web.run_app(
                app,
                host="0.0.0.0",
                port=int(os.environ.get("PORT", "10000")),
            )
        else:
            asyncio.run(main())
    except KeyboardInterrupt:
        print(f"\n{clr('● Closed.', 'green')}\n", flush=True)
