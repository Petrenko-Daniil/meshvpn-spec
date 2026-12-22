#!/usr/bin/env python3
"""Fixtures for the third-party subscription parser (spec/extsub/README.md §5).

The expected values in this file are written by hand from the parser contract
(spec/vectors/extsub/parse/README.md); this script only lays them out as input
files plus suite JSON, computes fake keys and base64/gzip wrappers, and checks
that the committed files are up to date. It does not parse anything and
shares no code with the Go implementation under test.

All servers are example.net names or documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32); all keys and UUIDs are fake.

Usage:
    python3 spec/vectors/extsub/parse/gen_fixtures.py          # (re)write files
    python3 spec/vectors/extsub/parse/gen_fixtures.py --check  # exit 1 if stale

Python 3 standard library only.
"""

import base64
import gzip
import hashlib
import json
import os
import sys

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
GENERATOR = "spec/vectors/extsub/parse/gen_fixtures.py (hand-written expectations)"
SPEC = "spec/extsub/README.md §5; spec/vectors/extsub/parse/README.md"

# ---------------------------------------------------------------------------
# Fake material


def b64(b):
    return base64.b64encode(b).decode()


def b64url_nopad(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


WG_PRIV = b64(bytes([0x11] * 32))
WG_PUB = b64(bytes([0x12] * 32))
WG_PSK = b64(bytes([0x13] * 32))
WG_PUB_PLUS = b64(bytes([0xFB] * 32))  # contains '+' and '/'
REALITY_PBK = b64url_nopad(bytes([0x22] * 32))
SS2022_KEY32 = b64(bytes([0x33] * 32))
SS2022_KEY16 = b64(bytes([0x44] * 16))
PIN = "ab" * 32

U1 = "11111111-2222-4333-8444-555555555551"
U2 = "11111111-2222-4333-8444-555555555552"
U3 = "11111111-2222-4333-8444-555555555553"
U4 = "11111111-2222-4333-8444-555555555554"
U5 = "11111111-2222-4333-8444-555555555555"

# ---------------------------------------------------------------------------
# Expected-value helpers (omit empty fields, as the normalized JSON does)


def ep(protocol, server, port, name=None, **kw):
    d = {"protocol": protocol, "server": server, "port": port}
    if name:
        d["name"] = name
    for k, v in kw.items():
        if v is None or v == "" or v == {} or v == []:
            continue
        d[k] = v
    return d


def tr(type_="tcp", **kw):
    d = {"type": type_}
    d.update({k: v for k, v in kw.items() if v not in (None, "")})
    return d


def tls(security="tls", **kw):
    d = {"security": security}
    d.update({k: v for k, v in kw.items() if v not in (None, "", [], False)})
    return d


def err(kind, index, code, name=None):
    d = {"kind": kind, "index": index, "code": code}
    if name:
        d["name"] = name
    return d


def result(fmt, endpoints, errors=None, unsupported=None, truncated=0, warnings=0):
    d = {"format": fmt, "endpoints": endpoints}
    if unsupported:
        d["unsupported"] = unsupported
    if errors:
        d["errors"] = errors
    if truncated:
        d["truncated"] = truncated
    if warnings:
        d["warnings"] = warnings
    return d


def vmess_link(obj):
    return "vmess://" + b64(json.dumps(obj, separators=(",", ":")).encode())


# ---------------------------------------------------------------------------
# Shared URI lines and their normalized form

L_VLESS_REALITY = (
    f"vless://{U1}@vless-r.example.net:443?encryption=none&security=reality"
    f"&sni=www.example.net&fp=chrome&pbk={REALITY_PBK}&sid=0a1b2c3d&spx=%2F"
    f"&type=tcp&flow=xtls-rprx-vision#Reality%20NL"
)
E_VLESS_REALITY = ep(
    "vless", "vless-r.example.net", 443, "Reality NL", uuid=U1, flow="xtls-rprx-vision",
    transport=tr("tcp"),
    tls=tls("reality", sni="www.example.net", fingerprint="chrome",
            public_key=REALITY_PBK, short_id="0a1b2c3d", spider_x="/"),
)

L_VLESS_WS = (
    f"vless://{U2}@192.0.2.10:8443?security=tls&type=ws&host=cdn.example.net"
    f"&path=%2Fws%3Fed%3D2048&sni=cdn.example.net&alpn=h2,http/1.1&fp=firefox#WS"
)
E_VLESS_WS = ep(
    "vless", "192.0.2.10", 8443, "WS", uuid=U2,
    transport=tr("ws", host="cdn.example.net", path="/ws?ed=2048"),
    tls=tls("tls", sni="cdn.example.net", alpn=["h2", "http/1.1"], fingerprint="firefox"),
)

L_VLESS_XHTTP = (
    f"vless://{U3}@xhttp.example.net:443?security=reality&type=xhttp&path=%2Fxh"
    f"&mode=packet-up&sni=www.example.net&pbk={REALITY_PBK}&sid=&fp=chrome"
    f"&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D&pqv=x#XHTTP"
)
E_VLESS_XHTTP = ep(
    "vless", "xhttp.example.net", 443, "XHTTP", uuid=U3,
    transport=tr("xhttp", path="/xh", mode="packet-up"),
    tls=tls("reality", sni="www.example.net", fingerprint="chrome", public_key=REALITY_PBK),
    extra={"extra": '{"xPaddingBytes":"100-1000"}', "pqv": "x"},
)

L_TROJAN_GRPC = (
    "trojan://p%40ss%2Fword@trojan.example.net:443?security=tls&type=grpc"
    "&serviceName=svc&mode=multi&sni=trojan.example.net#Trojan%20gRPC"
)
E_TROJAN_GRPC = ep(
    "trojan", "trojan.example.net", 443, "Trojan gRPC", password="p@ss/word",
    transport=tr("grpc", service_name="svc", mode="multi"),
    tls=tls("tls", sni="trojan.example.net"),
)

L_HY2 = "hy2://secret-auth@hy2.example.net:8443?sni=hy2.example.net#HY2"
E_HY2 = ep("hysteria2", "hy2.example.net", 8443, "HY2", password="secret-auth",
           tls=tls("tls", sni="hy2.example.net"))

L_HYSTERIA2 = (
    "hysteria2://user:pass@198.51.100.7:443,20000-30000/?obfs=salamander"
    f"&obfs-password=obfspw&pinSHA256={':'.join(PIN.upper()[i:i+2] for i in range(0, 64, 2))}"
    "&sni=hy.example.net&upmbps=100#Hy2%20hop"
)
E_HYSTERIA2 = ep(
    "hysteria2", "198.51.100.7", 443, "Hy2 hop", password="user:pass",
    tls=tls("tls", sni="hy.example.net", pin_sha256=[PIN]),
    hysteria2={"obfs": "salamander", "obfs_password": "obfspw", "ports": "443,20000-30000"},
    extra={"upmbps": "100"},
)

L_SS_SIP002 = ("ss://" + b64url_nopad(b"aes-256-gcm:sspass")
               + "@ss.example.net:8388#SS%20AEAD")
E_SS_SIP002 = ep("shadowsocks", "ss.example.net", 8388, "SS AEAD",
                 method="aes-256-gcm", password="sspass")

L_SS_2022 = ("ss://2022-blake3-aes-256-gcm:" + SS2022_KEY32.replace("=", "%3D")
             + "@[2001:db8::5]:8389#SS2022")
E_SS_2022 = ep("shadowsocks", "2001:db8::5", 8389, "SS2022",
               method="2022-blake3-aes-256-gcm", password=SS2022_KEY32)

L_SS_LEGACY = "ss://" + b64(b"chacha20-poly1305:legacy-pw@192.0.2.20:8390") + "#Legacy"
E_SS_LEGACY = ep("shadowsocks", "192.0.2.20", 8390, "Legacy",
                 method="chacha20-ietf-poly1305", password="legacy-pw")

L_VMESS = vmess_link({
    "v": "2", "ps": "VMess WS", "add": "vmess.example.net", "port": "443", "id": U4,
    "aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": "vmess.example.net",
    "path": "/vm", "tls": "tls", "sni": "vmess.example.net", "alpn": "", "fp": "",
    "custom": "kept",
})
E_VMESS = ep(
    "vmess", "vmess.example.net", 443, "VMess WS", uuid=U4, method="auto",
    transport=tr("ws", host="vmess.example.net", path="/vm"),
    tls=tls("tls", sni="vmess.example.net"),
    extra={"custom": "kept"},
)

L_TUIC = (f"tuic://{U5}:tuicpw@tuic.example.net:443?congestion_control=bbr"
          "&udp_relay_mode=native&alpn=h3&sni=tuic.example.net#TUIC")
E_TUIC = ep("tuic", "tuic.example.net", 443, "TUIC", uuid=U5, password="tuicpw",
            tls=tls("tls", sni="tuic.example.net", alpn=["h3"]),
            tuic={"congestion_control": "bbr", "udp_relay_mode": "native"})

PLAIN_LIST_LINES = [
    "# provider comment",
    L_VLESS_REALITY,
    "",
    L_VLESS_WS,
    L_VLESS_XHTTP,
    L_TROJAN_GRPC,
    L_HY2,
    L_HYSTERIA2,
    L_SS_SIP002,
    L_SS_2022,
    L_SS_LEGACY,
    L_VMESS,
    L_TUIC,
]
PLAIN_LIST_EXPECT = [E_VLESS_REALITY, E_VLESS_WS, E_VLESS_XHTTP, E_TROJAN_GRPC, E_HY2,
                     E_HYSTERIA2, E_SS_SIP002, E_SS_2022, E_SS_LEGACY, E_VMESS, E_TUIC]

L_VALID_TAIL = f"vless://{U5}@tail.example.net:443?security=tls&sni=tail.example.net#Tail"
E_VALID_TAIL = ep("vless", "tail.example.net", 443, "Tail", uuid=U5, transport=tr("tcp"),
                  tls=tls("tls", sni="tail.example.net"))


def vless_tls(host, port=443, name="x", extra_q=""):
    return f"vless://{U1}@{host}:{port}?security=tls&sni=sni.example.net{extra_q}#{name}"


def e_vless_tls(host, port=443, name="x", **kw):
    return ep("vless", host, port, name, uuid=U1, transport=tr("tcp"),
              tls=tls("tls", sni="sni.example.net", **kw))


# ---------------------------------------------------------------------------
# JSON documents

SINGBOX_CONFIG = {
    "log": {"level": "warn"},
    "dns": {"servers": [{"address": "tls://dns.example.net"}]},
    "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 2080}],
    "outbounds": [
        {"type": "selector", "tag": "proxy", "outbounds": ["sb-reality", "sb-vmess"]},
        {"type": "vless", "tag": "sb-reality", "server": "sb.example.net", "server_port": 443,
         "uuid": U1, "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
         "tls": {"enabled": True, "server_name": "www.example.net",
                 "utls": {"enabled": True, "fingerprint": "chrome"},
                 "reality": {"enabled": True, "public_key": REALITY_PBK, "short_id": "ab12"}}},
        {"type": "vmess", "tag": "sb-vmess", "server": "192.0.2.30", "server_port": 443,
         "uuid": U2, "security": "auto", "alter_id": 0,
         "tls": {"enabled": True, "server_name": "vm.example.net", "alpn": ["http/1.1"]},
         "transport": {"type": "ws", "path": "/vm", "headers": {"Host": "vm.example.net"},
                       "max_early_data": 2048}},
        {"type": "trojan", "tag": "sb-trojan", "server": "tr.example.net", "server_port": 443,
         "password": "trpw", "tls": {"enabled": True, "server_name": "tr.example.net"},
         "transport": {"type": "grpc", "service_name": "grpcsvc"},
         "multiplex": {"enabled": True}},
        {"type": "shadowsocks", "tag": "sb-ss", "server": "ss.example.net", "server_port": 8388,
         "method": "2022-blake3-aes-128-gcm", "password": SS2022_KEY16},
        {"type": "hysteria2", "tag": "sb-hy2", "server": "hy.example.net", "server_port": 443,
         "server_ports": ["20000:30000"], "password": "hypw", "up_mbps": 50,
         "obfs": {"type": "salamander", "password": "obfs"},
         "tls": {"enabled": True, "server_name": "hy.example.net", "alpn": ["h3"]}},
        {"type": "tuic", "tag": "sb-tuic", "server": "tuic.example.net", "server_port": 443,
         "uuid": U3, "password": "tpw", "congestion_control": "cubic",
         "tls": {"enabled": True, "server_name": "tuic.example.net"}},
        {"type": "wireguard", "tag": "sb-wg", "server": "198.51.100.9", "server_port": 51820,
         "local_address": ["10.7.0.2/32", "fd00:7::2/128"], "private_key": WG_PRIV,
         "peer_public_key": WG_PUB, "pre_shared_key": WG_PSK, "reserved": [1, 2, 3], "mtu": 1408},
        {"type": "socks", "tag": "sb-socks", "server": "socks.example.net", "server_port": 1080},
        {"type": "vless", "tag": "sb-chain", "server": "chain.example.net", "server_port": 443,
         "uuid": U4, "detour": "sb-trojan",
         "tls": {"enabled": True, "server_name": "chain.example.net"}},
        {"type": "trojan", "tag": "sb-file", "server": "file.example.net", "server_port": 443,
         "password": "x", "tls": {"enabled": True, "certificate_path": "/etc/ca.pem"}},
        {"type": "vless", "tag": "sb-plain", "server": "plain.example.net", "server_port": 443,
         "uuid": U5},
        {"type": "vless", "tag": "sb-loop", "server": "127.0.0.1", "server_port": 443,
         "uuid": U5, "tls": {"enabled": True}},
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
        {"type": "dns", "tag": "dns-out"},
        {"type": "urltest", "tag": "auto", "outbounds": ["sb-reality"]},
    ],
    "route": {"rule_set": [{"type": "remote", "url": "https://rules.example.net/x.srs"}]},
}
SINGBOX_EXPECT = result("singbox_json", [
    ep("vless", "sb.example.net", 443, "sb-reality", uuid=U1, flow="xtls-rprx-vision",
       transport=tr("tcp"),
       tls=tls("reality", sni="www.example.net", fingerprint="chrome",
               public_key=REALITY_PBK, short_id="ab12"),
       extra={"packet_encoding": "xudp"}),
    ep("vmess", "192.0.2.30", 443, "sb-vmess", uuid=U2, method="auto",
       transport=tr("ws", host="vm.example.net", path="/vm"),
       tls=tls("tls", sni="vm.example.net", alpn=["http/1.1"]),
       extra={"transport.max_early_data": "2048"}),
    ep("trojan", "tr.example.net", 443, "sb-trojan", password="trpw",
       transport=tr("grpc", service_name="grpcsvc"),
       tls=tls("tls", sni="tr.example.net"),
       extra={"multiplex": '{"enabled":true}'}),
    ep("shadowsocks", "ss.example.net", 8388, "sb-ss", method="2022-blake3-aes-128-gcm",
       password=SS2022_KEY16),
    ep("hysteria2", "hy.example.net", 443, "sb-hy2", password="hypw",
       tls=tls("tls", sni="hy.example.net", alpn=["h3"]),
       hysteria2={"obfs": "salamander", "obfs_password": "obfs", "ports": "20000-30000"},
       extra={"up_mbps": "50"}),
    ep("tuic", "tuic.example.net", 443, "sb-tuic", uuid=U3, password="tpw",
       tls=tls("tls", sni="tuic.example.net"), tuic={"congestion_control": "cubic"}),
    ep("wireguard", "198.51.100.9", 51820, "sb-wg",
       wireguard={"private_key": WG_PRIV, "public_key": WG_PUB, "preshared_key": WG_PSK,
                  "addresses": ["10.7.0.2/32", "fd00:7::2/128"], "mtu": 1408,
                  "reserved": [1, 2, 3]}),
], errors=[
    err("outbound", 8, "unsupported_protocol", "sb-socks"),
    err("outbound", 9, "chaining", "sb-chain"),
    err("outbound", 10, "file_path", "sb-file"),
    err("outbound", 11, "no_tls", "sb-plain"),
    err("outbound", 12, "forbidden_address", "sb-loop"),
])

XRAY_CONFIG = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 10808, "protocol": "socks"}],
    "outbounds": [
        {"protocol": "vless", "tag": "xr-reality",
         "settings": {"vnext": [{"address": "xr.example.net", "port": 443,
                                 "users": [{"id": U1, "flow": "xtls-rprx-vision",
                                            "encryption": "none"}]}]},
         "streamSettings": {"network": "raw", "security": "reality",
                            "realitySettings": {"serverName": "www.example.net",
                                                "fingerprint": "chrome",
                                                "publicKey": REALITY_PBK, "shortId": "",
                                                "spiderX": "/"}}},
        {"protocol": "vless", "tag": "xr-xhttp",
         "settings": {"vnext": [{"address": "192.0.2.40", "port": 443,
                                 "users": [{"id": U2, "encryption": "none"}]}]},
         "streamSettings": {"network": "xhttp", "security": "tls",
                            "tlsSettings": {"serverName": "xh.example.net",
                                            "alpn": ["h2"], "fingerprint": "chrome"},
                            "xhttpSettings": {"path": "/x", "host": "xh.example.net",
                                              "mode": "auto"}},
         "mux": {"enabled": False}},
        {"protocol": "vmess", "tag": "xr-vmess",
         "settings": {"vnext": [{"address": "vm.example.net", "port": 80,
                                 "users": [{"id": U3, "alterId": 0,
                                            "security": "chacha20-poly1305"}]}]},
         "streamSettings": {"network": "ws", "wsSettings": {"path": "/v",
                                                            "headers": {"Host": "vm.example.net"}}}},
        {"protocol": "trojan", "tag": "xr-trojan",
         "settings": {"servers": [{"address": "tr.example.net", "port": 443, "password": "trpw"}]},
         "streamSettings": {"network": "tcp", "security": "tls",
                            "tlsSettings": {"serverName": "tr.example.net"}}},
        {"protocol": "shadowsocks", "tag": "xr-ss",
         "settings": {"servers": [{"address": "198.51.100.3", "port": 8388,
                                   "method": "aes-128-gcm", "password": "sspw"}]}},
        {"protocol": "wireguard", "tag": "xr-wg",
         "settings": {"secretKey": WG_PRIV, "address": ["10.9.0.2/32"], "mtu": 1420,
                      "peers": [{"endpoint": "wg.example.net:51820", "publicKey": WG_PUB,
                                 "keepAlive": 25}]}},
        {"protocol": "freedom", "tag": "direct"},
        {"protocol": "blackhole", "tag": "block"},
        {"protocol": "dns", "tag": "dns-out"},
        {"protocol": "vless", "tag": "xr-chain", "proxySettings": {"tag": "xr-trojan"},
         "settings": {"vnext": [{"address": "c.example.net", "port": 443,
                                 "users": [{"id": U4, "encryption": "none"}]}]},
         "streamSettings": {"security": "tls"}},
        {"protocol": "vless", "tag": "xr-dialer",
         "settings": {"vnext": [{"address": "d.example.net", "port": 443,
                                 "users": [{"id": U4, "encryption": "none"}]}]},
         "streamSettings": {"security": "tls", "sockopt": {"dialerProxy": "xr-trojan"}}},
        {"protocol": "socks", "tag": "xr-socks",
         "settings": {"servers": [{"address": "s.example.net", "port": 1080}]}},
        {"protocol": "vmess", "tag": "xr-legacy",
         "settings": {"vnext": [{"address": "old.example.net", "port": 443,
                                 "users": [{"id": U5, "alterId": 64}]}]}},
    ],
    "routing": {"rules": []},
}
XRAY_EXPECT = result("xray_json", [
    ep("vless", "xr.example.net", 443, "xr-reality", uuid=U1, flow="xtls-rprx-vision",
       transport=tr("tcp"),
       tls=tls("reality", sni="www.example.net", fingerprint="chrome",
               public_key=REALITY_PBK, spider_x="/")),
    ep("vless", "192.0.2.40", 443, "xr-xhttp", uuid=U2,
       transport=tr("xhttp", host="xh.example.net", path="/x"),
       tls=tls("tls", sni="xh.example.net", alpn=["h2"], fingerprint="chrome"),
       extra={"mux": '{"enabled":false}'}),
    ep("vmess", "vm.example.net", 80, "xr-vmess", uuid=U3, method="chacha20-poly1305",
       transport=tr("ws", host="vm.example.net", path="/v")),
    ep("trojan", "tr.example.net", 443, "xr-trojan", password="trpw", transport=tr("tcp"),
       tls=tls("tls", sni="tr.example.net")),
    ep("shadowsocks", "198.51.100.3", 8388, "xr-ss", method="aes-128-gcm", password="sspw"),
    ep("wireguard", "wg.example.net", 51820, "xr-wg",
       wireguard={"private_key": WG_PRIV, "public_key": WG_PUB, "addresses": ["10.9.0.2/32"],
                  "mtu": 1420, "keepalive": 25}),
], errors=[
    err("outbound", 9, "chaining", "xr-chain"),
    err("outbound", 10, "chaining", "xr-dialer"),
    err("outbound", 11, "unsupported_protocol", "xr-socks"),
    err("outbound", 12, "vmess_alterid", "xr-legacy"),
])

XRAY_ARRAY = [
    {"remarks": "cfg-a", "outbounds": [
        {"protocol": "trojan", "tag": "proxy",
         "settings": {"servers": [{"address": "a.example.net", "port": 443, "password": "pa"}]},
         "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "a.example.net"}}},
        {"protocol": "freedom", "tag": "direct"}]},
    {"remarks": "cfg-b", "outbounds": [
        {"protocol": "trojan", "tag": "proxy",
         "settings": {"servers": [{"address": "b.example.net", "port": 443, "password": "pb"}]},
         "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "b.example.net"}}},
        {"protocol": "blackhole", "tag": "block"}]},
]
XRAY_ARRAY_EXPECT = result("xray_json", [
    ep("trojan", "a.example.net", 443, "proxy", password="pa", transport=tr("tcp"),
       tls=tls("tls", sni="a.example.net")),
    ep("trojan", "b.example.net", 443, "proxy", password="pb", transport=tr("tcp"),
       tls=tls("tls", sni="b.example.net")),
])

# ---------------------------------------------------------------------------
# WireGuard / AmneziaWG

WG_CONF = f"""[Interface]
PrivateKey = {WG_PRIV}
Address = 10.8.0.2/32, fd00:8::2/128
DNS = 1.1.1.1
MTU = 1380
PostUp = iptables -A FORWARD -j ACCEPT
Table = off

[Peer]
PublicKey = {WG_PUB}
PresharedKey = {WG_PSK}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = wg.example.net:51820
PersistentKeepalive = 25
"""
WG_CONF_EXPECT = result("wg_conf", [
    ep("wireguard", "wg.example.net", 51820,
       wireguard={"private_key": WG_PRIV, "public_key": WG_PUB, "preshared_key": WG_PSK,
                  "addresses": ["10.8.0.2/32", "fd00:8::2/128"], "mtu": 1380,
                  "keepalive": 25}),
])

AWG_CONF = f"""# AmneziaWG client
[Interface]
PrivateKey = {WG_PRIV}
Address = 10.8.1.2/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 32
H1 = 1234567891
H2 = 1234567892
H3 = 1234567893
H4 = 1234567894
I1 = <b 0xc0ffee><r 16>
ListenPort = 51000

[Peer]
PublicKey = {WG_PUB}
AllowedIPs = 0.0.0.0/0
Endpoint = [2001:db8::9]:51820
"""
AWG_CONF_EXPECT = result("wg_conf", [
    ep("awg", "2001:db8::9", 51820,
       wireguard={"private_key": WG_PRIV, "public_key": WG_PUB, "addresses": ["10.8.1.2/32"],
                  "jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 32,
                  "h1": "1234567891", "h2": "1234567892", "h3": "1234567893",
                  "h4": "1234567894", "i1": "<b 0xc0ffee><r 16>"},
       extra={"interface.ListenPort": "51000"}),
])

WG_CONF_PEERS = f"""[Interface]
PrivateKey = {WG_PRIV}
Address = 10.8.2.2/32

[Peer]
PublicKey = not-a-key
Endpoint = a.example.net:51820

[Peer]
PublicKey = {WG_PUB}
Endpoint = 192.168.1.1:51820

[Peer]
PublicKey = {WG_PUB}
Endpoint = c.example.net:51820
"""
WG_CONF_PEERS_EXPECT = result("wg_conf", [
    ep("wireguard", "c.example.net", 51820,
       wireguard={"private_key": WG_PRIV, "public_key": WG_PUB, "addresses": ["10.8.2.2/32"]}),
], errors=[err("peer", 0, "bad_key"), err("peer", 1, "forbidden_address")])

AWG_URIS = [
    (f"awg://{WG_PRIV.replace('=', '%3D')}@awg.example.net:51820?publickey={WG_PUB_PLUS}"
     "&address=10.8.3.2/32&mtu=1280&jc=3&jmin=50&jmax=1000&s1=0&s2=0"
     "&h1=1&h2=2&h3=3&h4=4&i1=%3Cr%2010%3E#AWG%20link"),
    (f"wireguard://{WG_PRIV}@198.51.100.20:51820?publickey={WG_PUB}"
     "&presharedkey=" + WG_PSK.replace("=", "%3D") +
     "&address=10.8.4.2/32,fd00:4::2/128&reserved=0,0,7&keepalive=15#WG%20link"),
    f"wg://{WG_PRIV}@wg.example.net:51820?publickey={WG_PUB}#No%20address",
]
AWG_URIS_EXPECT = result("uri_list", [
    ep("awg", "awg.example.net", 51820, "AWG link",
       wireguard={"private_key": WG_PRIV, "public_key": WG_PUB_PLUS,
                  "addresses": ["10.8.3.2/32"], "mtu": 1280, "jc": 3, "jmin": 50,
                  "jmax": 1000, "h1": "1", "h2": "2", "h3": "3", "h4": "4", "i1": "<r 10>"}),
    ep("wireguard", "198.51.100.20", 51820, "WG link",
       wireguard={"private_key": WG_PRIV, "public_key": WG_PUB, "preshared_key": WG_PSK,
                  "addresses": ["10.8.4.2/32", "fd00:4::2/128"], "reserved": [0, 0, 7],
                  "keepalive": 15}),
], errors=[err("line", 3, "bad_param", "No address")])

# ---------------------------------------------------------------------------
# Rejections in a URI list (one defect per entry)

REJECT_LINES = [
    (f"vless://{U1}@none.example.net:443?security=none#NoTLS", "no_tls"),
    (vless_tls("127.0.0.1", name="Loop"), "forbidden_address"),
    (vless_tls("0.0.0.0", 1, "Expires 2027-01-01"), "forbidden_address"),
    (vless_tls("10.1.2.3", name="RFC1918"), "forbidden_address"),
    (vless_tls("[fe80::1]", name="LinkLocal"), "forbidden_address"),
    (vless_tls("100.64.0.1", name="CGNAT"), "forbidden_address"),
    (vless_tls("localhost", name="Localhost"), "forbidden_address"),
    (vless_tls("2130706433", name="DecimalIP"), "bad_host"),
    ("trojan://pw@tr.example.net:443?security=tls&allowInsecure=1#Insecure", "insecure_tls"),
    ("ss://" + b64url_nopad(b"rc4-md5:pw") + "@ss.example.net:8388#RC4", "weak_cipher"),
    ("ss://" + b64url_nopad(b"aes-128-gcm:pw")
     + "@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dhttp#Plugin", "sip003_plugin"),
    ("ss://2022-blake3-aes-256-gcm:" + SS2022_KEY16.replace("=", "%3D")
     + "@ss.example.net:8388#ShortKey", "bad_credentials"),
    (vmess_link({"v": "2", "ps": "AlterID", "add": "vm.example.net", "port": 443, "id": U2,
                 "aid": 64, "net": "tcp", "tls": "tls"}), "vmess_alterid"),
    ("vmess://bm90LWpzb24", "malformed_uri"),
    ("ssr://c29tZXRoaW5n", "unsupported_protocol"),
    ("socks://dXNlcjpwYXNz@socks.example.net:1080#Socks", "unsupported_protocol"),
    ("https://sub.example.net/nested", "unsupported_protocol"),
    ("STATUS=expires in 3 days", "not_uri"),
    (f"vless://not-a-uuid@bad.example.net:443?security=tls#BadUUID", "bad_credentials"),
    (vless_tls("port.example.net", 70000, "BadPort"), "bad_port"),
    (vless_tls("kcp.example.net", name="KCP", extra_q="&type=kcp"), "unsupported_transport"),
    (f"vless://{U1}@r.example.net:443?security=reality&sni=r.example.net&pbk=short#BadPBK",
     "bad_key"),
    (vless_tls("flow.example.net", name="BadFlow", extra_q="&flow=xtls-rprx-direct"),
     "bad_param"),
    (f"trojan://pw@tr.example.net:443?security=reality&pbk={REALITY_PBK}#TrojanReality",
     "unsupported_security"),
    ("hy2://pw@hy.example.net:443?obfs=gecko#BadObfs", "bad_param"),
    ("vless://" + U1 + "@nohost.example.net?security=tls#NoPort", "bad_port"),
]


def label_of(line):
    if line.startswith("vmess://"):
        try:
            return json.loads(base64.b64decode(line[8:] + "==="[: (4 - len(line[8:]) % 4) % 4]))["ps"]
        except Exception:
            return None
    if "#" not in line:
        return None
    from urllib.parse import unquote
    return unquote(line.split("#", 1)[1])


def reject_case():
    lines = ["# rejections, one defect per entry"]
    errors = []
    for i, (line, code) in enumerate(REJECT_LINES):
        lines.append(line)
        errors.append(err("line", i + 2, code, label_of(line)))
    lines.append(L_VALID_TAIL)
    return "\n".join(lines) + "\n", result("uri_list", [E_VALID_TAIL], errors=errors)


# ---------------------------------------------------------------------------
# Cases

def build_cases():
    cases = []  # (name, comment, files{name: bytes}, input, expect)

    def add(name, comment, data, expect, options=None, ext="txt"):
        fname = f"inputs/{name}.{ext}"
        inp = {"file": fname}
        if options:
            inp["options"] = options
        cases.append((name, comment, {fname: data}, inp, expect))

    plain = "\n".join(PLAIN_LIST_LINES) + "\n"
    add("uri_plain_all_protocols",
        "Plain URI list: every MVP scheme, comment and blank lines ignored, fragment is the label.",
        plain.encode(), result("uri_list", PLAIN_LIST_EXPECT))

    std = b64(plain.encode())
    wrapped = "\n".join(std[i:i + 76] for i in range(0, len(std), 76)) + "\n"
    add("base64_std_wrapped", "Standard base64 with padding, wrapped at 76 columns, CRLF-free.",
        wrapped.encode(), result("base64_uri_list", PLAIN_LIST_EXPECT))

    small = "\r\n".join([L_VLESS_REALITY, L_HY2]) + "\r\n"
    add("base64_urlsafe_nopad_crlf",
        "URL-safe base64 without padding of a CRLF-separated list.",
        b64url_nopad(small.encode()).encode(),
        result("base64_uri_list", [E_VLESS_REALITY, E_HY2]))

    add("gzip_uri_list", "A gzip body (magic 1f 8b) is inflated before detection.",
        gzip.compress((L_HY2 + "\n").encode(), mtime=0),
        result("uri_list", [E_HY2]), ext="bin")

    data, exp = reject_case()
    add("uri_rejections", "One defect per entry; every bad entry is reported, the valid tail "
        "survives.", data.encode(), exp)

    add("uri_insecure_allowed", "allow_insecure_tls keeps the entry and sets warning bit 1.",
        b"trojan://pw@tr.example.net:443?security=tls&sni=tr.example.net&allowInsecure=1#I\n",
        result("uri_list", [ep("trojan", "tr.example.net", 443, "I", password="pw",
                                transport=tr("tcp"),
                                tls=tls("tls", sni="tr.example.net", insecure=True))],
               warnings=2),
        options={"allow_insecure_tls": True})

    dedup = "\n".join([
        vless_tls("dup.example.net", name="First"),
        vless_tls("dup.example.net", name="Second"),
        vless_tls("dup.example.net", name="Other", extra_q="&fp=chrome"),
    ]) + "\n"
    add("uri_dedup_keeps_first",
        "Duplicates (equal except the label) collapse to the first occurrence.",
        dedup.encode(), result("uri_list", [
            e_vless_tls("dup.example.net", name="First"),
            e_vless_tls("dup.example.net", name="Other", fingerprint="chrome"),
        ]))

    v6 = "\n".join([
        vless_tls("[2001:db8::1]", name="V6"),
        vless_tls("[::1]", name="V6Loop"),
        vless_tls("[::ffff:127.0.0.1]", name="Mapped"),
        vless_tls("[fd00::1]", name="ULA"),
        vless_tls("[ff02::1]", name="Multicast"),
    ]) + "\n"
    add("uri_ipv6", "IPv6 literals: documentation range accepted; loopback, IPv4-mapped "
        "loopback, ULA and multicast rejected.", v6.encode(),
        result("uri_list", [e_vless_tls("2001:db8::1", name="V6")], errors=[
            err("line", 2, "forbidden_address", "V6Loop"),
            err("line", 3, "forbidden_address", "Mapped"),
            err("line", 4, "forbidden_address", "ULA"),
            err("line", 5, "forbidden_address", "Multicast"),
        ]))

    add("uri_overlay_prefix", "forbidden_prefixes (the network overlay prefix) are rejected "
        "like private ranges.",
        (vless_tls("203.0.113.5", name="Overlay") + "\n"
         + vless_tls("198.51.100.5", name="Public") + "\n").encode(),
        result("uri_list", [e_vless_tls("198.51.100.5", name="Public")],
               errors=[err("line", 1, "forbidden_address", "Overlay")]),
        options={"forbidden_prefixes": ["203.0.113.0/24"]})

    long_name = "%E2%98%85" * 70  # 70 x U+2605
    labels = "\n".join([
        vless_tls("a.example.net", name="%1B%5B31mRed%1B%5B0m%07%20Name%E2%80%AE"),
        vless_tls("b.example.net", name=long_name),
        vless_tls("c.example.net", name="%20%20%0A"),
    ]) + "\n"
    add("uri_label_sanitize", "Labels: ANSI escapes, C0/C1 and bidi controls stripped, trimmed, "
        "truncated to 64 runes; an empty label is omitted.", labels.encode(),
        result("uri_list", [
            e_vless_tls("a.example.net", name="Red Name"),
            e_vless_tls("b.example.net", name="★" * 64),
            ep("vless", "c.example.net", 443, None, uuid=U1, transport=tr("tcp"),
               tls=tls("tls", sni="sni.example.net")),
        ]))

    add("uri_line_too_long", "A line over max_line_bytes is skipped and reported.",
        (vless_tls("long.example.net", name="L" * 300) + "\n" + L_HY2 + "\n").encode(),
        result("uri_list", [E_HY2], errors=[err("line", 1, "line_too_long")]),
        options={"limits": {"max_line_bytes": 200}})

    add("uri_engine_unsupported", "Protocols outside engine_protocols go to `unsupported` "
        "with warning bit 3.", (L_VLESS_REALITY + "\n" + L_VMESS + "\n").encode(),
        result("uri_list", [E_VLESS_REALITY], unsupported=[E_VMESS], warnings=8),
        options={"engine_protocols": ["vless", "trojan", "hysteria2", "shadowsocks"]})

    add("awg_and_wireguard_uris", "awg://, wireguard:// and wg:// links; address is required.",
        ("\n".join(AWG_URIS) + "\n").encode(), AWG_URIS_EXPECT)

    add("wg_conf", "WireGuard .conf: DNS, PostUp, Table and AllowedIPs are stripped.",
        WG_CONF.encode(), WG_CONF_EXPECT, ext="conf")
    add("awg_conf", "AmneziaWG .conf: AWG scalars make the protocol awg; unknown keys kept as "
        "extra.", AWG_CONF.encode(), AWG_CONF_EXPECT, ext="conf")
    add("wg_conf_bad_peers", "Errors are per [Peer]; the valid peer survives.",
        WG_CONF_PEERS.encode(), WG_CONF_PEERS_EXPECT, ext="conf")

    def jdump(o):
        return (json.dumps(o, indent=2) + "\n").encode()

    add("singbox_config", "sing-box config: non-proxy sections and outbounds ignored; "
        "per-outbound rejections.", jdump(SINGBOX_CONFIG), SINGBOX_EXPECT, ext="json")
    add("singbox_single_outbound", "A single sing-box outbound object.",
        jdump(SINGBOX_CONFIG["outbounds"][3]),
        result("singbox_json", [SINGBOX_EXPECT["endpoints"][2]]), ext="json")
    add("singbox_outbound_array", "A top-level array of sing-box outbounds.",
        jdump([SINGBOX_CONFIG["outbounds"][4], {"type": "direct", "tag": "d"},
               SINGBOX_CONFIG["outbounds"][7]]),
        result("singbox_json", [SINGBOX_EXPECT["endpoints"][3], SINGBOX_EXPECT["endpoints"][6]]),
        ext="json")
    add("xray_config", "Xray config: freedom/blackhole/dns ignored; proxySettings and "
        "dialerProxy rejected as chaining.", jdump(XRAY_CONFIG), XRAY_EXPECT, ext="json")
    add("xray_config_array", "A top-level array of Xray configs (panel export).",
        jdump(XRAY_ARRAY), XRAY_ARRAY_EXPECT, ext="json")

    add("json_remote_include", "Provider/remote include keys reject the whole document.",
        jdump({"outbound_providers": [{"type": "remote", "url": "https://p.example.net/x"}],
               "outbounds": [SINGBOX_CONFIG["outbounds"][4]]}),
        {"error": "err_remote_include"}, ext="json")
    add("json_invalid", "Truncated JSON.", b'{"outbounds": [{"type": "vless",',
        {"error": "err_invalid_json"}, ext="json")
    deep = '{"outbounds":[{"type":"vless","x":' + "[" * 14 + "]" * 14 + "}]}"
    add("json_nesting_depth", "17 nested containers exceed the depth limit of 16.",
        deep.encode(), {"error": "err_nesting_depth"}, ext="json")
    ok_deep = '{"outbounds":[{"type":"direct","x":' + "[" * 13 + "]" * 13 + "}]}"
    add("json_nesting_depth_ok", "Exactly 16 nested containers are accepted.",
        ok_deep.encode(), result("singbox_json", []), ext="json")
    add("json_no_outbounds", "JSON without outbounds is not a subscription.",
        jdump({"inbounds": []}), {"error": "err_unknown_format"}, ext="json")

    add("empty_body", "Whitespace only.", b" \n\r\n", result("empty", []))
    add("unknown_text", "Text that is neither a URI list nor base64.",
        b"Hello, this is not a subscription.\n", {"error": "err_unknown_format"})
    add("html_page", "An HTML error page.",
        b"<!DOCTYPE html><html><body>403</body></html>\n", {"error": "err_unknown_format"},
        ext="html")
    add("clash_yaml", "Clash YAML is not an MVP format.",
        b"proxies:\n  - name: a\n    type: ss\n    server: ss.example.net\n",
        {"error": "err_unknown_format"}, ext="yaml")
    add("base64_not_text", "Base64 that decodes to binary.",
        b64(bytes(range(0, 256, 3))).encode() + b"\n", {"error": "err_unknown_format"})

    add("limit_body", "Body over max_body_bytes.", (L_HY2 + "\n").encode(),
        {"error": "err_response_too_large"}, options={"limits": {"max_body_bytes": 32}})
    add("limit_decoded", "Base64 payload decoding to more than max_decoded_bytes.",
        b64((L_HY2 + "\n" + L_TUIC + "\n").encode()).encode(),
        {"error": "err_decoded_too_large"}, options={"limits": {"max_decoded_bytes": 64}})
    add("limit_entries", "More raw candidate entries than max_entries.",
        ("\n".join([L_HY2, L_TUIC, L_SS_SIP002, "not a uri"]) + "\n").encode(),
        {"error": "err_too_many_entries"}, options={"limits": {"max_entries": 3}})
    add("limit_endpoints_truncate", "More endpoints than max_endpoints: tail truncated, "
        "warning bit 2.", ("\n".join([L_HY2, L_TUIC, L_SS_SIP002]) + "\n").encode(),
        result("uri_list", [E_HY2, E_TUIC], truncated=1, warnings=4),
        options={"limits": {"max_endpoints": 2}})
    return cases


HEADER_CASES = [
    ("userinfo_full", "Typical header.",
     {"subscription_userinfo": "upload=1024; download=2048; total=10737418240; expire=1798761600"},
     {"userinfo": {"upload": 1024, "download": 2048, "total": 10737418240, "expire": 1798761600}}),
    ("userinfo_compact_case", "No spaces, mixed case keys, unknown key ignored.",
     {"subscription_userinfo": "Upload=1;DOWNLOAD=2;Total=3;foo=bar"},
     {"userinfo": {"upload": 1, "download": 2, "total": 3}}),
    ("userinfo_bad_values", "Negative, non-integer and overflowing values are dropped field by "
     "field.", {"subscription_userinfo":
                "upload=-1; download=abc; total=5; expire=1.7e9; upload=7"},
     {"userinfo": {"upload": 7, "total": 5}}),
    ("userinfo_overflow", "Values above 2^63-1 are dropped.",
     {"subscription_userinfo": "total=9223372036854775808; expire=0"},
     {"userinfo": {"expire": 0}}),
    ("userinfo_duplicate_first_wins", "Duplicate keys: the first valid occurrence wins.",
     {"subscription_userinfo": "total=10; total=20"}, {"userinfo": {"total": 10}}),
    ("userinfo_empty", "Empty header.", {"subscription_userinfo": ""}, {"userinfo": {}}),
    ("interval_hours", "Hours to seconds.", {"profile_update_interval": "12"},
     {"refresh_sec": 43200}),
    ("interval_clamp_high", "Clamped to 24 h.", {"profile_update_interval": "48"},
     {"refresh_sec": 86400}),
    ("interval_one_hour", "Smallest integer value (above the 15 min floor).",
     {"profile_update_interval": " 1 "}, {"refresh_sec": 3600}),
    ("interval_zero", "Zero is invalid.", {"profile_update_interval": "0"},
     {"error": "err_bad_header"}),
    ("interval_fraction", "Fractions are invalid.", {"profile_update_interval": "0.5"},
     {"error": "err_bad_header"}),
    ("interval_text", "Text is invalid.", {"profile_update_interval": "daily"},
     {"error": "err_bad_header"}),
]

SOURCE_URL_CASES = [
    ("https_ok", "https://sub.example.net:8443/sub/abcDEF123", {"warnings": 0}),
    ("http_warning", "http://sub.example.net/sub", {"warnings": 1}),
    ("https_doc_ip", "https://192.0.2.10/s", {"warnings": 0}),
    ("https_ipv6_doc", "https://[2001:db8::10]:8443/s", {"warnings": 0}),
    ("scheme_ftp", "ftp://sub.example.net/sub", {"error": "err_bad_scheme"}),
    ("scheme_missing", "sub.example.net/sub", {"error": "err_bad_scheme"}),
    ("userinfo", "https://user:pass@sub.example.net/", {"error": "err_userinfo"}),
    ("userinfo_empty", "https://@sub.example.net/", {"error": "err_userinfo"}),
    ("loopback_v4", "https://127.0.0.1/", {"error": "err_forbidden_address"}),
    ("loopback_v6", "https://[::1]:8443/", {"error": "err_forbidden_address"}),
    ("private_v4", "http://10.1.2.3/sub", {"error": "err_forbidden_address"}),
    ("metadata", "http://169.254.169.254/latest", {"error": "err_forbidden_address"}),
    ("cgnat", "https://100.64.1.1/", {"error": "err_forbidden_address"}),
    ("unspecified", "https://0.0.0.0/", {"error": "err_forbidden_address"}),
    ("ula", "https://[fd12::1]/", {"error": "err_forbidden_address"}),
    ("zone", "https://[fe80::1%25eth0]/", {"error": "err_forbidden_address"}),
    ("localhost", "https://localhost:8080/", {"error": "err_forbidden_address"}),
    ("localhost_sub", "https://api.localhost/", {"error": "err_forbidden_address"}),
    ("decimal_host", "https://2130706433/", {"error": "err_bad_url"}),
    ("hex_host", "https://0x7f.0.0.1/", {"error": "err_bad_url"}),
    ("no_host", "https:///sub", {"error": "err_bad_url"}),
    ("port_zero", "https://sub.example.net:0/", {"error": "err_bad_url"}),
    ("port_big", "https://sub.example.net:65536/", {"error": "err_bad_url"}),
    ("space", "https://sub.example.net/a b", {"error": "err_bad_url"}),
    ("overlay", "https://203.0.113.7/", {"error": "err_forbidden_address"},
     ["203.0.113.0/24"]),
]


# ---------------------------------------------------------------------------
# ExternalEndpoint mapping, dedup_key and Ref (spec/extsub/README.md §4.3)

CRED_PATHS = [("uuid", ("uuid",)), ("password", ("password",)), ("method", ("method",)),
              ("private_key", ("wireguard", "private_key")),
              ("public_key", ("wireguard", "public_key")),
              ("psk", ("wireguard", "preshared_key")),
              ("obfs_password", ("hysteria2", "obfs_password"))]
CORE_KEYS = {"protocol", "server", "port", "name", "extra"}


def to_external(e):
    cred_src = {path for _, path in CRED_PATHS}
    creds = {}
    for key, path in CRED_PATHS:
        v = e
        for k in path:
            v = v.get(k) if isinstance(v, dict) else None
        if v:
            creds[key] = v
    transport = {}

    def put(key, v):
        if v in (None, "", 0, False, [], {}):
            return
        if isinstance(v, list):
            v = ",".join(str(x) for x in v)
        transport[key] = v

    for k, v in e.items():
        if k in CORE_KEYS or (k,) in cred_src:
            continue
        if isinstance(v, dict):
            for k2, v2 in v.items():
                if (k, k2) not in cred_src:
                    put(k + "." + k2, v2)
        else:
            put(k, v)
    out = {"protocol": e["protocol"], "host": e["server"], "port": e["port"]}
    if e.get("name"):
        out["label"] = e["name"]
    if transport:
        out["transport"] = dict(sorted(transport.items()))
    out["creds"] = dict(sorted(creds.items()))
    return out


def lp(b):
    return len(b).to_bytes(2, "big") + b


def L(name):
    return lp(("meshvpn/v1/" + name).encode())


def blake(b):
    return hashlib.blake2b(b, digest_size=32).digest()


def dedup_key(x):
    t = x.get("transport", {})
    cred = L("ext-cred") + b"".join(lp(k.encode()) + lp(v.encode())
                                    for k, v in sorted(x["creds"].items(),
                                                       key=lambda kv: kv[0].encode()))
    path_or_sid = (t.get("transport.path") or t.get("transport.service_name")
                   or t.get("tls.short_id") or "")
    msg = (L("ext-endpoint") + lp(x["protocol"].encode()) + lp(x["host"].encode())
           + x["port"].to_bytes(8, "big") + lp(t.get("transport.type", "").encode())
           + lp(t.get("tls.sni", "").encode()) + lp(path_or_sid.encode()) + lp(blake(cred)))
    return blake(msg)


E_VLESS_REALITY_FP = dict(E_VLESS_REALITY, name="Reality NL 2",
                          tls=dict(E_VLESS_REALITY["tls"], fingerprint="firefox"))
DEDUP_CASES = [
    ("vless_reality", "Reality: path_or_sid falls back to the short id.", E_VLESS_REALITY),
    ("vless_reality_other_label_fp", "Label and fingerprint are outside the key: same Ref as "
     "vless_reality.", E_VLESS_REALITY_FP),
    ("vless_ws", "WebSocket path; ALPN list joined with ','.", E_VLESS_WS),
    ("vless_xhttp", "extra is dropped.", E_VLESS_XHTTP),
    ("trojan_grpc", "gRPC: path_or_sid is the service name.", E_TROJAN_GRPC),
    ("hysteria2", "obfs_password is a credential; pin list joined.", E_HYSTERIA2),
    ("shadowsocks_2022", "No transport, no SNI.", E_SS_2022),
    ("vmess", "VMess security goes to method.", E_VMESS),
    ("tuic", "UUID and password both in creds.", E_TUIC),
    ("wireguard", "Keys in creds; addresses and reserved joined.", AWG_URIS_EXPECT["endpoints"][1]),
    ("awg", "AWG parameters as uint and text.", AWG_URIS_EXPECT["endpoints"][0]),
]


def dedup_cases():
    out = []
    for name, comment, e in DEDUP_CASES:
        x = to_external(e)
        k = dedup_key(x)
        out.append({"name": name, "comment": comment, "input": e,
                    "expect": {"external": x, "dedup": k.hex(), "ref": k[:16].hex()}})
    return out


def dedup_rule_cases():
    """Additive negative/edge cases for spec/extsub/README.md §4.3 dedup rules."""
    base_vless = ep("vless", "edge.example.net", 443, "Base", uuid=U1,
                    transport=tr("ws", path="/ws"),
                    tls=tls("reality", sni="www.example.net", public_key=REALITY_PBK, short_id="0a1b2c3d"))
    with_svc_and_sid = ep("vless", "edge.example.net", 443, "Svc", uuid=U1,
                          transport=tr("grpc", service_name="svc-a"),
                          tls=tls("reality", sni="www.example.net", public_key=REALITY_PBK, short_id="0a1b2c3d"))
    with_path_and_svc = ep("vless", "edge.example.net", 443, "PathSvc", uuid=U1,
                           transport=tr("ws", path="/p", service_name="svc-a"),
                           tls=tls("reality", sni="www.example.net", public_key=REALITY_PBK, short_id="0a1b2c3d"))
    with_only_sid = ep("vless", "edge.example.net", 443, "Sid", uuid=U1,
                       transport=tr("tcp"),
                       tls=tls("reality", sni="www.example.net", public_key=REALITY_PBK, short_id="0a1b2c3d"))
    diff_uuid = ep("vless", "edge.example.net", 443, "OtherUUID", uuid=U2,
                   transport=tr("ws", path="/ws"),
                   tls=tls("reality", sni="www.example.net", public_key=REALITY_PBK, short_id="0a1b2c3d"))
    diff_sni = ep("vless", "edge.example.net", 443, "OtherSNI", uuid=U1,
                  transport=tr("ws", path="/ws"),
                  tls=tls("reality", sni="other.example.net", public_key=REALITY_PBK, short_id="0a1b2c3d"))
    diff_transport = ep("vless", "edge.example.net", 443, "OtherType", uuid=U1,
                        transport=tr("xhttp", path="/ws"),
                        tls=tls("reality", sni="www.example.net", public_key=REALITY_PBK, short_id="0a1b2c3d"))
    zero_omitted = {
        "protocol": "wireguard", "server": "198.51.100.40", "port": 51820, "name": "WG Zero",
        "wireguard": {"private_key": WG_PRIV, "public_key": WG_PUB, "mtu": 0, "keepalive": 0,
                      "jc": 0, "addresses": []},
        "tls": {"security": "tls", "insecure": False, "alpn": []},
        "extra": {"dropped_key": "must-not-appear"},
    }
    dup_a = dict(E_VLESS_REALITY, name="First Winner")
    dup_b = dict(E_VLESS_REALITY, name="Second Dropped",
                 tls=dict(E_VLESS_REALITY["tls"], fingerprint="safari"))
    distinct = dict(E_VLESS_REALITY, name="Distinct Host", server="other.example.net")

    def pair_case(name, comment, a, b, want_same):
        ka, kb = dedup_key(to_external(a)), dedup_key(to_external(b))
        assert (ka == kb) == want_same, (name, ka.hex(), kb.hex())
        return {"name": name, "comment": comment,
                "input": {"kind": "compare", "a": a, "b": b},
                "expect": {"same_ref": want_same, "ref_a": ka[:16].hex(), "ref_b": kb[:16].hex()}}

    def single_case(name, comment, e):
        x = to_external(e)
        k = dedup_key(x)
        return {"name": name, "comment": comment,
                "input": {"kind": "external", "endpoint": e},
                "expect": {"external": x, "dedup": k.hex(), "ref": k[:16].hex()}}

    def collapse_case(name, comment, eps):
        xs = [to_external(e) for e in eps]
        by_ref = []
        seen = set()
        for x in sorted(xs, key=lambda item: dedup_key(item)[:16]):
            r = dedup_key(x)[:16]
            if r in seen:
                continue
            seen.add(r)
            by_ref.append((r.hex(), x.get("label", "")))
        return {"name": name, "comment": comment,
                "input": {"kind": "collapse", "endpoints": eps},
                "expect": {"refs": [r for r, _ in by_ref], "labels": [lbl for _, lbl in by_ref]}}

    cases = [
        pair_case("path_beats_short_id", "transport.path takes precedence over tls.short_id in path_or_sid.",
                  base_vless, with_only_sid, False),
        pair_case("path_beats_service_name", "transport.path takes precedence over transport.service_name.",
                  with_path_and_svc, with_svc_and_sid, False),
        pair_case("service_name_beats_short_id", "transport.service_name takes precedence over tls.short_id.",
                  with_svc_and_sid, with_only_sid, False),
        pair_case("distinct_creds_same_host_port",
                  "Same host:port and transport with different UUID must produce distinct Refs.",
                  base_vless, diff_uuid, False),
        pair_case("distinct_sni_same_host_port",
                  "Different tls.sni must produce distinct Refs.",
                  base_vless, diff_sni, False),
        pair_case("distinct_transport_same_host_port",
                  "Different transport.type must produce distinct Refs.",
                  base_vless, diff_transport, False),
        pair_case("same_ref_ignores_label_and_fp",
                  "Label and tls.fingerprint are excluded from dedup_key so Refs collide.",
                  dup_a, dup_b, True),
        single_case("omit_zero_false_empty_and_extra",
                    "Zero integers, false booleans, empty lists, and extra are omitted from ExternalEndpoint.",
                    zero_omitted),
        collapse_case("collapse_keeps_first_sorted_by_ref",
                      "ExternalEndpoints sorts stably by Ref and retains the first occurrence of colliding Refs.",
                      [dup_a, distinct, dup_b]),
    ]
    return cases


def suite(name, desc, cases):
    return {
        "suite": name,
        "version": 1,
        "spec": SPEC,
        "generator": GENERATOR,
        "description": desc,
        "cases": cases,
    }


def render():
    files = {}
    payload_cases = []
    for name, comment, fdata, inp, expect in build_cases():
        files.update(fdata)
        payload_cases.append({"name": name, "comment": comment, "input": inp, "expect": expect})
    files["payloads.json"] = suite(
        "extsub/parse/payloads",
        "Subscription payload parsing: format detection, normalized endpoints, per-entry "
        "errors and document-level limits.", payload_cases)

    hc = []
    for name, comment, inp, expect in HEADER_CASES:
        hc.append({"name": name, "comment": comment, "input": inp, "expect": expect})
    files["headers.json"] = suite(
        "extsub/parse/headers",
        "subscription-userinfo and profile-update-interval response headers.", hc)

    sc = []
    for row in SOURCE_URL_CASES:
        name, url, expect = row[0], row[1], row[2]
        inp = {"url": url}
        if len(row) > 3:
            inp["forbidden_prefixes"] = row[3]
        sc.append({"name": name, "input": inp, "expect": expect})
    files["source_url.json"] = suite(
        "extsub/parse/source_url",
        "Syntactic validation of a subscription source URL (no DNS, no dialing).", sc)

    files["dedup.json"] = suite(
        "extsub/parse/dedup",
        "Normalized endpoint to ExternalEndpoint (Creds, Transport), dedup (= dedup_key) and Ref "
        "(spec/extsub/README.md §4.3).", dedup_cases())

    files["dedup_rules.json"] = suite(
        "extsub/parse/dedup_rules",
        "Additive negative and precedence vectors for ExternalEndpoint mapping, dedup_key distinctness, "
        "field omission, and collision collapsing (spec/extsub/README.md §4.3).", dedup_rule_cases())

    out = {}
    for path, v in files.items():
        if isinstance(v, bytes):
            out[path] = v
        else:
            out[path] = (json.dumps(v, indent=2, ensure_ascii=False) + "\n").encode()
    return out


def main():
    check = "--check" in sys.argv[1:]
    stale = []
    for rel, data in sorted(render().items()):
        path = os.path.join(OUT_DIR, rel)
        try:
            with open(path, "rb") as f:
                cur = f.read()
        except FileNotFoundError:
            cur = None
        if cur == data:
            continue
        if check:
            stale.append(rel)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    if stale:
        print("stale:", " ".join(stale), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
