#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BerryHub 公益节点云端全自动收割 (GitHub Actions 版)

流程: Electron(Chromium152, 过雷池WAF) → 侦察新帖 → yt-dlp 下载频道最新视频
      → RapidOCR 跨帧多数投票提密码 → 页面内 REST 解锁 → curl 拉订阅
      → TCP 测活 → QQ SMTP 邮件投递

环境变量:
  MAIL_AUTHCODE  QQ邮箱SMTP授权码 (未配置=跳过发信, 只落盘)
  MAIL_TO        收件邮箱 (默认 1460590568@qq.com)
  TEST_MODE      任意非空值 = 测试模式(不发邮件)
  CDP_PORT       Electron 调试端口 (默认 9223)
  EGRESS_PROXY   可选通用出口代理 (逗号分隔多条 socks5/http/https; 不设=自动探测本地匿名 WARP 出口, 未就绪则直连; 可覆盖为任意非 CF 代理)

协议要点 (2026-11-22 实测破解, 详见 workspace REGISTRY.md 第十二节):
  - 帖子列表: GET /wp-json/wp/v2/posts (每日 20:00 发布, 有效期 28h)
  - 密码字段: 锁定页 <input type=password name=<数字ID>>, 每期不同
  - 解锁: POST /wp-json/wppp/v1/check-content-password/<ID>
          body: fields[<ID>]=<密码>&g-recaptcha-response=&area=0&pss=<密码>&idx=0&page=1&formType=&metaKey=
  - 订阅: express-free.868382.xyz/..., 必须非浏览器 app UA (clash-verge 可用),
          只拉一次, token 随帖子过期作废
  - berryhub.org 有雷池 WAF: curl/python 均 468, 仅真实浏览器构建可过
"""
import base64
import email.utils
import html
import json
import os
import random
import re
import smtplib
import socket
import subprocess
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

BASE = Path(__file__).resolve().parent
STATE = BASE / "state"
WORK = BASE / "work"
STATE.mkdir(exist_ok=True)
WORK.mkdir(exist_ok=True)

UA_SUB = "clash-verge/v2.0.0"
MAX_ATTEMPTS = 3          # 每日定时次数 (三重 cron); 最后一次仍失败才发失败通知


def bj_today():
    """北京时间日期 YYYY-MM-DD (runner 为 UTC, 每日去重标记统一按北京时间)"""
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() + 8 * 3600))


MAIL_TO = os.environ.get("MAIL_TO", "1460590568@qq.com")
MAIL_AUTHCODE = os.environ.get("MAIL_AUTHCODE", "")
BARK_KEY = os.environ.get("BARK_KEY", "")            # iPhone Bark 推送
DINGTALK_WEBHOOK = os.environ.get("DINGTALK_WEBHOOK", "")  # 钉钉群机器人 webhook
TEST_MODE = bool(os.environ.get("TEST_MODE"))
CDP_PORT = os.environ.get("CDP_PORT", "9223")
DEADLINE = time.time() + 40 * 60          # 视频等待窗口 (job 总超时 50min)
# 2026-12-06 修复: YouTube 默认客户端触发机器人验证且 b 格式在无 JS 运行时下不可用
YT_ARGS = ["--extractor-args", "youtube:player_client=tv_embedded"]
YT_FMT = ("bv*[height<=480][ext=mp4]+ba[ext=m4a]/"
          "bv*[height<=480][ext=mp4]/bv*[height<=480]/best")


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sh(cmd, timeout=600, quiet=False, **kw):
    """跑外部命令, 返回 (code, stdout)"""
    log("$ " + (cmd if isinstance(cmd, str) else " ".join(cmd))[:160])
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                       text=True, timeout=timeout, **kw)
    if not quiet and r.stdout:
        print(r.stdout[-800:], flush=True)
    if r.returncode != 0 and not quiet:
        log(f"  exit={r.returncode} stderr={r.stderr[-300:] if r.stderr else ''}")
    return r.returncode, (r.stdout or "")



# ── VPN Gate 住宅 SSTP 路由 (雷池对数据中心 IP 强制人工验证, 住宅 IP 直接过) ──
SSTP_NODES = [
    ("vpn267947139.opengw.net", 1663),   # JP SoftBank 锚点
    ("vpn210599978.opengw.net", 995),    # KR KT 锚点
    ("vpn547433109.opengw.net", 995),    # JP KDDI
    ("kanratown.opengw.net", 992),       # JP NTT
    ("vpn177463451.opengw.net", 995),    # KR SKB
    ("vpn313325973.opengw.net", 995),    # KR LG
    ("vpn473197536.opengw.net", 1475),   # US Spectrum
]
SSTP_STATE = {"active": False, "pin_ip": None, "dev": "ppp9"}


def dial_sstp_and_route(domain="berryhub.org"):
    """SSTP 拨号住宅节点, 把 domain 的 IPv4 流量路由过去; 成功返回进程"""
    import shutil, re as _re
    if os.name == "nt" or not shutil.which("sstpc"):
        log("无 sstpc, 跳过住宅路由")
        return None
    for host, port in SSTP_NODES:
        proc = None
        try:
            log(f"SSTP 拨号 {host}:{port} (vpn/vpn)")
            proc = subprocess.Popen(
                ["sudo", "sstpc", "--cert-warn", f"{host}:{port}",
                 "usepeerdns", "require-mschap-v2", "refuse-eap", "noauth",
                 "user", "vpn", "password", "vpn", "unit", "9", "nodetach"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
            time.sleep(10)
            chk = subprocess.run(["ip", "link", "show", SSTP_STATE["dev"]],
                                 capture_output=True, text=True)
            if chk.returncode != 0:
                raise RuntimeError("ppp 未建立")
            r = subprocess.run(["dig", "+short", domain, "A"], capture_output=True, text=True)
            ips = [l.strip() for l in r.stdout.splitlines()
                   if _re.match(r"^\d+\.\d+\.\d+\.\d+$", l.strip())]
            if not ips:
                raise RuntimeError(f"{domain} 无 A 记录")
            for ip in ips:
                subprocess.run(["sudo", "ip", "route", "add", f"{ip}/32", "dev", SSTP_STATE["dev"]],
                               capture_output=True)
            pin = ips[0]
            ver = subprocess.run(["curl", "-s", "--max-time", "15", "--interface",
                                  SSTP_STATE["dev"], "https://api.ipify.org"],
                                 capture_output=True, text=True)
            exit_ip = ver.stdout.strip()
            if not exit_ip:
                raise RuntimeError("ppp 出口验证失败")
            log(f"住宅路由就绪: {domain} → {pin} via {SSTP_STATE['dev']}, 出口IP {exit_ip}")
            SSTP_STATE.update(active=True, pin_ip=pin)
            return proc
        except Exception as e:
            log(f"SSTP {host}:{port} 失败: {e}")
            if proc:
                try:
                    import signal
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except Exception:
                    proc.kill()
            time.sleep(2)
    return None


# ─────────────────── Electron / CDP ───────────────────

def egress_proxies():
    """通用出口代理列表 (环境变量 EGRESS_PROXY, 逗号分隔, 支持 socks5/http/https)。
    未配置时自动探测本地匿名 WARP socks5 出口 (不依赖 Cloudflare 账号);
    若端口不可用则跳过 → 全流程直连。EGRESS_PROXY 可随时覆盖为任意非 CF 代理。"""
    raw = os.environ.get("EGRESS_PROXY", "").strip() or "socks5://127.0.0.1:40000"
    seen, out = set(), []
    for item in raw.replace(";", ",").split(","):
        p = item.strip().rstrip("/")
        if not p or p in seen:
            continue
        m = re.match(r"^(?:socks5h?|https?)://127\.0\.0\.1:(\d+)(?:/|$)", p, re.I)
        if m:
            try:
                s = socket.create_connection(("127.0.0.1", int(m.group(1))), timeout=2)
                s.close()
            except Exception:
                continue  # 本地代理未就绪, 自动回退下一出口/直连
        seen.add(p)
        out.append(p)
    return out


def proxy_env(proxy, base_env=None):
    """生成带代理的环境变量 (http/https/all 全部指向同一出口)"""
    env = dict(base_env if base_env is not None else os.environ)
    env["HTTPS_PROXY"] = proxy
    env["HTTP_PROXY"] = proxy
    env["ALL_PROXY"] = proxy
    return env


def rotate_warp():
    """轮换本地匿名 WARP 出口 IP (warp-cli 重连), 返回新出口 IP 或 None。
    用于解锁接口偶发 CF 403 挑战时自动换出口重试。"""
    import shutil
    wcli = shutil.which("warp-cli") or "/usr/local/bin/warp-cli"
    if not os.path.exists(wcli):
        return None
    for cmd in ("disconnect", "connect"):
        try:
            subprocess.run([wcli, "--accept-tos", cmd], capture_output=True, timeout=30)
        except Exception as e:
            log(f"warp-cli {cmd} 异常: {str(e)[:60]}")
            return None
        time.sleep(3)
    for _ in range(15):
        if egress_proxies():
            try:
                r = subprocess.run(
                    ["curl", "-s", "--max-time", "8", "-x", "socks5://127.0.0.1:40000", "https://api.ipify.org"],
                    capture_output=True, text=True, timeout=12,
                )
                ip = r.stdout.strip()
                if ip and "." in ip:
                    return ip
            except Exception:
                pass
        time.sleep(1)
    return None


def restart_gate_session(proc, pw):
    """轮换出口后重启 Electron 会话并重新过墙, 返回 (proc, pw, browser, ctx, pg)"""
    try:
        kill_tree(proc)
    except Exception:
        pass
    try:
        pw.stop()
    except Exception:
        pass
    time.sleep(3)  # 等旧进程 CDP 端口 9223 完全释放
    nproc = start_electron("https://berryhub.org/", force_no_proxy=False)
    for ci in range(3):
        try:
            npw, nbrowser, nctx, npg = connect_page()
            break
        except Exception:
            time.sleep(3)
    else:
        raise RuntimeError("轮换后 CDP 连接失败")
    npg.goto("https://berryhub.org/", timeout=40000)
    wait_berryhub_ready(npg)
    log("轮换后已重新过墙")
    return nproc, npw, nbrowser, nctx, npg


def kill_tree(proc):
    """杀掉整个进程树 (xvfb-run/electron)"""
    try:
        import signal
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def start_electron(start_url="https://berryhub.org/", force_no_proxy=False, wait_ready_file=False):
    is_win = os.name == "nt"
    is_mac = sys.platform == "darwin"
    if is_mac:
        electron = BASE / "node_modules" / "electron" / "dist/Electron.app/Contents/MacOS/Electron"
    else:
        electron = BASE / "node_modules" / "electron" / ("dist/electron.exe" if is_win else "dist/electron")
    if not electron.exists():
        raise RuntimeError(f"electron binary missing: {electron}")
    env = dict(os.environ, ELECTRON_CDP_PORT=CDP_PORT, ELECTRON_DISABLE_SANDBOX="1")
    if wait_ready_file:
        # 关键: 主进程过墙检测 → 就绪文件; playwright 在过墙后才连接 (调试器在场会被雷池识别)
        env["ELECTRON_READY_FILE"] = str(WORK / "session-ready.json")
        (WORK / "session-ready.json").unlink(missing_ok=True)
    if not is_mac:  # macOS 真机用原生 UA/真 GPU, 不做任何伪装
        env["ELECTRON_UA"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.7977.130 Safari/537.36"
    proxies = egress_proxies()
    if force_no_proxy:
        log("Electron 直连 berryhub (强制, 跳过配置出口)")
    elif SSTP_STATE["active"] and SSTP_STATE["pin_ip"]:
        env["ELECTRON_RESOLVER_MAP"] = f"MAP berryhub.org {SSTP_STATE['pin_ip']}"
        log(f"Electron 直连(经住宅路由) berryhub → {SSTP_STATE['pin_ip']}")
    elif proxies:
        chosen = proxies[0]
        env["ELECTRON_PROXY"] = chosen
        log(f"Electron 经配置出口访问 berryhub: {chosen.split('@')[-1]}")
    else:
        log("无可用出口代理, Electron 直连 berryhub")
    errlog = open(WORK / "electron-stderr.log", "w", encoding="utf-8")
    if is_win:
        proc = subprocess.Popen([str(electron), str(BASE / "electron-main.js"), start_url],
                                env=env, stderr=errlog, creationflags=subprocess.CREATE_NO_WINDOW,
                                start_new_session=True)
    elif is_mac:
        proc = subprocess.Popen([str(electron), str(BASE / "electron-main.js"), start_url],
                                env=env, stderr=errlog, start_new_session=True)
    else:
        proc = subprocess.Popen(["xvfb-run", "-a", str(electron), str(BASE / "electron-main.js"), start_url],
                                env=env, stderr=errlog, start_new_session=True)
    # 等 CDP 起来
    import urllib.request
    for i in range(90):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=2) as r:
                json.loads(r.read().decode())
            break
        except Exception:
            if i == 30:
                try:
                    errlog.flush()
                    c = (WORK / "electron-stderr.log").read_text(encoding="utf-8", errors="replace")[-600:]
                    if c.strip():
                        log(f"electron stderr: {c}")
                except Exception:
                    pass
            time.sleep(1)
    else:
        raise RuntimeError("Electron CDP 未在 90s 内就绪")
    # 等主进程报告过墙完成 (调试器在此之前绝不接入)
    if wait_ready_file:
        rf = WORK / "session-ready.json"
        log("等待主进程报告过墙 (调试器过墙后才接入)...")
        for i in range(150):
            if rf.exists():
                try:
                    info = json.loads(rf.read_text(encoding="utf-8"))
                    log(f"主进程确认过墙: {info.get('title', '')[:40]}")
                except Exception:
                    pass
                return proc
            time.sleep(4)
        raise RuntimeError("主进程 600s 内未报告过墙 (雷池未放行)")
    return proc


FINGERPRINT_SPOOF_JS = """
// WebGL renderer 伪装 (SwiftShader 字符串是机器人标记)
const patchGL = (proto) => {
  if (!proto) return;
  const orig = proto.getParameter;
  proto.getParameter = function (p) {
    if (p === 37445) return 'Google Inc. (NVIDIA)';
    if (p === 37446) return 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)';
    return orig.call(this, p);
  };
};
try { patchGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype); } catch (e) {}
try { patchGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype); } catch (e) {}
try { Object.defineProperty(navigator, 'platform', {get: () => 'Win32'}); } catch (e) {}
try { Object.defineProperty(navigator, 'webdriver', {get: () => undefined}); } catch (e) {}
try { Object.defineProperty(navigator, 'hardwareConcurrency', {get: () => 8}); } catch (e) {}
try { Object.defineProperty(navigator, 'deviceMemory', {get: () => 8}); } catch (e) {}
try { Object.defineProperty(screen, 'width', {get: () => 1920}); } catch (e) {}
try { Object.defineProperty(screen, 'height', {get: () => 1080}); } catch (e) {}
try { Object.defineProperty(screen, 'availWidth', {get: () => 1920}); } catch (e) {}
try { Object.defineProperty(screen, 'availHeight', {get: () => 1040}); } catch (e) {}
// AudioContext 指纹 (无声卡环境标记)
try {
  const AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  if (AC) {
    const origGetChannelData = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = function (ch) {
      const d = origGetChannelData.call(this, ch);
      if (d.length === 45000 && d[0] === 0) { d[0] = 1e-7; }
      return d;
    };
  }
} catch (e) {}
// 时区一致性 (Intl 由 TZ env 控制, 这里对齐 DST 偏移探测)
try {
  const dgo = Date.prototype.getTimezoneOffset;
  Date.prototype.getTimezoneOffset = function () { return -480; };
} catch (e) {}
"""


def connect_page(rebrowser=False):
    """连接 Electron CDP。rebrowser=True 时用 rebrowser-playwright 修补
    Runtime.enable 侧信道泄露 (Cloudflare Turnstile 的 CDP 检测点)。"""
    if rebrowser:
        try:
            from rebrowser_playwright.sync_api import sync_playwright
        except ImportError:
            log("安装 rebrowser-playwright (修补 CDP Runtime.enable 泄露)...")
            subprocess.run([sys.executable, "-m", "pip", "install", "--quiet",
                            "rebrowser-playwright"], check=True, timeout=240)
            from rebrowser_playwright.sync_api import sync_playwright
        os.environ.setdefault("REBROWSER_PATCHES_RUNTIME_FIX_MODE", "addBinding")
    else:
        from playwright.sync_api import sync_playwright
    pw = sync_playwright().start()
    browser = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{CDP_PORT}")
    ctx = browser.contexts[0]
    if not os.environ.get("ELECTRON_NO_SPOOF"):   # macOS 真机无需伪装(注入反而触发检测)
        ctx.add_init_script(FINGERPRINT_SPOOF_JS)   # 伪装必须在雷池挑战 JS 之前生效
    pg = ctx.pages[0] if ctx.pages else ctx.new_page()
    return pw, browser, ctx, pg


def human_wander(pg, rounds=None):
    """真人式鼠标游走: 随机点之间带减速曲线的移动"""
    if rounds is None:
        rounds = random.randint(2, 4)
    for _ in range(rounds):
        try:
            pg.mouse.move(random.randint(80, 1250), random.randint(80, 760),
                          steps=random.randint(8, 22))
        except Exception:
            return
        time.sleep(random.uniform(0.08, 0.3))


def human_click(pg, locator):
    """真人式可信点击: 曲线移动→按下→抬起 (CDP Input 事件, isTrusted=true)"""
    box = locator.bounding_box()
    if not box:
        return False
    tx = box["x"] + box["width"] * random.uniform(0.35, 0.65)
    ty = box["y"] + box["height"] * random.uniform(0.35, 0.65)
    human_wander(pg, random.randint(1, 3))
    pg.mouse.move(tx, ty, steps=random.randint(16, 30))
    time.sleep(random.uniform(0.15, 0.5))
    pg.mouse.down()
    time.sleep(random.uniform(0.05, 0.13))
    pg.mouse.up()
    return True


def human_type(pg, text):
    """真人式键入: 逐键随机延迟"""
    pg.keyboard.type(text, delay=random.randint(70, 150))


def gate_click_confirm(pg):
    """在拦截门上真人式点击确认按钮 (主框架/挑战iframe 都找)"""
    for fr in pg.frames:
        try:
            loc = fr.locator("text=/^(确认|confirm|verify)$/i").first
            if loc.count() == 0:
                loc = fr.locator("button:has-text('确认'), button:has-text('Confirm')").first
            if loc.count() == 0:
                continue
            if human_click(pg, loc):
                log("真人式点击确认 ✓")
                return True
        except Exception:
            continue
    return False


def wait_berryhub_ready(pg, tries=120):
    """过雷池门: 先被动等待(读页面的真人不会立刻动手), 之后每隔约30s做一次
    真人式点击(可信鼠标轨迹), 模拟用户读到验证框后的正常反应"""
    for i in range(tries):
        try:
            t = pg.title() or ""
            if "BerryHub" in t:
                log(f"berryhub 页面就绪 ({i*5}s)")
                return True
            if i == 4:
                human_wander(pg)  # 开局先像人一样看了看页面
            if i >= 6 and i % 6 == 0:
                gate_click_confirm(pg)
            if i in (12, 36, 72, 108):
                txt = (pg.evaluate('document.body.innerText') or "").replace(chr(10), " ")[:80]
                log(f"等待中 {i*5}s: {txt!r}")
        except Exception:
            pass
        time.sleep(5)
    raise RuntimeError(f"berryhub 未就绪(雷池未放行, 等待600s)")



def api_posts(pg):
    """页面内 fetch 帖子列表 (不受雷池影响)"""
    return pg.evaluate(
        'async () => { const r = await fetch("/wp-json/wp/v2/posts?per_page=3&orderby=date&order=desc", {credentials:"include"}); return {s: r.status, j: await r.json()} }'
    )


# ─────────────────── 密码提取 (OCR) ───────────────────

def get_channel_url(pg, post_url):
    """从帖子页找 YouTube 频道链接 (DOM 等待 → 同源 REST API → 固定频道兜底)"""
    try:
        pg.goto(post_url, timeout=40000)
    except Exception as e:
        log(f"帖子页导航异常(继续兜底): {str(e)[:80]}")
    # 1) 最多等 3s, 等 Elementor 页面把 YouTube 按钮渲染出来 (慢则走 REST 兜底)
    for _ in range(3):
        try:
            ch = pg.evaluate(
                '() => { const a = [...document.querySelectorAll("a")].find(a => /youtube/i.test(a.href)); return a ? a.href : null }'
            )
        except Exception:
            ch = None
        if ch:
            return ch
        time.sleep(1)
    # 2) 同源 REST API 兜底 (带通行 cookie, 与页面同一出口)
    try:
        rendered = pg.evaluate(
            'async () => { const r = await fetch("/wp-json/wp/v2/posts?per_page=1&orderby=date&order=desc", {credentials:"include"});'
            ' if(!r.ok) return null; const j = await r.json();'
            ' return j[0] && j[0].content && j[0].content.rendered ? j[0].content.rendered : null }'
        )
        if rendered:
            m = re.search(r'https?://[^"\'<>\s]*youtube\.com/[^"\'<>\s]*', rendered.replace("\\/", "/"), re.I)
            if m:
                log("经 REST API 兜底找到频道链接")
                return html.unescape(m.group(0))
    except Exception as e:
        log(f"REST API 兜底失败: {str(e)[:80]}")
    # 3) BerryHub 官方频道固定兜底
    log("使用已知 BerryHub 频道兜底")
    return "https://www.youtube.com/channel/UCbM9Y2VJSr_VGVb7pMXpU-w"


def latest_video_via_ytdlp(channel_url):
    """yt-dlp 找频道最新视频 (海外 runner 直连)"""
    code, out = sh(["yt-dlp", "--flat-playlist", "--playlist-end", "3",
                    "--print", "%(id)s|%(title)s|%(upload_date)s",
                    channel_url.rstrip("/") + "/videos"], timeout=120, quiet=True)
    rows = [l.split("|") for l in out.strip().splitlines() if "|" in l]
    return rows  # [(id, title, upload_date), ...]


def resolve_video_candidates(channel_url):
    """频道链接可能是「频道页」或「具体视频页」, 都处理"""
    cands = []
    m = re.search(r"v=([\w-]{11})|youtu\.be/([\w-]{11})|shorts/([\w-]{11})", channel_url)
    if m:
        vid = next(g for g in m.groups() if g)
        cands.append(vid)                      # 帖子直链的视频 = 密码视频首选
        # 频道最新视频作后备(链接错了也有救)
        ch = re.match(r"(https://www\.youtube\.com/(@[\w.-]+|channel/[\w-]+|c/[\w.-]+))", channel_url)
        if ch:
            rows = latest_video_via_ytdlp(ch.group(1))
            if rows and rows[0][0] != vid:
                cands.append(rows[0][0])
    else:
        rows = latest_video_via_ytdlp(channel_url)
        if rows:
            cands.append(rows[0][0])
    return cands


def download_video(vid):
    """下载视频并取描述。云端 GitHub 数据中心 IP 直连 YouTube 会触发机器人验证,
    故优先走已配置出口 (与 Electron 同一出口), 失败再回退直连。"""
    out_t = str(WORK / "video.mp4")
    desc_t = str(WORK / "video.description")
    url = f"https://www.youtube.com/watch?v={vid}"
    # 出口 × 客户端组合轮换: 不同 runner 的 IP 信誉不同, 穷举找出可用组合
    envs = []
    clean_env = {k: v for k, v in os.environ.items()
                 if k.lower() not in ("https_proxy", "http_proxy", "all_proxy")}
    for i, proxy in enumerate(egress_proxies(), 1):
        envs.append((f"出口{i}", proxy_env(proxy, clean_env)))
    envs.append(("直连", clean_env))
    # 多个 YouTube 客户端: GitHub 数据中心 IP 对不同客户端的风控不同
    clients = ["tv_embedded", "android_vr", "web_safari", "mweb", "web"]

    # 若 workflow 注入了 YouTube cookie 文件, 所有尝试都带上它 (访客 cookie 即可显著降低机器人验证)
    ck_file = BASE / "youtube_cookies.txt"
    cookie_args = ["--cookies", str(ck_file)] if ck_file.exists() and ck_file.stat().st_size > 0 else []
    if cookie_args:
        log("使用注入的 YouTube cookies 文件")

    def run_yt(extra, timeout):
        for client in clients:
            for tag, env in envs:
                args = ["--extractor-args", f"youtube:player_client={client}", *cookie_args]
                cmd = ["yt-dlp", *args, *extra, url]
                log(f"yt-dlp 尝试({tag}/{client}{'+cookie' if cookie_args else ''}): {' '.join(extra)[:80]}")
                r = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=timeout, env=env)
                if r.returncode == 0:
                    log(f"yt-dlp 成功组合: {tag}/{client}")
                    return 0, (r.stdout or ""), tag
                log(f"yt-dlp({tag}/{client}) 失败: {(r.stderr or '')[-160:]}")
        return 1, "", ""

    # 1) 描述 (有小概率带出密码, 也用于兜底候选)
    code, _, _ = run_yt(["-f", YT_FMT, "--write-description", "--skip-download",
                         "-o", str(WORK / "video")], 600)
    if code != 0 or not Path(desc_t).exists():
        log("视频描述获取失败(继续尝试下载视频本体)")
    # 2) 视频本体
    code, _, _ = run_yt(["-f", YT_FMT, "--no-playlist", "-o", out_t], 900)
    if code != 0 or not Path(out_t).exists():
        log("视频下载失败(所有出口均尝试过)")
        return None, desc_t if Path(desc_t).exists() else None
    return out_t, desc_t if Path(desc_t).exists() else None


def ocr_password_candidates(video_path):
    """抽帧 + RapidOCR, 跨帧多数投票 → 密码候选列表"""
    import glob
    # 2026-12-06: 每个视频独立帧目录, 避免跨轮残留 + 批量删除触发环境安全拦截
    frames = WORK / ("frames-" + Path(video_path).stem)
    frames.mkdir(exist_ok=True)
    # 2026-12-06: fps=2 时 468 帧 OCR 需 12+ 分钟; 实测密码字幕持续约 2.5 秒,
    # fps=1 仍可拿到 2-3 帧共识, 耗时减半。
    code, _ = sh(["ffmpeg", "-y", "-loglevel", "error", "-i", video_path,
                  "-vf", "fps=1", str(frames / "f%04d.jpg")], timeout=600, quiet=True)
    flist = sorted(glob.glob(str(frames / "f*.jpg")))
    log(f"抽帧 {len(flist)} 张")
    if not flist:
        return []

    from rapidocr_onnxruntime import RapidOCR
    ocr = RapidOCR()
    votes = {}
    for i, f in enumerate(flist):
        try:
            res, _ = ocr(f)
            texts = [x[1] for x in res] if res else []
        except Exception:
            continue
        joined = " ".join(texts)
        # 只认带"密码"的画面: 广告页也有"获取"+价格数字, 会造成误投
        if "密码" not in joined:
            continue
        # 优先取"密码/口令"后紧跟的数字(实测正确密码 6365 只有 3 票,
        # 而年份 2026 有 17 票却不是密码), 兜底才用全帧数字
        m = re.search(r"(?:密码|口令)[^\d]{0,8}(\d{3,8})", joined)
        if m:
            cands = {m.group(1)}
        else:
            cands = set(re.findall(r"(\d{3,8})", joined))
            cands = {c for c in cands if not (len(c) == 4 and 2010 <= int(c) <= 2035)}
        for c in cands:
            votes[c] = votes.get(c, 0) + 1
        if i % 30 == 0:
            log(f"  OCR 进度 {i}/{len(flist)} 票:{votes}")
    ranked = sorted(votes.items(), key=lambda kv: -kv[1])
    log(f"OCR 票选: {ranked[:8]}")
    # 共识≥2 的优先, 其后单帧候选兜底
    strong = [c for c, n in ranked if n >= 2]
    weak = [c for c, n in ranked if n == 1]
    return (strong + weak)[:5]


# ─────────────────── 解锁 / 拉订阅 ───────────────────

def try_unlock(pg, post_url, fid, pw):
    """真人式解锁: 优先真实表单, 帖子页未渲染则退回同源 fetch POST"""
    try:
        pg.goto(post_url, timeout=40000)
        inp = pg.locator('input[type="password"]').first
        inp.wait_for(state="visible", timeout=6000)  # 表单没渲染就快速退回, 不空等 30s
        time.sleep(random.uniform(0.3, 0.8))
        inp.click()  # 可信点击聚焦
        time.sleep(random.uniform(0.3, 0.8))
        human_type(pg, pw)
        time.sleep(random.uniform(0.4, 1.0))
        btn = pg.locator('input[type=submit], button:has-text("确定")').first
        if btn.count():
            human_click(pg, btn)
        # 等结果: 表单消失/链接出现 (PPW 的 JS 会自己发请求并渲染内容)
        for _ in range(10):
            time.sleep(1.5)
            txt = (pg.evaluate("document.body.innerText") or "")
            m = re.search(r"https://express-free[^\"<\s]+", txt)
            if m and 'input[type="password"]' not in pg.content():
                log("真人表单解锁成功 ✓")
                return {"isValid": True, "subLink": m.group(0)}
    except Exception as e:
        log(f"真人表单解锁异常(转 fetch): {str(e)[:80]}")
    # fetch POST 兜底: 回到已过墙的首页上下文, 避免帖子页错位/挑战
    try:
        pg.goto("https://berryhub.org/", timeout=40000)
    except Exception:
        pass
    body = f"fields%5B{fid}%5D={pw}&g-recaptcha-response=&area=0&pss={pw}&idx=0&page=1&formType=&metaKey="
    res = pg.evaluate(
        'async ([body, fid]) => { const r = await fetch("/wp-json/wppp/v1/check-content-password/" + fid,'
        ' {method:"POST", headers:{"Content-Type":"application/x-www-form-urlencoded; charset=UTF-8"}, body, credentials:"include"});'
        ' const t = await r.text(); let j; try { j = JSON.parse(t); } catch(e) { return {isValid:false, status:r.status, raw:t.slice(0,160)}; }'
        ' const m = (j.content||"").match(/https:\\/\\/express-free[^"<\\s]+/);'
        ' return {isValid: j.isValid, subLink: m ? m[0] : null, status: r.status} }',
        [body, fid],
    )
    if res and res.get("raw"):
        log(f"解锁接口非 JSON 响应: status={res.get('status')} raw={res.get('raw')[:120]!r}")
    return res


def parse_subscription(text):
    """兼容 URI 行 / base64 URI / Clash YAML 代理节点 (2026-12-06 新增)"""
    uris = [u.strip() for u in text.splitlines()
            if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", u.strip())]
    if uris:
        return uris
    nodes = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("- {") or (s.startswith("- ") and "name:" in s):
            nm = re.search(r"name:\s*([^,}\n]+)", s)
            sv = re.search(r"server:\s*([^,}\n]+)", s)
            pt = re.search(r"port:\s*(\d+)", s)
            if sv and pt:
                name = nm.group(1).strip() if nm else sv.group(1)
                nodes.append(f"clash://{name}@{sv.group(1).strip()}:{pt.group(1)}#{name}")
    if nodes:
        return nodes
    for block in re.split(r"(?m)^\s*-\s+name\s*:", text)[1:]:
        name = block.splitlines()[0].strip() if block.splitlines() else ""
        sv = re.search(r"(?m)^\s*server:\s*(\S+)", block)
        pt = re.search(r"(?m)^\s*port:\s*(\d+)", block)
        if sv and pt:
            nodes.append(f"clash://{name}@{sv.group(1)}:{pt.group(1)}#{name}")
    return nodes


def fetch_sub(sublink, out_dir):
    """curl 拉订阅 (app UA + 多出口回退: 挑战页时换下一出口)"""
    out_dir.mkdir(exist_ok=True)
    raw_p = out_dir / "raw.txt"
    raw = ""
    clean_env = {k: v for k, v in os.environ.items()
                 if k.lower() not in ("https_proxy", "http_proxy", "all_proxy")}
    routes = [(f"出口{i}", proxy_env(proxy, clean_env))
              for i, proxy in enumerate(egress_proxies(), 1)]
    routes.append(("直连", clean_env))
    for tag, env in routes:
        subprocess.run(["curl", "-s", "--max-time", "40", "-A", UA_SUB,
                        sublink, "-o", str(raw_p)], timeout=60, env=env)
        raw = raw_p.read_text(encoding="utf-8", errors="replace")
        challenged = ("Just a moment" in raw or "cf-challenge" in raw
                      or raw.lstrip().lower().startswith("<!doctype html"))
        log(f"订阅响应({tag}): {len(raw)} 字节, 开头={raw[:80]!r}")
        if not challenged:
            break
        log(f"订阅({tag}) 遇到 CF 挑战页, 换下一出口")
    if '"status":"fail"' in raw:
        return None, raw.strip()[:200]
    # base64 解码仅在结果确实含订阅 URI 时采用; 否则用原文 (Clash YAML 必须走原文)
    decoded = raw
    try:
        pad = raw.strip() + "=" * (-len(raw.strip()) % 4)
        cand = base64.b64decode(pad).decode("utf-8", "replace")
        if "://" in cand and len(cand) >= len(raw) // 2:
            decoded = cand
    except Exception:
        pass
    uris = parse_subscription(decoded)
    if not uris:
        uris = parse_subscription(raw)  # 兜底: 再按原文解析一次
    (out_dir / "uris.txt").write_text("\n".join(uris), encoding="utf-8")
    log(f"订阅格式解析: {len(uris)} 个节点")
    return uris, None


def tcp_alive(host, port, timeout=6):
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def test_nodes(uris, out_dir):
    results = []
    def probe(u):
        m = re.match(r"^[a-z0-9]+://[^@/]+@(\[[^\]]+\]|[^:/]+):(\d+)", u)
        if not m:
            return (u, False, "?")
        host, port = m.group(1).strip("[]"), m.group(2)
        tag = u.split("#")[-1][:30] if "#" in u else host
        return (tag, tcp_alive(host, port), f"{host}:{port}")
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(probe, uris))
    alive = [r for r in results if r[1]]
    (out_dir / "report.txt").write_text(
        "\n".join(f"{'存活' if a else '超时'}  {t}  {hp}" for t, a, hp in results), encoding="utf-8")
    return results, len(alive)


# ─────────────────── 邮件 ───────────────────

def notify(title, body):
    """多通道通知: Bark > 钉钉 > 邮件; 全缺则落盘"""
    if TEST_MODE:
        log(f"[TEST_MODE] 跳过通知: {title}")
        return False
    if BARK_KEY:
        try:
            import urllib.request
            req = urllib.request.Request(
                "https://api.day.app/push",
                data=json.dumps({"device_key": BARK_KEY, "title": title[:60],
                                 "body": body[:4000], "group": "BerryHub",
                                 "sound": "bell"}).encode(),
                headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
            with urllib.request.urlopen(req, timeout=20) as r:
                out = json.loads(r.read().decode())
            log(f"Bark push: {out.get('code')}")
            return True
        except Exception as e:
            log(f"Bark fail: {e}")
    if DINGTALK_WEBHOOK:
        try:
            import urllib.request
            req = urllib.request.Request(
                DINGTALK_WEBHOOK,
                data=json.dumps({"msgtype": "markdown",
                                 "markdown": {"title": title[:60],
                                              "text": f"### {title}" + chr(10)*2 + body}}).encode(),
                headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
            with urllib.request.urlopen(req, timeout=20) as r:
                out = json.loads(r.read().decode())
            log(f"DingTalk push: {out}")
            return True
        except Exception as e:
            log(f"DingTalk fail: {e}")
    return send_mail(title, body, None)

def send_mail(subject, body, attach=None):
    if TEST_MODE:
        log(f"[TEST_MODE] 跳过发信: {subject}")
        return False
    if not MAIL_AUTHCODE:
        log(f"[未配置 MAIL_AUTHCODE] 邮件内容落盘: {subject}")
        (STATE / "last-mail-draft.txt").write_text(f"{subject}\n\n{body}", encoding="utf-8")
        return False
    msg = MIMEMultipart()
    msg["From"] = MAIL_TO
    msg["To"] = MAIL_TO
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate()
    msg.attach(MIMEText(body, "plain", "utf-8"))
    if attach and Path(attach).exists():
        with open(attach, "rb") as f:
            part = MIMEApplication(f.read())
        part.add_header("Content-Disposition", "attachment", filename=Path(attach).name)
        msg.attach(part)
    with smtplib.SMTP_SSL("smtp.qq.com", 465, timeout=30) as s:
        s.login(MAIL_TO, MAIL_AUTHCODE)
        s.sendmail(MAIL_TO, [MAIL_TO], msg.as_string())
    log("邮件已发送")
    return True


# ─────────────────── 主流程 ───────────────────

def probe_post(pg, fid, pw="0000"):
    """快速探测解锁接口的 WAF 响应 (错误密码, 只关心 JSON vs 403 挑战页)"""
    body = f"fields%5B{fid}%5D={pw}&g-recaptcha-response=&area=0&pss={pw}&idx=0&page=1&formType=&metaKey="
    return pg.evaluate(
        'async ([body, fid]) => { const r = await fetch("/wp-json/wppp/v1/check-content-password/" + fid,'
        ' {method:"POST", headers:{"Content-Type":"application/x-www-form-urlencoded; charset=UTF-8"}, body, credentials:"include"});'
        ' const t = await r.text(); let j; try { j = JSON.parse(t); } catch(e) { return {status:r.status, raw:t.slice(0,180)}; }'
        ' return {status:r.status, isValid:j.isValid, keys:Object.keys(j).slice(0,6)} }',
        [body, fid],
    )


def run_probe():
    """TEST_MODE=probe 快速诊断: 对比 WARP/直连 × 原生/rebrowser CDD 补丁下的解锁POST"""
    log("=== PROBE 模式: 快速诊断解锁接口 403 ===")
    results = []
    for tag, no_proxy, rebrowser in [
        ("WARP+原生CDP", False, False),
        ("WARP+rebrowser", False, True),
        ("直连+原生CDP", True, False),
        ("直连+rebrowser", True, True),
    ]:
        proc = pw = None
        try:
            proc = start_electron("https://berryhub.org/", force_no_proxy=no_proxy)
            pw, browser, ctx, pg = connect_page(rebrowser=rebrowser)
            pg.goto("https://berryhub.org/", timeout=40000)
            wait_berryhub_ready(pg, tries=60)
            cks = [c["name"] for c in ctx.cookies("https://berryhub.org")]
            log(f"[{tag}] cookies={cks}")
            r = api_posts(pg)
            if r["s"] != 200:
                log(f"[{tag}] GET /wp-json/wp/v2/posts → {r['s']}")
                results.append((tag, f"GET {r['s']}"))
                continue
            fid = str(r["j"][0]["id"])
            res = probe_post(pg, fid)
            log(f"[{tag}] POST 解锁探测 → {res}")
            results.append((tag, res))
        except Exception as e:
            log(f"[{tag}] 异常: {str(e)[:160]}")
            results.append((tag, f"ERR {str(e)[:100]}"))
        finally:
            try:
                if pw: pw.stop()
            except Exception:
                pass
            try:
                if proc: kill_tree(proc)
            except Exception:
                pass
            time.sleep(3)
    log("=== PROBE 汇总 ===")
    for tag, res in results:
        log(f"  {tag}: {res}")
    return 0


def probe_form_post(pg, fid, pw="0000", wait_s=45):
    """顶层表单 POST: 让 CF 挑战页 HTML 在浏览器里真正执行 JS 自动通关"""
    fields = {
        f"fields[{fid}]": pw, "g-recaptcha-response": "", "area": "0",
        "pss": pw, "idx": "0", "page": "1", "formType": "", "metaKey": "",
    }
    pg.evaluate(
        """([action, fields]) => {
            const f = document.createElement('form');
            f.id = 'probe-pp-form'; f.method = 'POST'; f.action = action;
            for (const [k, v] of Object.entries(fields)) {
                const i = document.createElement('input');
                i.type = 'hidden'; i.name = k; i.value = v;
                f.appendChild(i);
            }
            document.body.appendChild(f);
            f.submit();
        }""",
        [f"/wp-json/wppp/v1/check-content-password/{fid}", fields],
    )
    for s in range(0, wait_s, 5):
        time.sleep(5)
        try:
            txt = (pg.evaluate("document.body.innerText") or "").replace("\n", " ")[:220]
            cks = [c["name"] for c in pg.context.cookies("https://berryhub.org")]
            log(f"  [表单POST {s+5}s] url={pg.url[-70:]} title={pg.title()!r} cookies={cks} body={txt!r}")
            if "Just a moment" not in (pg.title() or "") and txt.strip().startswith("{"):
                return {"ok": True, "body": txt}
        except Exception as e:
            log(f"  [表单POST {s+5}s] 读取异常: {str(e)[:100]}")
    return {"ok": False}


def run_probe2():
    """TEST_MODE=probe2: 顶层表单 POST + Cloudflare Managed Challenge 自动通关"""
    log("=== PROBE2 模式: 顶层表单 POST 挑战测试 ===")
    for tag, no_proxy in [("WARP", False), ("直连", True)]:
        proc = pw = None
        try:
            proc = start_electron("https://berryhub.org/", force_no_proxy=no_proxy)
            pw, browser, ctx, pg = connect_page(rebrowser=True)
            pg.goto("https://berryhub.org/", timeout=40000)
            wait_berryhub_ready(pg, tries=60)
            r = api_posts(pg)
            fid = str(r["j"][0]["id"])
            log(f"[{tag}] fid={fid} cookies={[c['name'] for c in ctx.cookies('https://berryhub.org')]}")
            res = probe_form_post(pg, fid)
            log(f"[{tag}] 顶层表单结果: {res}")
        except Exception as e:
            log(f"[{tag}] 异常: {str(e)[:160]}")
        finally:
            try:
                if pw: pw.stop()
            except Exception:
                pass
            try:
                if proc: kill_tree(proc)
            except Exception:
                pass
            time.sleep(3)
    return 0


def run_unlock_worker(fid, pw, use_proxy=True, timeout=180):
    """无 CDP Electron 主进程提交解锁表单 + 自动过 Turnstile, 返回 result dict"""
    is_mac = sys.platform == "darwin"
    is_win = os.name == "nt"
    electron = (BASE / "node_modules" / "electron" / "dist/Electron.app/Contents/MacOS/Electron"
                if is_mac else BASE / "node_modules" / "electron" /
                ("dist/electron.exe" if is_win else "dist/electron"))
    job = WORK / "unlock-job.json"
    resf = WORK / "unlock-result.json"
    job.write_text(json.dumps({"fid": str(fid), "pw": str(pw)}), encoding="utf-8")
    resf.unlink(missing_ok=True)
    env = dict(os.environ, ELECTRON_UNLOCK_JOB=str(job), ELECTRON_UNLOCK_RESULT=str(resf),
               ELECTRON_DISABLE_SANDBOX="1")
    if not is_mac:
        env["ELECTRON_UA"] = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                              "(KHTML, like Gecko) Chrome/152.0.7977.130 Safari/537.36")
    if use_proxy and egress_proxies():
        env["ELECTRON_PROXY"] = egress_proxies()[0]
        log(f"无CDP解锁器出口: {env['ELECTRON_PROXY']}")
    else:
        log("无CDP解锁器出口: 直连")
    cmd = [str(electron), str(BASE / "unlock-worker.js")]
    if not is_mac and not is_win:
        cmd = ["xvfb-run", "-a"] + cmd
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        for _ in range(timeout):
            if resf.exists():
                try:
                    return json.loads(resf.read_text(encoding="utf-8"))
                except Exception:
                    pass
            time.sleep(1)
        return {"ok": False, "stage": "python-timeout"}
    finally:
        kill_tree(proc)


def run_probe3():
    """TEST_MODE=probe3: 无 CDP Electron 主进程解锁挑战测试"""
    log("=== PROBE3 模式: 无 CDP 主进程 Turnstile 挑战 ===")
    for tag, use_proxy in [("WARP", True), ("直连", False)]:
        try:
            res = run_unlock_worker("9365", "0000", use_proxy=use_proxy)
            log(f"[{tag}] 结果: {str(res)[:500]}")
        except Exception as e:
            log(f"[{tag}] 异常: {str(e)[:160]}")
    return 0


def main():
    if os.environ.get("TEST_MODE") == "probe":
        return run_probe()
    if os.environ.get("TEST_MODE") == "probe2":
        return run_probe2()
    if os.environ.get("TEST_MODE") == "probe3":
        return run_probe3()
    # 当日尝试计数 (北京时间): 三重定时里前两次失败静默等重试, 最后一次仍失败才发一封失败通知
    attempt_n = 0
    if not TEST_MODE:
        af = STATE / "attempts.json"
        try:
            a = json.loads(af.read_text(encoding="utf-8"))
        except Exception:
            a = {}
        if a.get("date") != bj_today():
            a = {"date": bj_today(), "n": 0}
        a["n"] = int(a.get("n", 0)) + 1
        attempt_n = a["n"]
        af.write_text(json.dumps(a, ensure_ascii=False), encoding="utf-8")
        log(f"当日第 {attempt_n} 次尝试 ({bj_today()} 北京时间)")
    sstp_proc = None
    if os.name != "nt" and sys.platform != "darwin":
        sstp_proc = dial_sstp_and_route()
    cookies_f = STATE / "berry-cookies.json"
    # 2026-12-06: 支持完全不依赖 ZCode 会话 cookie 的运行模式。
    # 雷池真正探测的是 DevTools 调试器连接, ready-file 机制已让主进程独立过墙;
    # 设 FORCE_NO_COOKIE=1 时忽略存档 cookie, 验证纯 Electron 会话能否过墙。
    # cf_clearance 绑定出口 IP: 动态出口 (如 WARP) 每次运行 IP 都变, 复用旧 cookie
    # 会让帖子页导航和解锁 POST 收到 403 挑战页。因此走动态出口时重新过墙取新 cookie。
    proxy_active = bool(egress_proxies())
    force_no_cookie = bool(os.environ.get("FORCE_NO_COOKIE")) or proxy_active
    have_cookies = cookies_f.exists() and not force_no_cookie
    if force_no_cookie:
        reason = "FORCE_NO_COOKIE=1" if os.environ.get("FORCE_NO_COOKIE") else "动态出口 IP 变化"
        log(f"忽略存档 cookie ({reason}), 走纯 Electron 会话过墙取当前出口的新 cookie")
    start_url = "about:blank" if have_cookies else "https://berryhub.org/"
    proc = pw = browser = ctx = pg = None
    gate_passed = False
    try:
      # 两次全新会话尝试 (雷池判定有随机性, 每次新会话是一次独立机会)
      for gate_attempt in range(2):
        force_no_proxy = gate_attempt == 1  # 第2次强制直连 (第1次优先走配置出口)
        proc = start_electron(start_url, force_no_proxy=force_no_proxy)
        for ci in range(3):
            try:
                pw, browser, ctx, pg = connect_page()
                break
            except Exception as ce:
                log(f"CDP 连接失败({ci+1}/3): {str(ce)[:60]}, 3s 重试")
                time.sleep(3)
        else:
            raise RuntimeError("CDP 连接持续失败")
        if have_cookies:
            try:
                ctx.add_cookies(json.loads(cookies_f.read_text(encoding="utf-8")))
                log("已载入上次存档的通行 cookie")
            except Exception as e:
                log(f"cookie 载入失败(忽略): {e}")
        pg.goto("https://berryhub.org/", timeout=40000)
        try:
            wait_berryhub_ready(pg)
            gate_passed = True
        except RuntimeError as gate_err:
            log(f"第 {gate_attempt+1}/2 次全新会话被拦: {str(gate_err)[:80]}")
        if gate_passed:
            break
        kill_tree(proc)
        try:
            pw.stop()
        except Exception:
            pass
        pw = browser = None
        time.sleep(3)  # 端口完全释放再重连
      if not gate_passed:
          raise RuntimeError("雷池未放行 (两次全新会话均被拦)")
      try:
          cks = ctx.cookies("https://berryhub.org")
          cookies_f.write_text(json.dumps(cks), encoding="utf-8")
          log(f"通行 cookie 已存档 ({len(cks)} 条)")
      except Exception as e:
          log(f"cookie 存档失败(忽略): {e}")

      # 1) 侦察最新帖
      r = api_posts(pg)
      if r["s"] != 200:
          raise RuntimeError(f"wp-json 状态 {r['s']}")
      latest = r["j"][0]
      link, title, date = latest["link"], latest["title"]["rendered"], latest["date"]
      log(f"最新帖: {title} ({date})")

      # 同一帖子已成功收割并投递过 → 静默退出 (防三重定时/并发重复发信)
      try:
          lh = json.loads((STATE / "last-harvest.json").read_text(encoding="utf-8")) if (STATE / "last-harvest.json").exists() else {}
      except Exception:
          lh = {}
      if lh.get("post") == link and lh.get("sublink"):
          (STATE / "last-post.txt").write_text(link, encoding="utf-8")
          log("该帖已收割并投递过, 静默退出")
          return 0

      last = (STATE / "last-post.txt").read_text(encoding="utf-8").strip() if (STATE / "last-post.txt").exists() else ""
      if link == last:
          # 无新帖: 静默退出, 不发"报平安"邮件 (每天最多一封收割邮件)
          log("无新帖, 静默结束")
          return 0
      today_str = bj_today()
      yesterday = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 8 * 3600 - 86400))
      if date < yesterday:
          # 最新帖已过期且今日无新帖 (跳更) → 静默归档, 不做无效解锁
          log(f"最新帖 {date} 已过期且今日无新帖, 静默归档")
          (STATE / "last-post.txt").write_text(link, encoding="utf-8")
          return 0
      log(f"发现新帖! 处理 {link}")

      # 2) 频道链接 + 字段ID
      channel = get_channel_url(pg, link)
      if not channel:
          raise RuntimeError("帖子页未找到 YouTube 频道链接")
      log(f"频道: {channel}")
      fid = pg.evaluate(
          '() => { const i = document.querySelector("input[type=password]"); return i ? i.name : null }'
      )
      if not fid:
          # 帖子页 DOM 未渲染时, 同源 REST API 兜底 (PPW 密码字段名即帖子 ID)
          try:
              fid = pg.evaluate(
                  'async () => { const r = await fetch("/wp-json/wp/v2/posts?per_page=1&orderby=date&order=desc", {credentials:"include"});'
                  ' if(!r.ok) return null; const j = await r.json(); return j[0] ? String(j[0].id) : null }'
              )
          except Exception as e:
              log(f"REST API 取密码字段ID失败: {str(e)[:80]}")
      if not fid:
          raise RuntimeError("未找到密码字段ID")
      log(f"字段ID: {fid}")

      # 3) 视频候选 (等发布, 最多到 deadline)
      video_cands = []
      while time.time() < DEADLINE and not video_cands:
          video_cands = resolve_video_candidates(channel)
          if not video_cands:
              log("视频未就绪, 5 分钟后重试")
              time.sleep(300)
      if not video_cands:
          raise RuntimeError("deadline 前未取到视频")
      log(f"视频候选: {video_cands}")

      # 4/5) 逐候选下载+提密码, 首个出候选的胜出; 坏出口 IP 直接轮换重试, 不浪费 OCR 时间
      all_cands = []
      for dl_rot in range(3):
          for vid in video_cands:
              video_path, desc_path = download_video(vid)
              if not video_path:
                  log(f"视频 {vid} 下载失败, 试下一个")
                  continue
              desc = Path(desc_path).read_text(encoding="utf-8", errors="replace")
              desc_cands = list(dict.fromkeys(re.findall(r"(\d{4,8})", desc)))[:3]
              log(f"描述数字候选: {desc_cands}")
              ocr_cands = ocr_password_candidates(video_path)
              all_cands = list(dict.fromkeys(desc_cands + ocr_cands))
              log(f"密码候选: {all_cands}")
              if all_cands:
                  break
          if all_cands:
              break
          if dl_rot < 2:
              new_ip = rotate_warp()
              if not new_ip:
                  break
              log(f"视频下载受阻, 轮换出口 → {new_ip} 重试 ({dl_rot+2}/3)")
              proc, pw, browser, ctx, pg = restart_gate_session(proc, pw)
      if not all_cands:
          raise RuntimeError("OCR 未得到任何密码候选")

      # 6) 解锁 (最多试 4 个候选 × 3 次出口轮换: 遇 CF 403 挑战自动换 WARP IP 重开会话)
      sublink = None
      for i, cand in enumerate(all_cands[:4]):
          for rot in range(3):
              res = try_unlock(pg, link, fid, cand) or {}
              challenged = bool(res.get("raw") and "Just a moment" in res.get("raw", ""))
              log(f"尝试密码 {cand}(出口轮换 {rot+1}/3): isValid={res.get('isValid')} subLink={'有' if res.get('subLink') else '无'}"
                  + (" [CF 403]" if challenged else ""))
              if res.get("isValid") and res.get("subLink"):
                  sublink = res["subLink"]
                  break
              if not challenged or rot == 2:
                  break
              new_ip = rotate_warp()
              if not new_ip:
                  log("WARP 轮换不可用, 停止重试")
                  break
              log(f"解锁遇 CF 403, 轮换出口 → {new_ip}, 重启会话重试")
              proc, pw, browser, ctx, pg = restart_gate_session(proc, pw)
          if sublink:
              break
      if not sublink:
          raise RuntimeError(f"全部候选被拒: {all_cands[:4]}")

      # 7) 拉订阅 + 测活
      out_dir = WORK / "harvest"
      uris, err = fetch_sub(sublink, out_dir)
      n_alive = 0
      if uris is None:
          log(f"订阅API拒绝: {err}")
      else:
          log(f"节点数: {len(uris)}")
          results, n_alive = test_nodes(uris, out_dir)
          log(f"TCP 存活: {n_alive}/{len(uris)}")

      # 8) 邮件投递
      exp_note = ""
      m = re.search(r"(\d{4}) 年 (\d+) 月 (\d+) 日[^~]*?[~–]?\s*(\d+) 月 (\d+) 日", title)
      subject = f"BerryHub 公益节点 {time.strftime('%m-%d', time.gmtime(time.time() + 8 * 3600))}: {n_alive}节点可用"
      if uris is None:
          body = (f"新帖已解锁, 但订阅链接 token 已失效(过期)。\n\n帖子: {title}\n链接: {link}\n"
                  f"订阅: {sublink}\nAPI返回: {err}\n\n(可能是刷新时点太晚, 明天会自动重试新帖)")
      else:
          body = (f"今日 BerryHub 公益节点已收割:\n\n"
                  f"帖子: {title}\n订阅链接(28小时内有效, 请尽快导入):\n{sublink}\n\n"
                  f"节点总数: {len(uris)} | TCP存活: {n_alive}\n\n"
                  f"导入方法: Shadowrocket/Clash 添加订阅 → 粘贴上方链接\n"
                  f"注意: 请清理旧订阅, 频繁刷新失效订阅会触发封IP")
      notify(subject, body)
      (STATE / "last-mail-date.txt").write_text(bj_today(), encoding="utf-8")

      # 9) 状态落盘
      (STATE / "last-post.txt").write_text(link, encoding="utf-8")
      (STATE / "last-harvest.json").write_text(json.dumps({
          "date": time.strftime("%F %T"), "post": link, "password": cand,
          "sublink": sublink, "nodes": len(uris) if uris else 0, "alive": n_alive,
      }, ensure_ascii=False), encoding="utf-8")
      return 0
    except Exception as e:
        log(f"!! 失败: {e}")
        try:
            traceback.print_exc()
        except Exception:
            pass
        # 每日邮件预算: 每天最多一封
        # - 今日已成功投递过 → 不再发失败通知
        # - 三重定时: 前两次失败静默等重试, 第 3 次(最后一次)仍失败才发一封失败通知
        today_str = bj_today()
        mailmark = STATE / "last-mail-date.txt"
        failmark = STATE / "last-fail-notify.txt"
        if mailmark.exists() and mailmark.read_text(encoding="utf-8").strip() == today_str:
            log("(今日已成功投递过, 失败通知跳过)")
            return 1
        if failmark.exists() and failmark.read_text(encoding="utf-8").strip() == today_str:
            log("(今日失败通知已发过, 跳过)")
            return 1
        if not TEST_MODE and attempt_n and attempt_n < MAX_ATTEMPTS:
            log(f"(第 {attempt_n}/{MAX_ATTEMPTS} 次尝试失败, 留待下次重试, 暂不发失败邮件)")
            return 1
        failmark.write_text(today_str, encoding="utf-8")
        try:
            bj_now = time.strftime("%m-%d %H:%M", time.gmtime(time.time() + 8 * 3600))
            if "雷池未放行" in str(e) or "未就绪" in str(e):
                notify(f"BerryHub 巡检受阻(防火墙) {bj_now}",
                       f"今日自动巡检被 BerryHub 的防火墙(雷池)拦截, 暂时无法检查是否有新帖。" + chr(10)*2 +
                       f"系统明天会自动重试; 如果持续受阻会再发信提醒。无需任何操作。")
            else:
                notify(f"BerryHub 收割失败 {bj_now}",
                       f"失败原因: {e}\n\n详见 Actions 日志。")
        except Exception as me:
            log(f"(失败邮件也发不出: {me})")
        return 1
    finally:
        if pw:
            try: pw.stop()
            except Exception: pass
        try:
            import signal
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try: proc.kill()
            except Exception: pass
        if sstp_proc:
            try:
                import signal
                os.killpg(os.getpgid(sstp_proc.pid), signal.SIGTERM)
            except Exception:
                sstp_proc.kill()


if __name__ == "__main__":
    sys.exit(main())
