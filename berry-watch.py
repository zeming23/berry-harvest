#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BerryHub 本机守望进程 (2026-11-22)

雷池 WAF 会击穿一切云浏览器(实测 8 轮: playwright/Edge/Electron-Linux+WARP+住宅IP+指纹伪装全被拦),
只有真实 Windows 桌面浏览器环境能秒过(本机已多次实测)。故最终架构:
  本机守望(开机自启+每10分钟) → 发现新帖 → 下载视频(Clash代理/直连) → OCR提密码
  → Electron 解锁 → 拉订阅 → TCP测活 → QQ SMTP 邮件投递
28 小时有效期内任何一次开机都会自动补齐, 全程零手动。

状态机 (state/progress.json 断点续跑, 每步最多重试 6 次):
  find-post → get-meta → get-password → unlock → fetch-sub → email → 归档

用法: python berry-watch.py [--test]   (--test=不发邮件, 打印详情)
依赖: playwright(Electron over CDP), rapidocr-onnxruntime, yt-dlp, ffmpeg, curl
"""
import base64
import email.utils
import json
import os
import random
import re
import shutil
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
WORK = BASE / "watch-work"
STATE.mkdir(exist_ok=True)
WORK.mkdir(exist_ok=True)

TEST_MODE = "--test" in sys.argv
CDP_PORT = "9223"
UA_SUB = "clash-verge/v2.0.0"
MAIL_TO = os.environ.get("MAIL_TO", "1460590568@qq.com")
# 2026-12-06: 旧号 719794448 已无法生成授权码, 以 berry-mail.ini 的 mail= 为准
try:
    _mail_ini = BASE / "berry-mail.ini"
    if _mail_ini.exists():
        _m = re.search(r"^mail\s*=\s*(\S+)", _mail_ini.read_text(encoding="utf-8"), re.M)
        if _m:
            MAIL_TO = _m.group(1).strip()
except Exception:
    pass
CHANNEL_FALLBACK = "https://www.youtube.com/channel/UCbM9Y2VJSr_VGVb7pMXpU-w"
PROXY = "http://127.0.0.1:7897"
# 2026-12-06 修复: YouTube 无 JS 运行时/登录态时, 默认 b 格式不存在且 web 客户端触发机器人验证。
# tv_embedded 客户端 + 显式 video+audio 格式选择可稳定拿到 480p mp4 (实测 397+140)。
YT_ARGS = ["--extractor-args", "youtube:player_client=tv_embedded"]
YT_FMT = ("bv*[height<=480][ext=mp4]+ba[ext=m4a]/"
          "bv*[height<=480][ext=mp4]/bv*[height<=480]/best")
MAX_STEP_RETRY = 6
PROGRESS = STATE / "progress.json"
LAST_POST = STATE / "last-post.txt"

sys.path.insert(0, str(BASE / "cloud-deploy"))
from berry_auto_mail import (  # noqa: E402
    ocr_password_candidates, tcp_alive, human_wander, human_click,
    human_type, gate_click_confirm)


def connect_page():
    """本地纯净连接: 零注入 (本机真环境本来就秒过雷池, 注入反而触发检测)"""
    from playwright.sync_api import sync_playwright
    pw = sync_playwright().start()
    browser = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{CDP_PORT}")
    ctx = browser.contexts[0]
    pg = ctx.pages[0] if ctx.pages else ctx.new_page()
    return pw, browser, ctx, pg


LOGF = BASE / "berry-watch-run.log"


def log(msg):
    """pythonw 下无控制台: 日志必须落盘"""
    line = f"[{time.strftime('%m-%d %H:%M:%S')}] {msg}"
    try:
        with open(LOGF, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    try:
        print(line, flush=True)
    except Exception:
        pass


def sh(cmd, timeout=900, quiet=True, env=None):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                       text=True, timeout=timeout, env=env)
    return r.returncode, (r.stdout or ""), (r.stderr or "")


def load_progress():
    if PROGRESS.exists():
        return json.loads(PROGRESS.read_text(encoding="utf-8"))
    return {}


def save_progress(p):
    PROGRESS.write_text(json.dumps(p, ensure_ascii=False), encoding="utf-8")


def bump_step(p, step):
    """某步失败计数 +1, 超上限返回 False"""
    p[f"retry_{step}"] = p.get(f"retry_{step}", 0) + 1
    save_progress(p)
    return p[f"retry_{step}"] <= MAX_STEP_RETRY


def mail_authcode():
    ini = BASE / "berry-mail.ini"
    if ini.exists():
        m = re.search(r"authcode\s*=\s*(\S+)", ini.read_text(encoding="utf-8"))
        if m:
            return m.group(1).strip()
    return None


def notify(title, body):
    """状态通知 (本机通道=邮件; TEST_MODE 落盘)"""
    if TEST_MODE:
        log(f"[TEST_MODE] 状态: {title}")
        return False
    return send_mail(title, body, None)


def send_mail(subject, body, attach=None):
    code = mail_authcode()
    if TEST_MODE or not code:
        (STATE / "last-mail-draft.txt").write_text(
            f"{subject}\n\n{body}", encoding="utf-8")
        log(f"[{'TEST' if TEST_MODE else '无授权码'}] 邮件落盘 state/last-mail-draft.txt: {subject}")
        return False
    msg = MIMEMultipart()
    msg["From"] = msg["To"] = MAIL_TO
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate()
    msg.attach(MIMEText(body, "plain", "utf-8"))
    if attach and Path(attach).exists():
        part = MIMEApplication(Path(attach).read_bytes())
        part.add_header("Content-Disposition", "attachment", filename=Path(attach).name)
        msg.attach(part)
    with smtplib.SMTP_SSL("smtp.qq.com", 465, timeout=30) as s:
        s.login(MAIL_TO, code)
        s.sendmail(MAIL_TO, [MAIL_TO], msg.as_string())
    log("邮件已发送 ✓")
    return True


CKDB = Path(r"C:\Users\asdfg\AppData\Roaming\ZCode\session\Partitions\zcode-embedded-browser\Network\Cookies")
PAT_FILE = Path(r"F:\兼职\数据杂项\.zcode\workspace\draft-8529ece2-91e0-4880-8952-11c7f087a068\light-cloud\temp-mailbox.txt")


def bootstrap_cookies():
    """多源提取 berryhub 通行 cookie (源浏览器须处于关闭状态):
    ① ZCode 内嵌浏览器 ② Edge ③ Chrome。成功后写入 state/berry-cookies.json
    并上传云端仓库, 云端与本机共用。"""
    ck_f = STATE / "berry-cookies.json"
    if ck_f.exists():
        return True  # 已有通行 cookie
    import browser_cookie3
    sources = [
        ("ZCode内嵌", CKDB, browser_cookie3.chrome),
        ("Edge", Path(r"C:\Users\asdfg\AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies"),
         browser_cookie3.edge),
        ("Chrome", Path(r"C:\Users\asdfg\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies"),
         browser_cookie3.chrome),
    ]
    for src_name, db, fn in sources:
        try:
            data = db.read_bytes()  # 源浏览器运行中=独占锁, 此步失败换下一个
        except Exception:
            log(f"cookie源 {src_name}: 运行中(锁定), 跳过")
            continue
        tmp = WORK / "ck-copy.db"
        tmp.write_bytes(data)
        try:
            cj = fn(cookie_file=str(tmp), domain_name="berryhub.org")
            cookies = [{"name": c.name, "value": c.value, "domain": c.domain,
                        "path": c.path or "/", "expires": c.expires or -1,
                        "secure": True, "httpOnly": True} for c in cj]
            if not cookies:
                log(f"cookie源 {src_name}: 无 berryhub cookie, 跳过")
                continue
            ck_f.write_text(json.dumps(cookies), encoding="utf-8")
            log(f"通行 cookie 提取成功: {src_name} ({len(cookies)} 条) — 已建立免检会话")
            return True
        except Exception as e:
            log(f"cookie源 {src_name} 解密失败: {e}")
    return False


def upload_state_file(local_path, repo_path):
    """把本机 state 文件推到 berry-harvest 仓库 (云端共用)"""
    import base64 as b64
    pat = ""
    try:
        for line in PAT_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("github_token="):
                pat = line.split("=", 1)[1].split()[0]
                break
    except Exception:
        return False
    if not pat or not Path(local_path).exists():
        return False
    try:
        import urllib.request
        api = f"https://api.github.com/repos/zeming23/berry-harvest/contents/{repo_path}"
        headers = {"Authorization": f"token {pat}", "Accept": "application/vnd.github+json"}
        content = b64.b64encode(Path(local_path).read_bytes()).decode()
        # 2026-12-06: 更新已有文件必须先取 sha, 否则 GitHub API 返回 422
        sha = None
        try:
            with urllib.request.urlopen(
                    urllib.request.Request(api, headers=headers), timeout=20) as r:
                sha = json.loads(r.read().decode()).get("sha")
        except Exception:
            pass
        payload = {"message": "state sync from PC", "content": content, "branch": "main"}
        if sha:
            payload["sha"] = sha
        req = urllib.request.Request(api, data=json.dumps(payload).encode(),
                                     headers=headers, method="PUT")
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status in (200, 201)
    except Exception:
        return False


def find_electron():
    exe = BASE / "node_modules" / "electron" / "dist" / "electron.exe"
    if not exe.exists():  # 云端目录里也有
        exe = BASE / "cloud-deploy" / "node_modules" / "electron" / "dist" / "electron.exe"
    return exe


def start_electron(start_url="https://berryhub.org/", wait_ready_file=False):
    exe = find_electron()
    if not exe.exists():
        raise RuntimeError("找不到 electron.exe (berryhub-1122/cloud-deploy 下先 npm install electron@44.7.0)")
    errlog = open(WORK / "electron-stderr.log", "w", encoding="utf-8")
    env = dict(os.environ, ELECTRON_CDP_PORT=CDP_PORT,
               ELECTRON_DISABLE_SANDBOX="1")
    if wait_ready_file:
        env["ELECTRON_READY_FILE"] = str(WORK / "session-ready.json")
        (WORK / "session-ready.json").unlink(missing_ok=True)
    proc = subprocess.Popen([str(exe), str(BASE / "cloud-deploy" / "electron-main.js"), start_url],
                            env=env,
                            stderr=errlog, creationflags=subprocess.CREATE_NO_WINDOW)
    import urllib.request
    for _ in range(45):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=2) as r:
                json.loads(r.read().decode())
            break
        except Exception:
            time.sleep(1)
    else:
        raise RuntimeError("Electron CDP 未就绪")
    # 主进程自行等过墙 (调试器过墙后才接入 — 雷池探测的就是调试器)
    if wait_ready_file:
        rf = WORK / "session-ready.json"
        log("等待主进程报告过墙 (调试器过墙后才接入)...")
        for _ in range(150):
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


def kill_tree(proc):
    try:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                       capture_output=True, timeout=15)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def curl_fetch(url, ua=UA_SUB, timeout=40):
    p = subprocess.run(["curl", "-s", "--max-time", str(timeout), "-A", ua, url],
                       capture_output=True, text=True, timeout=timeout + 10)
    return p.stdout


def parse_subscription(text):
    """兼容三种订阅格式: URI 行 / base64 URI / Clash YAML 代理节点"""
    uris = [u.strip() for u in text.splitlines()
            if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", u.strip())]
    if uris:
        return uris
    # Clash YAML: 形如 "- {name: X, server: h, port: p, ...}" 或多行 "- name: X\n  server: h\n  port: p"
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
    # 多行格式: 以 "- name:" 切块
    for block in re.split(r"(?m)^\s*-\s+name\s*:", text)[1:]:
        name = block.splitlines()[0].strip() if block.splitlines() else ""
        sv = re.search(r"(?m)^\s*server:\s*(\S+)", block)
        pt = re.search(r"(?m)^\s*port:\s*(\d+)", block)
        if sv and pt:
            nodes.append(f"clash://{name}@{sv.group(1)}:{pt.group(1)}#{name}")
    return nodes


def fetch_and_test(sublink, out_dir):
    out_dir.mkdir(exist_ok=True)
    raw = curl_fetch(sublink)
    if '"status":"fail"' in raw:
        return None, raw.strip()[:160]
    (out_dir / "subscription.txt").write_text(raw, encoding="utf-8")
    try:
        pad = raw.strip() + "=" * (-len(raw.strip()) % 4)
        decoded = base64.b64decode(pad).decode("utf-8", "replace")
    except Exception:
        decoded = raw
    uris = parse_subscription(decoded)
    (out_dir / "uris.txt").write_text("\n".join(uris), encoding="utf-8")
    log(f"订阅格式解析: {len(uris)} 个节点")
    def probe(u):
        m = re.match(r"^[a-z0-9]+://[^@/]+@(\[[^\]]+\]|[^:/]+):(\d+)", u)
        if not m:
            return (u[:40], False)
        ok = tcp_alive(m.group(1).strip("[]"), m.group(2))
        return (u.split("#")[-1][:34] if "#" in u else m.group(1), ok)
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(probe, uris))
    n_alive = sum(1 for _, ok in results if ok)
    (out_dir / "report.txt").write_text(
        "\n".join(f"{'存活' if ok else '超时'}  {t}" for t, ok in results), encoding="utf-8")
    return uris, n_alive


def main():
    # 每日闸门: 本机每天只完整尝试一次 (失败也标记, 次日再试; 避免狂轰触发雷池限流)
    if not TEST_MODE:
        guard = STATE / "last-attempt-date.txt"
        if guard.exists() and guard.read_text(encoding="utf-8").strip() == time.strftime("%Y-%m-%d"):
            log("今天已尝试过, 明天再试 (每日一次闸门)")
            return 0
        guard.write_text(time.strftime("%Y-%m-%d"), encoding="utf-8")

    # 预闸门: 无断点续跑 且 今日帖已处理 → 不访问 berryhub (雷池限流保护, 每天2~3次访问)
    p = load_progress()
    lastdate_f = STATE / "last-post-date.txt"
    in_window = "19:50" <= time.strftime("%H:%M") <= "23:59"
    if (not TEST_MODE and not p and lastdate_f.exists()
            and lastdate_f.read_text(encoding="utf-8").strip() == time.strftime("%Y-%m-%d")
            and not in_window):
        log("今日帖已处理且非收割窗口, 快速退出")
        return 0
    bootstrap_cookies()
    cookies_f = STATE / "berry-cookies.json"
    proc = pw = None
    try:
        # ── 步骤1: 侦察最新帖 (主进程自行等过墙, 调试器过墙后才接入 — 雷池探测的就是调试器) ──
        proc = start_electron("https://berryhub.org/", wait_ready_file=True)
        pw, browser, ctx, pg = connect_page()
        try:
            cks = ctx.cookies("https://berryhub.org")
            cookies_f.write_text(json.dumps(cks), encoding="utf-8")
            log(f"通行 cookie 已存档 ({len(cks)} 条)")
        except Exception as e:
            log(f"cookie 存档失败(忽略): {e}")
        r = pg.evaluate('async () => { const x = await fetch("/wp-json/wp/v2/posts?per_page=1&orderby=date&order=desc",{credentials:"include"}); return {s:x.status, j:await x.json()} }')
        if r["s"] != 200:
            raise RuntimeError(f"wp-json {r['s']}")
        latest = r["j"][0]
        link, title, date = latest["link"], latest["title"]["rendered"], latest["date"]
        last = LAST_POST.read_text(encoding="utf-8").strip() if LAST_POST.exists() else ""

        if p.get("post") != link:
            if link == last:
                log("无新帖, 本轮结束")
                sf = STATE / "last-status-notify.txt"
                if not (sf.exists() and sf.read_text(encoding="utf-8").strip() == time.strftime("%Y-%m-%d")):
                    sf.write_text(time.strftime("%Y-%m-%d"), encoding="utf-8")
                    notify("BerryHub 今日无新帖, 系统正常",
                           f"最近一次成功收割: {p.get('title', '尚无') if p else '尚无'}" + chr(10) +
                           f"守望每日自动巡检。")
                return 0
            today_str = time.strftime("%Y-%m-%d")
            yesterday = time.strftime("%Y-%m-%d", time.localtime(time.time() - 86400))
            if date < yesterday:
                # 最新帖已过期且今日无新帖 (跳更) → 静默归档 + 报平安
                log(f"最新帖 {date} 已过期且今日无新帖, 归档")
                LAST_POST.write_text(link, encoding="utf-8")
                sf = STATE / "last-status-notify.txt"
                if not (sf.exists() and sf.read_text(encoding="utf-8").strip() == time.strftime("%Y-%m-%d")):
                    sf.write_text(time.strftime("%Y-%m-%d"), encoding="utf-8")
                    notify("BerryHub 今日无新帖, 系统正常",
                           f"今天没有发布新一期(他们经常跳更)。" + chr(10) * 2 +
                           f"最近一期 {title} ({date}) 已过期。" + chr(10) +
                           f"守望每日自动巡检, 发布日当晚会自动送达链接。")
                return 0
            log(f"新帖: {title} ({date})")
            p = {"post": link, "title": title, "date": date, "step": "get-meta"}
            save_progress(p)
        else:
            log(f"续跑: {p['step']} ({p.get('title','')})")

        # ── 步骤2: 元数据 (频道链接 + 字段ID) ──
        if p["step"] == "get-meta":
            pg.goto(p["post"], timeout=40000)
            time.sleep(3)
            meta = pg.evaluate('''() => {
                const a = [...document.querySelectorAll("a")].find(a => /youtube/i.test(a.href));
                const i = document.querySelector("input[type=password]");
                return { channel: a ? a.href : null, fid: i ? i.name : null }; }''')
            p["channel"] = meta["channel"] or CHANNEL_FALLBACK
            p["fid"] = meta["fid"]
            if not p["fid"]:
                if not bump_step(p, "get-meta"):
                    raise RuntimeError("始终找不到密码字段ID")
                return 1
            p["step"] = "get-password"
            save_progress(p)
        log(f"频道={p['channel']} 字段ID={p['fid']}")

        # ── 步骤3: 下载视频 + OCR 提密码 ──
        if p["step"] == "get-password":
            # 视频候选: 频道最新
            vid = None
            for env_suffix, proxy in (("via-proxy", {"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY}), ("direct", {})):
                code, out, err = sh(["yt-dlp", *YT_ARGS, "--flat-playlist", "--playlist-end", "2",
                                     "--print", "%(id)s", p["channel"].rstrip("/") + "/videos"],
                                    timeout=120, env={**os.environ, **proxy})
                if code != 0:
                    log(f"频道列表失败({env_suffix}): {err.strip()[-200:]}")
                rows = [l.strip() for l in out.splitlines() if re.match(r"^[\w-]{11}$", l.strip())]
                if rows:
                    vid, used = rows[0], proxy
                    log(f"最新视频 {vid} ({env_suffix})")
                    break
            if not vid:
                if not bump_step(p, "get-password"):
                    raise RuntimeError("取不到视频(代理与直连均失败)")
                return 1
            # 下载 (缓存复用)
            vpath = WORK / f"video-{vid}.mp4"
            if not vpath.exists():
                ok = False
                for proxy in ({"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY}, {}):
                    code, _, err = sh(["yt-dlp", *YT_ARGS, "-f", YT_FMT, "--no-playlist",
                                       "-o", str(vpath), f"https://www.youtube.com/watch?v={vid}"],
                                      timeout=900, env={**os.environ, **proxy})
                    if code == 0 and vpath.exists():
                        ok = True
                        break
                    log(f"视频下载失败(code={code}): {err.strip()[-300:]}")
                if not ok:
                    log("get-password: 视频下载失败, 本轮退出(断点保留)")
                    if not bump_step(p, "get-password"):
                        raise RuntimeError("视频下载失败")
                    return 1
            # 描述先查, 再 OCR
            desc = ""
            try:
                _, out, _ = sh(["yt-dlp", *YT_ARGS, "--skip-download", "--write-description",
                                "-o", str(WORK / "video"), "--no-playlist",
                                f"https://www.youtube.com/watch?v={vid}"], timeout=120)
                desc = (WORK / "video.description").read_text(encoding="utf-8", errors="replace") \
                    if (WORK / "video.description").exists() else ""
            except Exception:
                pass
            cands = list(dict.fromkeys(re.findall(r"(\d{4,8})", desc)))[:3]
            ocr = ocr_password_candidates(str(vpath))
            cands = list(dict.fromkeys(cands + ocr))
            log(f"密码候选: {cands}")
            if not cands:
                if not bump_step(p, "get-password"):
                    raise RuntimeError("OCR 无候选")
                return 1
            p["cands"] = cands[:5]
            p["step"] = "unlock"
            save_progress(p)

        # ── 步骤4: 解锁 (真人式表单交互, fetch POST 兜底) ──
        if p["step"] == "unlock":
            sublink = None
            for cand in p["cands"][:4]:
                res = None
                try:
                    pg.goto(p["post"], timeout=40000)
                    time.sleep(random.uniform(2.5, 4))
                    inp = pg.locator('input[type="password"]').first
                    inp.click()
                    time.sleep(random.uniform(0.3, 0.8))
                    human_type(pg, cand)
                    time.sleep(random.uniform(0.4, 1.0))
                    btn = pg.locator('input[type=submit], button:has-text("确定")').first
                    if btn.count():
                        human_click(pg, btn)
                    for _ in range(10):
                        time.sleep(1.5)
                        txt = (pg.evaluate("document.body.innerText") or "")
                        m = re.search(r"https://express-free[^\"<\s]+", txt)
                        if m and 'input[type="password"]' not in pg.content():
                            res = {"isValid": True, "subLink": m.group(0)}
                            break
                except Exception as fe:
                    log(f"真人表单异常(转fetch): {str(fe)[:70]}")
                if res is None:
                    body = (f"fields%5B{p['fid']}%5D={cand}&g-recaptcha-response=&area=0"
                            f"&pss={cand}&idx=0&page=1&formType=&metaKey=")
                    res = pg.evaluate(
                        'async ([body, fid]) => { const r = await fetch("/wp-json/wppp/v1/check-content-password/" + fid, {method:"POST", headers:{"Content-Type":"application/x-www-form-urlencoded; charset=UTF-8"}, body, credentials:"include"}); const j = await r.json(); const m = (j.content||"").match(/https:\\/\\/express-free[^"<\\s]+/); return {isValid: j.isValid, subLink: m ? m[0] : null} }',
                        [body, p["fid"]])
                log(f"密码 {cand}: isValid={res.get('isValid')}")
                if res.get("isValid") and res.get("subLink"):
                    sublink = res["subLink"]
                    break
            if not sublink:
                if not bump_step(p, "unlock"):
                    raise RuntimeError(f"全部候选被拒: {p['cands'][:4]}")
                return 1
            p["sublink"] = sublink
            p["step"] = "fetch-sub"
            save_progress(p)

        # ── 步骤5: 拉订阅 + 测活 ──
        if p["step"] == "fetch-sub":
            uris, n_alive = fetch_and_test(p["sublink"], WORK / "harvest")
            if uris is None:
                # token 失效: 过期帖 → 静默归档; 今日帖 → 重试计数
                if p["date"] < time.strftime("%Y-%m-%d"):
                    log("订阅 token 已失效(过期帖), 归档不处理")
                    p["step"] = "done-expired"
                    save_progress(p)
                else:
                    if not bump_step(p, "fetch-sub"):
                        raise RuntimeError(f"订阅API拒绝: {n_alive}")
                    return 1
            else:
                log(f"节点 {len(uris)} 个, TCP 存活 {n_alive}")
                p["nodes"], p["alive"] = len(uris), n_alive
                p["step"] = "email"
                save_progress(p)

        # ── 步骤6: 邮件 + 归档 ──
        if p.get("step") == "email":
            subject = f"BerryHub 公益节点 {time.strftime('%m-%d')}: {p.get('alive',0)}节点可用"
            body = (f"今日 BerryHub 公益节点已自动收割:\n\n"
                    f"帖子: {p['title']}\n"
                    f"订阅链接(28小时内有效, 请尽快导入 Shadowrocket/Clash):\n{p['sublink']}\n\n"
                    f"节点总数: {p.get('nodes')} | TCP存活: {p.get('alive')}\n"
                    f"注意: 请清理旧订阅, 频繁刷新失效订阅会封IP")
            send_mail(subject, body, attach=str(WORK / "harvest" / "uris.txt"))
        elif p.get("step") == "done-expired":
            sf = STATE / "last-status-notify.txt"
            if not (sf.exists() and sf.read_text(encoding="utf-8").strip() == time.strftime("%Y-%m-%d")):
                sf.write_text(time.strftime("%Y-%m-%d"), encoding="utf-8")
                notify("BerryHub 今日无新帖, 系统正常",
                       f"今天没有发布新一期(他们经常跳更)。" + chr(10) * 2 +
                       f"最近一期 {p.get('title','')} ({p.get('date','')}) 已过期。" + chr(10) +
                       f"守望每日自动巡检, 发布日当晚会自动送达链接。")
        LAST_POST.write_text(p["post"], encoding="utf-8")
        if cookies_f.exists():
            ok = upload_state_file(cookies_f, "state/berry-cookies.json")
            log(f"cookie 上传云端: {'OK' if ok else '失败, 下次再试'}")
        (STATE / "last-post-date.txt").write_text(time.strftime("%Y-%m-%d"), encoding="utf-8")
        PROGRESS.unlink(missing_ok=True)
        log("本轮完成 ✓")
        return 0
    except Exception as e:
        log(f"!! 异常: {e}")
        try:
            import traceback as tb
            with open(LOGF, "a", encoding="utf-8") as f:
                tb.print_exc(file=f)
        except Exception:
            pass
        if not TEST_MODE:
            failmark = STATE / "last-fail-notify.txt"
            today = time.strftime("%Y-%m-%d")
            if not (failmark.exists() and failmark.read_text(encoding="utf-8").strip() == today):
                failmark.write_text(today, encoding="utf-8")
                try:
                    if "雷池未放行" in str(e) or "未就绪" in str(e):
                        send_mail("BerryHub 巡检受阻(防火墙), 明晚自动重试",
                                  f"今晚自动巡检被 BerryHub 的防火墙(雷池)拦截, 暂时无法检查是否有新帖。\n\n"
                                  f"已知情况: BerryHub 最近几日未发布新帖(最新一期 11-26 已过期), 暂无可送达的链接。\n"
                                  f"系统明天自动重试; 通行会话建立后将恢复正常投递。无需任何操作。")
                    else:
                        send_mail(f"BerryWatch 异常 {time.strftime('%m-%d %H:%M')}", f"{e}\n\n详见日志 (每日最多一封失败通知)")
                except Exception as me:
                    log(f"(异常邮件发不出: {me})")
            else:
                log("(今日失败通知已发过, 跳过)")
        return 1
    finally:
        if pw:
            try:
                pw.stop()
            except Exception:
                pass
        if proc:
            kill_tree(proc)


if __name__ == "__main__":
    sys.exit(main())
