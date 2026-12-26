// Electron 主进程解锁器: 完全不开放 CDP 调试端口, 避免 Cloudflare Turnstile 的
// Runtime.enable / DevTools 侧信道检测。由外部 Python 通过 job/result 文件驱动。
//   ELECTRON_UNLOCK_JOB    JSON 文件: {"fid":"9365","pw":"0000","post_url":"..."}
//   ELECTRON_UNLOCK_RESULT 结果写入路径
const { app, BrowserWindow, session } = require('electron');
const fs = require('fs');

app.commandLine.appendSwitch('no-sandbox');
if (process.platform === 'linux') {
  app.commandLine.appendSwitch('use-gl', 'angle');
  app.commandLine.appendSwitch('use-angle', 'swiftshader');
  app.commandLine.appendSwitch('enable-unsafe-swiftshader');
}
if (process.env.ELECTRON_PROXY) {
  app.commandLine.appendSwitch('proxy-server', process.env.ELECTRON_PROXY);
}
if (process.env.ELECTRON_RESOLVER_MAP) {
  app.commandLine.appendSwitch('host-resolver-rules', process.env.ELECTRON_RESOLVER_MAP);
}
if (process.env.ELECTRON_UA) {
  app.commandLine.appendSwitch('user-agent', process.env.ELECTRON_UA);
}

const jobPath = process.env.ELECTRON_UNLOCK_JOB;
const resultPath = process.env.ELECTRON_UNLOCK_RESULT || 'unlock-result.json';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const log = m => console.log('[unlock-worker] ' + m);

function save(obj) {
  try { fs.writeFileSync(resultPath, JSON.stringify(obj)); } catch (e) { log('save err ' + e.message); }
}

app.whenReady().then(async () => {
  let job = { fid: '9365', pw: '0000' };
  try { job = JSON.parse(fs.readFileSync(jobPath, 'utf8')); } catch (e) { log('job read err ' + e.message); }
  const win = new BrowserWindow({
    show: false, width: 1366, height: 900,
    webPreferences: { backgroundThrottling: false },
  });
  try {
    await win.loadURL('https://berryhub.org/', { timeout: 45000 });
    // 等雷池/Turnstile 首页放行
    let gate = false;
    for (let i = 0; i < 120; i++) {
      const t = win.webContents.getTitle() || '';
      if (t.includes('BerryHub')) { gate = true; log('home ready ' + t); break; }
      await sleep(2000);
    }
    if (!gate) { save({ ok: false, stage: 'gate', title: win.webContents.getTitle() }); app.quit(); return; }

    const fid = String(job.fid), pw = String(job.pw);
    const fields = {
      ['fields[' + fid + ']']: pw, 'g-recaptcha-response': '', 'area': '0',
      'pss': pw, 'idx': '0', 'page': '1', 'formType': '', 'metaKey': '',
    };
    await win.webContents.executeJavaScript(`(() => {
      const f = document.createElement('form');
      f.id = 'pp-worker-form'; f.method = 'POST';
      f.action = '/wp-json/wppp/v1/check-content-password/' + ${JSON.stringify(fid)};
      for (const [k,v] of Object.entries(${JSON.stringify(fields)})) {
        const i = document.createElement('input');
        i.type = 'hidden'; i.name = k; i.value = v; f.appendChild(i);
      }
      document.body.appendChild(f); f.submit(); return true;
    })()`);
    log('top-level POST submitted fid=' + fid);

    for (let i = 0; i < 75; i++) {
      await sleep(2000);
      let title = '', body = '', url = '';
      try {
        title = win.webContents.getTitle() || '';
        url = win.webContents.getURL() || '';
        body = await win.webContents.executeJavaScript('document.body ? document.body.innerText.slice(0,400) : ""');
      } catch (e) { log('read err ' + e.message); continue; }
      if (i % 5 === 0) log(`t=${i*2}s title=${title} body=${body.replace(/\s+/g,' ').slice(0,120)}`);
      if (body.trim().startsWith('{')) {
        const ck = (await session.defaultSession.cookies.get({ url: 'https://berryhub.org' })).map(c => c.name);
        save({ ok: true, stage: 'json', title, url, body, cookies: ck });
        log('SUCCESS json response');
        app.quit(); return;
      }
      if (body.includes('isValid') || body.includes('express-free')) {
        save({ ok: true, stage: 'content', title, url, body });
        app.quit(); return;
      }
    }
    const ck = (await session.defaultSession.cookies.get({ url: 'https://berryhub.org' })).map(c => c.name);
    save({ ok: false, stage: 'timeout', title: win.webContents.getTitle(), url: win.webContents.getURL(), cookies: ck });
  } catch (e) {
    save({ ok: false, stage: 'exception', error: String(e) });
    log('exception ' + String(e));
  }
  app.quit();
});
