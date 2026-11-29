// Electron 主进程 (云端 Linux runner / 本地 Windows 通用)
// 隐藏窗口 + 远程调试端口, 供 playwright connect_over_cdp 驾驶
// 关键: Chromium 152 构建 (与已验证可过 berryhub 雷池 WAF 的内嵌浏览器同构建)
const { app, BrowserWindow } = require('electron');

app.commandLine.appendSwitch('remote-debugging-port', process.env.ELECTRON_CDP_PORT || '9223');
app.commandLine.appendSwitch('no-sandbox');
// 软件 WebGL (SwiftShader): 仅 Linux 无 GPU runner 需要; macOS 用真 GPU
if (process.platform === 'linux') {
  app.commandLine.appendSwitch('use-gl', 'angle');
  app.commandLine.appendSwitch('use-angle', 'swiftshader');
  app.commandLine.appendSwitch('enable-unsafe-swiftshader');
}

// 可选代理 (云端经 WARP socks5 访问 berryhub, 换 IP 信誉)
if (process.env.ELECTRON_PROXY) {
  app.commandLine.appendSwitch('proxy-server', process.env.ELECTRON_PROXY);
}
if (process.env.ELECTRON_RESOLVER_MAP) {
  app.commandLine.appendSwitch('host-resolver-rules', process.env.ELECTRON_RESOLVER_MAP);
}

app.whenReady().then(() => {
  const url = process.argv.find(a => a.startsWith('http')) || 'about:blank';
if (process.env.ELECTRON_UA) {
  app.commandLine.appendSwitch('user-agent', process.env.ELECTRON_UA);
}
  const win = new BrowserWindow({
    show: false,
    width: 1366,
    height: 900,
    webPreferences: { backgroundThrottling: false },
  });
  win.loadURL(url);
});

app.on('window-all-closed', () => app.quit());

// ── 过墙检测: 主进程轮询标题 (主进程=应用本身, 非调试器, 雷池探测不到) ──
// 页面标题含 BerryHub 且非挑战页 → 写就绪文件, 外部 playwright 此时才可安全接入
const fs = require('fs');
const readyFile = process.env.ELECTRON_READY_FILE;
if (readyFile) {
  const rdTimer = setInterval(() => {
    try {
      const wins = BrowserWindow.getAllWindows();
      const w = wins[0];
      if (!w || w.isDestroyed()) return;
      const t = w.webContents.getTitle();
      if (t && t.includes('BerryHub')) {
        fs.writeFileSync(readyFile, JSON.stringify({ title: t, url: w.webContents.getURL() }));
        clearInterval(rdTimer);
      }
    } catch (e) {}
  }, 2000);
}
