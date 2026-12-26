// VLESS+WS node, pure Node.js stdlib.
// Outbound: direct first (voice-egress mode), platform HTTP proxy CONNECT fallback.
const http = require('http');
const https = require('https');
const net = require('net');
const crypto = require('crypto');

const UUID = (process.env.UUID || 'eb864ce7-e124-4e82-8520-0e898b458843').toLowerCase();
const PUBLIC_HOST = process.env.PUBLIC_HOST || '';

const PROXY_URL = process.env.https_proxy || process.env.HTTPS_PROXY ||
  process.env.http_proxy || process.env.HTTP_PROXY || process.env.all_proxy || '';
let proxy = null;
if (PROXY_URL) {
  try {
    const u = new URL(PROXY_URL);
    proxy = {
      host: u.hostname,
      port: parseInt(u.port || '80', 10),
      auth: u.username ? Buffer.from(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password || '')).toString('base64') : null,
    };
    console.log('proxy env present: ' + proxy.host + ':' + proxy.port);
  } catch (e) { console.log('proxy env unparsable'); }
} else {
  console.log('no proxy env');
}

function uuidToBytes(u) { return Buffer.from(u.replace(/-/g, ''), 'hex'); }
const UUID_BYTES = uuidToBytes(UUID);

// ---------- outbound connect (direct or proxy CONNECT) ----------
let egressMode = null; // 'direct' | 'proxy', decided by startup probe
function connectDirect(addr, port, timeoutMs, cb) {
  const s = net.connect(port, addr);
  let done = false;
  const timer = setTimeout(() => {
    if (done) return; done = true; s.destroy(); cb(new Error('direct timeout'));
  }, timeoutMs);
  s.once('connect', () => { if (done) return; done = true; clearTimeout(timer); cb(null, s, Buffer.alloc(0)); });
  s.once('error', (e) => { if (done) return; done = true; clearTimeout(timer); cb(e); });
}
function connectViaProxy(addr, port, cb) {
  if (!proxy) { cb(new Error('no proxy')); return; }
  const s = net.connect(proxy.port, proxy.host, () => {
    let req = 'CONNECT ' + addr + ':' + port + ' HTTP/1.1\r\nHost: ' + addr + ':' + port + '\r\n';
    if (proxy.auth) req += 'Proxy-Authorization: Basic ' + proxy.auth + '\r\n';
    req += '\r\n';
    s.write(req);
  });
  let buf = Buffer.alloc(0);
  let done = false;
  s.on('data', function onData(d) {
    if (done) return;
    buf = Buffer.concat([buf, d]);
    const idx = buf.indexOf('\r\n\r\n');
    if (idx === -1) {
      if (buf.length > 8192) { done = true; s.destroy(); cb(new Error('proxy response too large')); }
      return;
    }
    done = true;
    s.removeListener('data', onData);
    const head = buf.subarray(0, idx).toString('utf8');
    const leftover = buf.subarray(idx + 4);
    const m = head.match(/^HTTP\/1\.[01] (\d+)/);
    if (m && m[1] === '200') cb(null, s, leftover);
    else { s.destroy(); cb(new Error('proxy CONNECT status ' + (m ? m[1] : 'unknown'))); }
  });
  s.once('error', (e) => { if (!done) { done = true; cb(e); } });
  s.setTimeout(20000, () => { if (!done) { done = true; s.destroy(); cb(new Error('proxy connect timeout')); } });
}
function connectTarget(addr, port, cb) {
  if (egressMode === 'proxy') { connectViaProxy(addr, port, cb); return; }
  if (egressMode === 'direct') { connectDirect(addr, port, 15000, cb); return; }
  connectDirect(addr, port, 3000, (err, sock, leftover) => {
    if (!err) { cb(null, sock, leftover); return; }
    if (proxy) connectViaProxy(addr, port, cb);
    else cb(err);
  });
}
function probeEgress() {
  connectDirect('1.1.1.1', 443, 4000, (err, sock) => {
    if (!err) {
      sock.destroy();
      egressMode = 'direct';
      console.log('egress mode: direct');
      return;
    }
    if (proxy) {
      connectViaProxy('1.1.1.1', 443, (err2, sock2) => {
        if (!err2) { sock2.destroy(); egressMode = 'proxy'; console.log('egress mode: proxy'); }
        else console.log('egress probe: both direct and proxy failed (' + err2.message + ')');
      });
    } else {
      console.log('egress probe: direct failed, no proxy (' + err.message + ')');
    }
  });
}

// ---------- WebSocket + VLESS ----------
function wsAcceptKey(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function encodeFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) { header = Buffer.alloc(2); header[1] = len; }
  else if (len < 65536) { header = Buffer.alloc(4); header[1] = 126; header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, payload]);
}
function makeFrameParser(onMessage, onPing, onClose) {
  let buf = Buffer.alloc(0);
  let fragments = [];
  return function feed(chunk) {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) { if (buf.length < offset + 2) return; len = buf.readUInt16BE(offset); offset += 2; }
      else if (len === 127) { if (buf.length < offset + 8) return; len = Number(buf.readBigUInt64BE(offset)); offset += 8; }
      let maskKey = null;
      if (masked) { if (buf.length < offset + 4) return; maskKey = buf.subarray(offset, offset + 4); offset += 4; }
      if (buf.length < offset + len) return;
      let payload = buf.subarray(offset, offset + len);
      buf = buf.subarray(offset + len);
      if (maskKey) {
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
      }
      if (opcode === 0x8) { onClose(); return; }
      if (opcode === 0x9) { onPing(payload); continue; }
      if (opcode === 0xa) { continue; }
      fragments.push(payload);
      if (fin) { const msg = Buffer.concat(fragments); fragments = []; onMessage(msg); }
    }
  };
}

const os = require('os');
const START_TIME = Date.now();
let reqCount = 0;
let wsCount = 0;
let peerPingResults = {};
const PEER_NAMES = {
  'productecho-vless2': '🇮🇳印度孟买-VLESS2',
  'productecho-vmess': '🇮🇳印度孟买-VMess',
  'productecho-vless': '🇮🇳印度孟买-VLESS',
};
function peerName(url) {
  for (const k in PEER_NAMES) if (url.indexOf(k) >= 0) return PEER_NAMES[k];
  return url;
}
function fmtPeerPings() {
  const keys = Object.keys(peerPingResults);
  if (!keys.length) return '尚未保活';
  return keys.map((k) => {
    const r = peerPingResults[k];
    return r.name + '<br>' + r.time + ' · ' + (r.ok ? '✅ 成功' : '❌ 失败');
  }).join('<br><br>');
}
let egressIp = '获取中…';
let egressInfo = '';
const COUNTRY_ZH = {IN:'印度',JP:'日本',SG:'新加坡',HK:'香港',TW:'台湾',KR:'韩国',US:'美国',GB:'英国',DE:'德国',FR:'法国',NL:'荷兰',AU:'澳大利亚',CA:'加拿大',CN:'中国',TH:'泰国',VN:'越南',MY:'马来西亚',ID:'印度尼西亚',PH:'菲律宾',AE:'阿联酋',BR:'巴西',RU:'俄罗斯',IT:'意大利',ES:'西班牙',CH:'瑞士',SE:'瑞典',PL:'波兰',TR:'土耳其',ZA:'南非',MX:'墨西哥',AR:'阿根廷',CL:'智利',NZ:'新西兰',IE:'爱尔兰',FI:'芬兰',NO:'挪威',DK:'丹麦',AT:'奥地利',BE:'比利时',CZ:'捷克',PT:'葡萄牙',GR:'希腊',IL:'以色列',EG:'埃及',NG:'尼日利亚',KE:'肯尼亚',PK:'巴基斯坦',BD:'孟加拉国',LK:'斯里兰卡',NP:'尼泊尔',MM:'缅甸',KH:'柬埔寨',LA:'老挝',MN:'蒙古'};
function refreshEgressIp() {
  const getJson = (mod, url, cb) => {
    mod.get(url, { headers: { 'User-Agent': 'node' } }, (res) => {
      let d = '';
      res.on('data', (c) => { d += c; });
      res.on('end', () => { try { cb(JSON.parse(d)); } catch (e) { cb(null); } });
    }).on('error', () => cb(null));
  };
  getJson(https, 'https://api.ipify.org?format=json', (j) => {
    if (j && j.ip) egressIp = j.ip;
    if (!egressIp || egressIp.indexOf('.') < 0) return;
    getJson(http, 'http://ip-api.com/json/' + egressIp + '?lang=zh-CN', (a) => {
      if (a && a.status === 'success') {
        egressInfo = [a.country, a.regionName, a.city, a.isp].filter(Boolean).join(' · ');
        return;
      }
      getJson(https, 'https://ipwho.is/' + egressIp, (b) => {
        if (b && b.success !== false && b.country_code) {
          egressInfo = [COUNTRY_ZH[b.country_code] || b.country, b.region, b.city,
            b.connection && b.connection.isp].filter(Boolean).join(' · ');
        }
      });
    });
  });
}
setTimeout(refreshEgressIp, 2000);
setInterval(refreshEgressIp, 10 * 60 * 1000);

function fmtUptime(sec) {
  sec = Math.floor(sec);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return (d ? d + 'd ' : '') + h + 'h ' + m + 'm ' + s + 's';
}
function fmtBytes(n) {
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1024).toFixed(0) + ' KB';
}
function statusData(appName, proto) {
  const total = os.totalmem();
  const free = os.freemem();
  const mem = process.memoryUsage();
  const cpus = os.cpus();
  const load = os.loadavg();
  return {
    app: appName,
    protocol: proto,
    egressIp: egressIp,
    egressInfo: egressInfo,
    hostname: os.hostname(),
    platform: os.platform() + ' ' + os.arch(),
    node: process.version,
    pid: process.pid,
    uptime: fmtUptime(process.uptime()),
    osUptime: fmtUptime(os.uptime()),
    load: load.map((x) => x.toFixed(2)).join(' / '),
    loadPct: Math.min(100, Math.round((load[0] / cpus.length) * 100)),
    cpuCores: cpus.length,
    cpuModel: cpus[0] ? cpus[0].model : '',
    memTotal: fmtBytes(total),
    memUsed: fmtBytes(total - free),
    memPct: Math.round(((total - free) / total) * 100),
    procRss: fmtBytes(mem.rss),
    procHeap: fmtBytes(mem.heapUsed) + ' / ' + fmtBytes(mem.heapTotal),
    requests: reqCount,
    wsConnections: wsCount,
    lastPeerPing: fmtPeerPings(),
    serverTime: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
  };
}
function statusPage(appName, proto, host) {
  return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + appName + ' · 服务器状态</title><style>' +
    '*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;color:#f5e9ff;' +
    'background:linear-gradient(160deg,#0b0018,#12002b 55%,#00121f);min-height:100vh;padding:22px 16px 40px}' +
    '.wrap{max-width:880px;margin:0 auto}' +
    'h1{font-size:24px;margin:0;letter-spacing:.5px;text-shadow:0 0 18px rgba(217,70,239,.55)}' +
    '.sub{color:#c4a8e8;font-size:13px;margin:6px 0 18px}' +
    '.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:#34d399;margin-right:8px;' +
    'box-shadow:0 0 10px #34d399;animation:pulse 2s infinite}' +
    '@keyframes pulse{70%{box-shadow:0 0 0 9px rgba(52,211,153,0)}100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}}' +
    '.hero{border:1px solid #d946ef;border-radius:16px;padding:18px;margin-bottom:14px;' +
    'background:rgba(40,8,70,.45);box-shadow:0 0 24px rgba(217,70,239,.35),inset 0 0 24px rgba(217,70,239,.12)}' +
    '.hero .k{color:#e9b8ff;font-size:12px;letter-spacing:3px}' +
    '.hero .ip{font-size:30px;font-weight:800;font-family:ui-monospace,Menlo,monospace;margin:4px 0;' +
    'color:#22d3ee;text-shadow:0 0 14px rgba(34,211,238,.9)}' +
    '.hero .info{color:#d8c8f5;font-size:13px}' +
    '.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(158px,1fr));gap:12px}' +
    '.card{background:rgba(30,10,55,.65);border:1px solid rgba(217,70,239,.4);border-radius:14px;padding:14px;' +
    'box-shadow:0 0 12px rgba(168,85,247,.18);transition:border-color .3s}' +
    '.card:hover{border-color:#22d3ee}' +
    '.k{color:#c4a8e8;font-size:12px;margin-bottom:6px;letter-spacing:.5px}' +
    '.v{font-size:16px;font-weight:600;word-break:break-all;font-family:ui-monospace,Menlo,monospace}' +
    '.bar{height:8px;background:#2a1450;border-radius:4px;margin-top:9px;overflow:hidden}' +
    '.fill{height:100%;border-radius:4px;background:linear-gradient(90deg,#22d3ee,#e879f9);' +
    'box-shadow:0 0 8px rgba(232,121,249,.8);transition:width .6s}' +
    '.pct{color:#c4a8e8;font-size:12px;margin-top:5px}' +
    '</style></head><body><div class="wrap">' +
    '<h1><span class="dot"></span>' + appName + '</h1>' +
    '<div class="sub">' + proto + ' · 运行中 · 每 5 秒自动刷新</div>' +
    '<div class="hero"><div class="k">当前出口 IP</div><div class="ip" id="ip">…</div>' +
    '<div class="info" id="ipinfo"></div></div>' +
    '<button id="copyBtn" style="width:100%;padding:14px;margin:0 0 14px;border:0;border-radius:14px;background:linear-gradient(90deg,#22d3ee,#e879f9);color:#fff;font-size:16px;font-weight:700">复制节点信息</button><div class="grid" id="grid"></div></div>' +
    '<script>' +
    'const rows=[["协议","protocol"],["主机名","hostname"],["系统架构","platform"],["运行时版本","node"],' +
    '["进程号","pid"],["应用运行时长","uptime"],["系统运行时长","osUptime"],["处理器负载（1/5/15 分钟）","load","loadPct"],' +
    '["处理器核心数","cpuCores"],["处理器型号","cpuModel"],["内存已用","memUsed","memPct"],["内存总量","memTotal"],' +
    '["进程占用内存","procRss"],["进程堆内存","procHeap"],["网页请求数","requests"],["节点连接数","wsConnections"],' +
    '["上次保活对方","lastPeerPing"],["服务器时间","serverTime"]];' +
    'async function load(){try{const d=await (await fetch("/api/status")).json();' +
    'document.getElementById("ip").textContent=d.egressIp;' +
    'document.getElementById("ipinfo").textContent=d.egressInfo||"";' +
    'document.getElementById("grid").innerHTML=rows.map(r=>' +
    '"<div class=card><div class=k>"+r[0]+"</div><div class=v>"+(d[r[1]]??"-")+"</div>"+' +
    '(r[2]?"<div class=bar><div class=fill style=\\"width:"+d[r[2]]+"%\\"></div></div><div class=pct>"+d[r[2]]+"%</div>":"")+"</div>").join("");' +
    '}catch(e){}}load();setInterval(load,5000);' +
    'document.getElementById("copyBtn").onclick=async function(){var link=' + JSON.stringify(nodeLink(host)) + ';try{await navigator.clipboard.writeText(link);this.textContent="已复制节点信息";}catch(e){prompt("复制节点信息",link);}setTimeout(()=>this.textContent="复制节点信息",2000);};' +
    '</' + 'script></body></html>';
}

function nodeLink(host) {
  const h = PUBLIC_HOST || host || 'localhost';
  return 'vless://' + UUID + '@' + h +
    ':443?encryption=none&security=tls&sni=' + h + '&type=ws&host=' + h +
    '&path=%2Fws#VLESS';
}

const requestHandler = (req, res) => {
  reqCount++;
  const urlPath = (req.url || '/').split('?')[0];
  if (urlPath === '/sub-f90bd013eac2f18b35') {
    const links = [
      'vless://eb864ce7-e124-4e82-8520-0e898b458843@jp.wawep1314.cv:443?encryption=none&security=tls&sni=jp.wawep1314.cv&type=ws&host=jp.wawep1314.cv&path=%2Fws#' + encodeURIComponent('🇯🇵日本东京-VLESS'),
      'vless://eb864ce7-e124-4e82-8520-0e898b458843@sg.wawep1314.cv:443?encryption=none&security=tls&sni=sg.wawep1314.cv&type=ws&host=sg.wawep1314.cv&path=%2Fws#' + encodeURIComponent('🇸🇬新加坡-VLESS'),
    ];
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8',
      'Subscription-Userinfo': 'upload=0; download=0; total=0; expire=0',
      'Profile-Update-Interval': '24' });
    res.end(Buffer.from(links.join('\n')).toString('base64'));
    return;
  }
  if (urlPath === '/api/status') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(statusData('Prisma VLESS', 'VLESS + WebSocket + TLS')));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(statusPage('Prisma VLESS', 'VLESS + WebSocket + TLS', req.headers.host));
};

function handleConnection(socket) {
  let stage = 'header';
  let headerBuf = Buffer.alloc(0);
  let target = null;
  let closed = false;
  const heartbeat = setInterval(() => {
    if (closed || socket.destroyed) { clearInterval(heartbeat); return; }
    try { socket.write(encodeFrame(0x9, Buffer.from('hb'))); } catch (e) { cleanup(); }
  }, 25000);
  function cleanup() {
    if (closed) return;
    closed = true;
    clearInterval(heartbeat);
    try { socket.destroy(); } catch (e) {}
    if (target) { try { target.destroy(); } catch (e) {} }
  }
  function sendWs(payload) {
    if (closed || socket.destroyed) return;
    try { socket.write(encodeFrame(0x2, payload)); } catch (e) { cleanup(); }
  }
  const feed = makeFrameParser(
    (msg) => {
      if (stage === 'relay') { if (target && !target.destroyed) target.write(msg); return; }
      if (stage === 'connecting') { headerBuf = Buffer.concat([headerBuf, msg]); return; }
      headerBuf = Buffer.concat([headerBuf, msg]);
      if (headerBuf.length < 18) return;
      const version = headerBuf[0];
      if (!headerBuf.subarray(1, 17).equals(UUID_BYTES)) { cleanup(); return; }
      const addonLen = headerBuf[17];
      const cmdOff = 18 + addonLen;
      if (headerBuf.length < cmdOff + 4) return;
      if (headerBuf[cmdOff] !== 1) { cleanup(); return; }
      const port = headerBuf.readUInt16BE(cmdOff + 1);
      const addrType = headerBuf[cmdOff + 3];
      let addr = null;
      let headerLen = 0;
      if (addrType === 1) {
        if (headerBuf.length < cmdOff + 8) return;
        addr = Array.from(headerBuf.subarray(cmdOff + 4, cmdOff + 8)).join('.');
        headerLen = cmdOff + 8;
      } else if (addrType === 2) {
        if (headerBuf.length < cmdOff + 5) return;
        const dlen = headerBuf[cmdOff + 4];
        if (headerBuf.length < cmdOff + 5 + dlen) return;
        addr = headerBuf.subarray(cmdOff + 5, cmdOff + 5 + dlen).toString('utf8');
        headerLen = cmdOff + 5 + dlen;
      } else if (addrType === 3) {
        if (headerBuf.length < cmdOff + 20) return;
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(headerBuf.readUInt16BE(cmdOff + 4 + i).toString(16));
        addr = parts.join(':');
        headerLen = cmdOff + 20;
      } else { cleanup(); return; }
      const firstPayload = headerBuf.subarray(headerLen);
      headerBuf = Buffer.alloc(0);
      stage = 'connecting';
      connectTarget(addr, port, (err, sock, leftover) => {
        if (err) { console.log('connect fail ' + addr + ':' + port + ' ' + err.message); cleanup(); return; }
        target = sock;
        stage = 'relay';
        sendWs(Buffer.from([version, 0]));
        if (leftover && leftover.length) sendWs(leftover);
        const pending = Buffer.concat([firstPayload, headerBuf]);
        headerBuf = Buffer.alloc(0);
        if (pending.length) target.write(pending);
        target.on('data', (d) => sendWs(d));
        target.on('error', cleanup);
        target.on('close', cleanup);
        target.setTimeout(120000, cleanup);
      });
    },
    (payload) => {
      if (!closed && !socket.destroyed) {
        try { socket.write(encodeFrame(0xa, payload)); } catch (e) { cleanup(); }
      }
    },
    cleanup
  );
  socket.on('data', feed);
  socket.on('error', cleanup);
  socket.on('close', cleanup);
  socket.setTimeout(120000, cleanup);
}

const upgradeHandler = (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + wsAcceptKey(key) + '\r\n\r\n'
  );
  handleConnection(socket);
};

// mutual keep-alive: ping peer app so neither hibernates (1h idle limit)
const PEER_URLS = (process.env.PEER_URLS || '').split(',');
function pingPeer() {
  for (const url of PEER_URLS) {
    https.get(url, (res) => {
      res.resume();
      peerPingResults[url] = {
        name: peerName(url),
        time: new Date().toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false }),
        ok: res.statusCode >= 200 && res.statusCode < 400,
      };
      console.log('keep-alive ping peer ' + url + ' -> ' + res.statusCode);
    }).on('error', (e) => {
      peerPingResults[url] = {
        name: peerName(url),
        time: new Date().toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false }),
        ok: false,
      };
      console.log('keep-alive ping failed: ' + url + ' ' + e.message);
    });
  }
}
setTimeout(pingPeer, 90 * 1000);
setInterval(pingPeer, 10 * 60 * 1000);

probeEgress();
const platformPort = parseInt(process.env.PORT || '3000', 10);
const server = http.createServer(requestHandler);
server.on('upgrade', upgradeHandler);
server.listen(platformPort, () => {
  console.log('vless ws + page listening on PORT ' + platformPort);
  console.log('NODE_LINK=' + nodeLink());
});
