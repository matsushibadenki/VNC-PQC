import { messages } from './messages.js';

const get = (id) => document.getElementById(id);
const native = window.__TAURI__?.core?.invoke;
const floatingWindow = native && location.hash === '#controls';
const screen = get('screen');
const trackpad = get('trackpad');
const context = screen.getContext('2d', { alpha: false });
const preferences = {
  get(key) { try { return localStorage.getItem(key); } catch { return null; } },
  set(key, value) { try { localStorage.setItem(key, value); } catch { /* optional */ } },
};
let lang = preferences.get('language') || navigator.language;
lang = lang.startsWith('ja') ? 'ja' : lang.startsWith('zh') ? 'zh-CN' : 'en';
let state = 'idle';
let route = null;
let internet = !native && new URLSearchParams(location.search).get('transport') === 'webrtc';
let floated = false;
let socket;
let haveFrame = false;
let inputQueue = Promise.resolve();
let pendingInput = 0;

const launchKey = new URLSearchParams(location.hash.slice(1)).get('launch');
if (launchKey && !native) {
  sessionStorage.setItem('launch', launchKey);
  history.replaceState(null, '', location.pathname + location.search);
}
const token = native ? '' : sessionStorage.getItem('launch');
const active = () => state === 'view' || state === 'control';
const busy = () => active() || state === 'connecting' || state === 'waiting';
const words = () => messages[lang];
const text = (id, word) => {
  const item = get(id);
  if (item.textContent !== word) item.textContent = word;
};

function render() {
  document.body.dataset.state = state;
  document.body.dataset.floating = floated && !floatingWindow ? (native ? 'native' : 'browser') : '';
  const message = words()[active() ? (state === 'view' ? 'viewActive' : 'controlActive') : state];
  const path = active() && route ? (route === 'relay' ? 'TURN' : 'WebRTC') : '';
  text('status', path ? `${message} · ${path}` : message);
  get('lan-address').hidden = internet;
  get('address').disabled = internet;
  get('internet-transport').hidden = !internet;
  text('connection-help', !native && !token ? words().missingToken : words()[internet ? 'internetHelp' : 'connectionHelp']);
  const empty = native && active() ? 'nativeDisplay' : busy() && !active() ? state : 'noSession';
  text('empty', words()[empty]);
  get('placeholder').hidden = !native && active() && haveFrame;
  get('show-screen').hidden = !native || !active();
  screen.hidden = Boolean(native) || !active() || !haveFrame;
  trackpad.setAttribute('aria-disabled', state !== 'control');
  get('connect').hidden = busy();
  get('connect').disabled = !native && !token;
  get('disconnect').hidden = !busy();
  get('address').readOnly = busy();
  document.querySelector('.segmented').disabled = busy();
  const dock = floatingWindow || floated;
  const floatLabel = words()[dock ? 'dock' : 'float'];
  get('float-controls').setAttribute('aria-label', floatLabel);
  get('float-controls').title = floatLabel;
}

function localize() {
  document.documentElement.lang = lang;
  get('language').value = lang;
  for (const node of document.querySelectorAll('[data-text]')) {
    node.textContent = words()[node.dataset.text];
  }
  for (const [selector, key] of [
    ['#language', 'language'], ['#info', 'info'], ['.segmented', 'mode'],
    ['#control-panel', 'controls'], ['#display-area', 'display'], ['#screen', 'display'],
  ]) {
    document.querySelector(selector).setAttribute('aria-label', words()[key]);
  }
  render();
}

function setState(next) {
  if (state !== next) {
    state = next;
    if (!active()) {
      haveFrame = false;
      if (!busy()) route = null;
      screen.width = 0;
    }
    render();
  }
}

function expandControls(expanded) {
  get('toggle-controls').setAttribute('aria-expanded', expanded);
  get('control-body').hidden = !expanded;
}

async function drawFrame(buffer, owner) {
  const view = new DataView(buffer);
  if (view.byteLength < 8 || view.getUint8(0) !== 16) throw new Error('Invalid frame');
  const width = view.getUint16(1);
  const height = view.getUint16(3);
  const reset = view.getUint8(5);
  const count = view.getUint16(6);
  const cells = Math.ceil(width / 128) * Math.ceil(height / 128);
  if (!width || !height || width > 2048 || height > 2048 || !count || count > cells ||
      reset > 1 || (reset && count !== cells) ||
      (!reset && (!haveFrame || width !== screen.width || height !== screen.height))) {
    throw new Error('Invalid frame dimensions');
  }
  if (reset) {
    screen.width = width;
    screen.height = height;
  }
  let offset = 8;
  let previous = -1;
  for (let index = 0; index < count; index += 1) {
    const x = view.getUint16(offset);
    const y = view.getUint16(offset + 2);
    const length = view.getUint32(offset + 4);
    offset += 8;
    const order = y * width + x;
    const tileWidth = Math.min(width - x, 128);
    const tileHeight = Math.min(height - y, 128);
    if (order <= previous || !tileWidth || !tileHeight || x >= width || y >= height ||
        x % 128 || y % 128 || length < 33 || length > 512 * 1024 ||
        offset + length > buffer.byteLength ||
        view.getUint32(offset) !== 0x89504e47 || view.getUint32(offset + 4) !== 0x0d0a1a0a ||
        view.getUint32(offset + 8) !== 13 || view.getUint32(offset + 12) !== 0x49484452 ||
        view.getUint32(offset + 16) !== tileWidth || view.getUint32(offset + 20) !== tileHeight) {
      throw new Error('Invalid tile');
    }
    previous = order;
    const blob = new Blob([new Uint8Array(buffer, offset, length)], { type: 'image/png' });
    offset += length;
    const image = await createImageBitmap(blob);
    try {
      if (socket !== owner) return;
      context.drawImage(image, x, y);
    } finally {
      image.close();
    }
  }
  if (offset !== buffer.byteLength) throw new Error('Unexpected frame data');
  haveFrame = true;
  render();
}

function browserConnect(request) {
  if (!token) return;
  const source = new WebSocket(new URL('./session', location.href).href.replace(/^http/, 'ws'), token);
  source.binaryType = 'arraybuffer';
  socket = source;
  let queued = 0;
  let renderQueue = Promise.resolve();
  const fail = () => {
    if (socket !== source) return;
    socket = undefined;
    source.close();
    setState('failed');
  };
  source.addEventListener('open', () => source.send(JSON.stringify(request)));
  source.addEventListener('error', fail);
  source.addEventListener('close', () => {
    if (socket !== source) return;
    socket = undefined;
    if (busy()) setState('failed');
  });
  source.addEventListener('message', ({ data }) => {
    if (socket !== source) return;
    if (typeof data === 'string') {
      if (data === 'route-direct' || data === 'route-relay') route = data.slice(6);
      else if (['connecting', 'waiting', 'denied', 'busy', 'failed', 'view', 'control'].includes(data)) setState(data);
      else fail();
      return;
    }
    if (!active() || queued > 6) {
      fail();
      return;
    }
    queued += 1;
    renderQueue = renderQueue.then(() => {
      if (socket === source) return drawFrame(data, source);
    }).catch(fail).finally(() => { queued -= 1; });
  });
}

get('connection').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (busy()) return;
  const request = { address: internet ? null : get('address').value.trim(), mode: new FormData(event.currentTarget).get('mode') };
  setState('connecting');
  try {
    if (native) await native('connect', { request });
    else browserConnect(request);
  } catch {
    setState('failed');
  }
});

get('disconnect').addEventListener('click', async () => {
  if (native) {
    await native('disconnect');
  } else {
    const previous = socket;
    socket = undefined;
    previous?.close();
  }
  setState('idle');
});

function sendInput(input) {
  if (state !== 'control') return;
  if (native) {
    if (pendingInput >= 64) {
      void native('disconnect').catch(() => {});
      setState('failed');
      return;
    }
    pendingInput += 1;
    inputQueue = inputQueue.then(() => {
      if (state === 'control') return native('input', { input });
    }).catch(() => {}).finally(() => { pendingInput -= 1; });
    return;
  }
  if (socket?.readyState === WebSocket.OPEN) {
    if (socket.bufferedAmount > 65536) {
      socket.close();
      setState('failed');
      return;
    }
    socket.send(JSON.stringify(input));
  }
}

function bindInput(surface, letterbox) {
  let lastMove = 0;
  const point = (event) => {
    const rect = surface.getBoundingClientRect();
    let { left, top, width, height } = rect;
    if (letterbox) {
      if (!screen.width || !screen.height) return null;
      const scale = Math.min(width / screen.width, height / screen.height);
      left += (width - screen.width * scale) / 2;
      top += (height - screen.height * scale) / 2;
      width = screen.width * scale;
      height = screen.height * scale;
    }
    if (!width || !height) return null;
    const x = (event.clientX - left) / width;
    const y = (event.clientY - top) / height;
    if (event.type === 'pointerdown' && (x < 0 || x > 1 || y < 0 || y > 1)) return null;
    const normalized = (value) => Math.round(Math.max(0, Math.min(1, value)) * 10000);
    return { x: normalized(x), y: normalized(y) };
  };
  surface.addEventListener('pointermove', (event) => {
    if (!event.isPrimary || event.timeStamp - lastMove < 16) return;
    const position = point(event);
    if (position) {
      lastMove = event.timeStamp;
      sendInput({ type: 'move', ...position });
    }
  });
  for (const type of ['pointerdown', 'pointerup']) {
    surface.addEventListener(type, (event) => {
      if (state !== 'control' || !event.isPrimary || event.button > 2) return;
      const position = point(event);
      if (!position) return;
      const down = type === 'pointerdown';
      event.preventDefault();
      if (down) {
        surface.focus();
        surface.setPointerCapture(event.pointerId);
      }
      sendInput({ type: 'button', ...position, button: event.button, down });
    });
  }
  for (const type of ['pointercancel', 'blur']) {
    surface.addEventListener(type, () => sendInput({ type: 'release' }));
  }
  surface.addEventListener('contextmenu', (event) => {
    if (state === 'control') event.preventDefault();
  });
  surface.addEventListener('wheel', (event) => {
    if (state !== 'control') return;
    const position = point(event);
    if (!position) return;
    event.preventDefault();
    const scale = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? 120 : 1;
    const step = (value) => Math.max(-120, Math.min(120, Math.round(value * scale)));
    sendInput({ type: 'scroll', ...position, dx: step(event.deltaX), dy: step(event.deltaY) });
  }, { passive: false });
  for (const type of ['keydown', 'keyup']) {
    surface.addEventListener(type, (event) => {
      if (state !== 'control' || event.isComposing || !/^[A-Za-z0-9]{1,32}$/.test(event.code)) return;
      if (event.code === 'Escape') {
        surface.blur();
        return;
      }
      if (event.code === 'Tab' && event.shiftKey) {
        surface.blur();
        return;
      }
      event.preventDefault();
      sendInput({ type: 'key', code: event.code, down: type === 'keydown' });
    });
  }
}

get('language').addEventListener('change', ({ target }) => {
  lang = target.value;
  preferences.set('language', lang);
  localize();
});
window.addEventListener('storage', (event) => {
  if (event.key === 'language' && Object.hasOwn(messages, event.newValue)) {
    lang = event.newValue;
    localize();
  }
});
get('toggle-controls').addEventListener('click', () => expandControls(get('control-body').hidden));
get('float-controls').addEventListener('click', async () => {
  if (native) {
    try {
      floated = await native('panel', { floating: !(floated || floatingWindow) });
    } catch {
      return;
    }
  } else {
    floated = !floated;
  }
  if (floated) expandControls(true);
  render();
});
get('show-screen').addEventListener('click', () => native?.('show_screen').catch(() => {}));
document.addEventListener('visibilitychange', () => {
  if (document.hidden) sendInput({ type: 'release' });
});
bindInput(screen, true);
bindInput(trackpad, false);
if (floatingWindow) {
  document.body.classList.add('panel-window');
  expandControls(true);
}
if (native) {
  let querying = false;
  const update = async () => {
    if (querying) return;
    querying = true;
    try {
      const snapshot = await native('snapshot');
      floated = snapshot.floating;
      internet = snapshot.internet;
      route = snapshot.route;
      setState(snapshot.status);
      render();
    } finally {
      querying = false;
    }
  };
  setInterval(() => { void update().catch(() => {}); }, 300);
}
localize();
