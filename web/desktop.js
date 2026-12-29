const desktop = document.querySelector('#desktop');
const mode = document.querySelector('#mode');
document.querySelector('#expand').addEventListener('click', async () => {
  await desktop.requestFullscreen();
  if (desktop.tabIndex === 0) desktop.focus();
});

// Physical keys are translated by the guest's keyboard layout.
const scan = new Map();
function row(start, keys) {
  keys.split(' ').forEach((key, index) => scan.set(key, start + index));
}
row(1, 'Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab');
row(16, 'KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft');
row(30, 'KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash');
row(44, 'KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space CapsLock');
row(59, 'F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 NumLock ScrollLock');
row(71, 'Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal');
row(86, 'IntlBackslash F11 F12');
row(0x11c, 'NumpadEnter ControlRight');
row(0x135, 'NumpadDivide');
row(0x138, 'AltRight');
row(0x147, 'Home ArrowUp PageUp');
row(0x14b, 'ArrowLeft');
row(0x14d, 'ArrowRight');
row(0x14f, 'End ArrowDown PageDown Insert Delete');
row(0x15b, 'MetaLeft MetaRight ContextMenu');

const idle = 'Нажмите на экран для управления';
let session;
// Keep only one request in flight. Assign sequence numbers at dispatch,
// so a blur during a slow request can safely discard unsent movements.
let sending = Promise.resolve();
function post(s, release = false) {
  if (s.queued && !release) return;
  s.queued = true;
  sending = sending.then(async () => {
    s.queued = false;
    if (s !== session && !release) return;
    const body = JSON.stringify({tab: s.tab, seq: ++s.seq, release, events: s.events.splice(0)});
    const res = await fetch('/input', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body,
      keepalive: release, signal: AbortSignal.timeout(2000)
    });
    if (!res.ok) throw new Error(String(res.status));
  }).catch(err => {
    if (s !== session) return;
    session = undefined;
    desktop.blur();
    mode.textContent = err.message === '409' ? 'Управление занято или истекло. Нажмите ещё раз.' : 'Ввод остановлен. Нажмите для повтора.';
  });
}
function stop() {
  if (!session) return;
  session.events.length = 0;
  post(session, true);
  session = undefined;
  mode.textContent = idle;
}
function enqueue(event) {
  if (!session) return;
  const q = session.events;
  if (event.kind === 'move' && q.at(-1)?.kind === 'move') q.pop();
  if (q.length >= 64) {
    desktop.blur();
    mode.textContent = 'Ввод остановлен из-за задержки сети.';
    return;
  }
  q.push(event);
  if (q.length === 64) post(session);
}
function position(e) {
  const rect = desktop.getBoundingClientRect();
  const scale = Math.min(rect.width / desktop.naturalWidth, rect.height / desktop.naturalHeight);
  const w = desktop.naturalWidth * scale, h = desktop.naturalHeight * scale;
  const x = (e.clientX - rect.left - (rect.width - w) / 2) / w;
  const y = (e.clientY - rect.top - (rect.height - h) / 2) / h;
  if (!w || !h || (!(e.pointerId !== undefined && desktop.hasPointerCapture(e.pointerId)) && (x < 0 || x > 1 || y < 0 || y > 1))) return;
  const encode = v => Math.round(Math.max(0, Math.min(1, v)) * 65535);
  return {x: encode(x), y: encode(y)};
}
function enable() {
  desktop.tabIndex = 0;
  desktop.style.touchAction = 'none';
  mode.textContent = idle;
  desktop.addEventListener('focus', () => {
    if (session) return;
    session = {tab: crypto.randomUUID(), seq: 0, events: []};
    post(session);
    mode.textContent = 'Управление · Shift + Esc для выхода';
  });
  setInterval(() => { if (session?.events.length) post(session); }, 16);
  setInterval(() => { if (session) post(session); }, 900);
  desktop.addEventListener('blur', stop);
  const release = () => { stop(); desktop.blur(); };
  window.addEventListener('blur', release);
  window.addEventListener('pagehide', release);
  document.addEventListener('visibilitychange', () => { if (document.hidden) release(); });
  desktop.addEventListener('pointercancel', release);
  for (const type of ['keydown', 'keyup']) {
    desktop.addEventListener(type, e => {
      if (!session) return;
      if (e.shiftKey && e.code === 'Escape') {
        e.preventDefault();
        release();
        return;
      }
      const code = scan.get(e.code);
      if (!code) return;
      e.preventDefault();
      enqueue({kind: 'key', code, down: type === 'keydown'});
    });
  }
  desktop.addEventListener('contextmenu', e => e.preventDefault());
  desktop.addEventListener('pointerdown', e => {
    e.preventDefault();
    const point = position(e);
    if (!point || !e.isPrimary || e.button > 2) return;
    desktop.focus({preventScroll: true});
    desktop.setPointerCapture(e.pointerId);
    enqueue({kind: 'button', code: e.button + 1, down: true, ...point});
  });
  desktop.addEventListener('pointermove', e => {
    if (!session || !e.isPrimary) return;
    const point = position(e);
    if (point) enqueue({kind: 'move', ...point});
  });
  desktop.addEventListener('pointerup', e => {
    if (!session || !e.isPrimary || e.button > 2) return;
    const point = position(e);
    if (!point) return release();
    enqueue({kind: 'button', code: e.button + 1, down: false, ...point});
  });
  desktop.addEventListener('wheel', e => {
    const point = position(e);
    if (!session || !point || !e.deltaY) return;
    e.preventDefault();
    enqueue({kind: 'wheel', code: e.deltaY < 0 ? 4 : 5, ...point});
  }, {passive: false});
}
desktop.addEventListener('error', () => {
  stop();
  desktop.hidden = true;
  mode.textContent = 'Соединение с рабочим столом прервано.';
});
fetch('/mode').then(r => r.text()).then(role => {
  if (role === 'control') enable();
}).catch(() => { mode.textContent = 'Управление недоступно'; });
