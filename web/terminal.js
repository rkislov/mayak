const sshTerminal = (() => {
  const el = id => document.getElementById(id);
  const dialog = el('ssh-dialog'), screen = el('ssh-screen'), pasteDialog = el('ssh-paste-confirm');
  const encoder = new TextEncoder();
  const keys = {esc:'\x1b',tab:'\t',interrupt:'\x03',up:'\x1b[A',down:'\x1b[B'};
  const buttons = dialog.querySelectorAll('[data-key]');
  let session, pendingPaste = '';

  function status(message) {
    el('ssh-status').textContent = message;
  }
  function finish(s,message) {
    if (session !== s || s.done) return;
    s.done = true;
    s.ready = false;
    s.controller.abort();
    clearTimeout(s.timer);
    s.observer?.disconnect();
    s.socket?.close(1000);
    if (s.term) s.term.options.disableStdin = true;
    pendingPaste = '';
    pasteDialog.close();
    for (const button of buttons) button.disabled = true;
    el('ssh-close').textContent = 'Закрыть';
    el('ssh-record').hidden = true;
    status(message);
  }
  function close() {
    if (!session) return;
    finish(session,'');
    session.term?.dispose();
    session = undefined;
    screen.replaceChildren();
    dialog.close();
  }
  function sync(list) {
    if (session && !list.some(d => d.id === session.id && d.protocol === 'ssh' && d.control && d.available)) close();
  }
  function send(bytes) {
    const s = session;
    if (!s?.ready || s.socket.readyState !== WebSocket.OPEN) return;
    if (s.socket.bufferedAmount + bytes.length > 1024 * 1024) return finish(s,'Ввод остановлен. Сеть перегружена.');
    for (let i = 0; i < bytes.length; i += 32768) s.socket.send(bytes.subarray(i,i+32768));
  }
  function resize(s) {
    if (s.done) return;
    const size = s.fit.proposeDimensions();
    if (!size) return;
    const cols = Math.min(1000,size.cols), rows = Math.min(1000,size.rows);
    if (!Number.isInteger(cols) || !Number.isInteger(rows) || cols < 1 || rows < 1) return;
    if (s.term.cols !== cols || s.term.rows !== rows) s.term.resize(cols,rows);
    el('ssh-size').textContent = cols + ' × ' + rows;
    if (s.ready && (s.cols !== cols || s.rows !== rows) && s.socket.readyState === WebSocket.OPEN) {
      s.socket.send(JSON.stringify({cols,rows}));
      s.cols = cols;
      s.rows = rows;
    }
  }
  function setup(s,{Terminal,FitAddon}) {
    const style = getComputedStyle(screen);
    const color = key => style.getPropertyValue(key).trim();
    const term = s.term = new Terminal({
      fontFamily:'Menlo, Consolas, monospace',fontSize:14,cursorBlink:true,scrollback:2000,
      theme:{background:color('--shell'),foreground:'#ecf2f5',cursor:color('--glow'),selectionBackground:color('--ridge')},
      disableStdin:true,logLevel:'off',linkHandler:{activate(){}}
    });
    // The remote shell cannot control the title, create links or read/write
    // the local clipboard. Also reject window manipulation and size reports.
    for (const id of [0,1,2,8,52]) term.parser.registerOscHandler(id,() => true);
    term.parser.registerCsiHandler({final:'t'},() => true);
    term.loadAddon(s.fit = new FitAddon());
    term.open(screen);
    term.onData(data => { if (session === s) send(encoder.encode(data)); });
    term.onBinary(data => { if (session === s) send(Uint8Array.from(data,c => c.charCodeAt(0))); });
    term.attachCustomKeyEventHandler(event => {
      if (event.shiftKey && event.key === 'Escape') {
        event.preventDefault();
        if (event.type === 'keydown') close();
        return false;
      }
      return true;
    });
    resize(s);
    s.observer = new ResizeObserver(() => resize(s));
    s.observer.observe(screen);
  }
  function receive(s,data) {
    if (s.done) return;
    if (data instanceof ArrayBuffer && s.ready) {
      s.queued += data.byteLength;
      if (s.queued > 4 * 1024 * 1024) return finish(s,'Вывод слишком быстрый. Откройте сеанс заново.');
      s.term.write(new Uint8Array(data),() => { s.queued -= data.byteLength; });
      return;
    }
    let event;
    try { event = JSON.parse(data); } catch { /* Invalid messages end this session. */ }
    if (event?.type === 'ready' && !s.ready) {
      clearTimeout(s.timer);
      s.ready = true;
      s.term.options.disableStdin = false;
      resize(s);
      for (const button of buttons) button.disabled = false;
      status('SSH · Подключено');
      s.term.focus();
    } else if (event?.type === 'exit' && Number.isInteger(event.status)) {
      finish(s,'Сеанс завершён · Код ' + event.status);
    } else if (event?.type === 'error' && typeof event.message === 'string') {
      finish(s,event.message);
    } else finish(s,'Не удалось обработать ответ SSH-прокси.');
  }
  function connect(s,path,token) {
    const url = new URL(path,location.origin);
    url.protocol = 'wss:';
    const socket = s.socket = new WebSocket(url);
    socket.binaryType = 'arraybuffer';
    socket.onopen = () => {
      if (s.done) return;
      s.cols = s.term.cols;
      s.rows = s.term.rows;
      socket.send(JSON.stringify({token,cols:s.cols,rows:s.rows}));
      socket.onopen = null;
    };
    socket.onmessage = event => receive(s,event.data);
    socket.onclose = () => finish(s,'Соединение с SSH-прокси закрыто.');
    socket.onerror = () => finish(s,'Связь с SSH-прокси прервалась.');
  }
  async function open(d) {
    if (session || !d.control || !d.available) return;
    const s = session = {id:d.id,controller:new AbortController(),queued:0};
    el('ssh-title').textContent = d.name;
    el('ssh-size').textContent = '';
    el('ssh-record').hidden = !d.recording;
    el('ssh-close').textContent = 'Завершить';
    for (const button of buttons) button.disabled = true;
    status(d.chatApproval ? 'SSH · Ждём решения в мессенджере до двух минут…' : d.requireObserver ? 'SSH · Ожидаем аудитора до двух минут…' : 'SSH · Подключаемся…');
    expand(false);
    dialog.showModal();
    const path = '/api/desktops/' + encodeURIComponent(d.id) + '/ssh';
    s.timer = setTimeout(() => finish(s,'Истекло время подключения. Попробуйте ещё раз.'),(d.requireObserver || d.chatApproval) ? 150000 : 45000);
    try {
      const library = await import('/xterm.min.js');
      if (s.done) return;
      setup(s,library);
      const response = await fetch(path,{method:'POST',cache:'no-store',redirect:'error',signal:s.controller.signal,
        headers:{'X-Mayak-SSH-Policy':d.ssh_version || 'off'}});
      if (s.done) return;
      if (response.status === 401) return signedOut();
      if ([403,404].includes(response.status)) return finish(s,'Доступ к терминалу закрыт.');
      if (response.status === 412) return finish(s,'Правила SSH изменились. Откройте подключение заново.');
      if ([409,429].includes(response.status)) return finish(s,'Нет свободных сеансов. Повторите попытку позднее.');
      if (!response.ok) throw new Error();
      const {token} = await response.json();
      if (s.done) return;
      if (typeof token !== 'string' || !token) throw new Error();
      connect(s,path,token);
    } catch {
      finish(s,'Не удалось открыть терминал. Закройте окно и повторите попытку.');
    }
  }

  // Capture before xterm handles paste on its helper textarea or viewport.
  screen.addEventListener('paste',event => {
    event.preventDefault();
    event.stopImmediatePropagation();
    if (!session?.ready || pasteDialog.open) return;
    const text = event.clipboardData?.getData('text/plain');
    if (!text) return;
    if (encoder.encode(text).length > 256 * 1024 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text)) {
      return status('Вставка отменена. Допустим текст до 256 КиБ без управляющих символов.');
    }
    status('SSH · Подключено');
    if (!/[\r\n\u2028\u2029]/.test(text)) return session.term.paste(text);
    pendingPaste = text;
    pasteDialog.showModal();
  },true);
  screen.addEventListener('beforeinput',event => {
    if (event.inputType === 'insertFromPaste' || event.inputType === 'insertFromDrop') event.preventDefault();
  },true);
  screen.addEventListener('drop',event => event.preventDefault(),true);
  el('paste-allow').onclick = () => {
    if (session?.ready && pendingPaste) session.term.paste(pendingPaste);
    pendingPaste = '';
    pasteDialog.close();
  };
  el('paste-cancel').onclick = () => pasteDialog.close();
  pasteDialog.onclose = () => {
    pendingPaste = '';
    if (session?.ready) session.term.focus();
  };
  for (const button of buttons) button.onclick = () => {
    if (!session?.ready) return;
    send(encoder.encode(keys[button.dataset.key]));
    session.term.focus();
  };
  function expand(on) {
    dialog.classList.toggle('expanded',on);
    el('ssh-expand').setAttribute('aria-pressed',String(on));
    el('ssh-expand').setAttribute('aria-label',on ? 'Свернуть терминал' : 'Развернуть терминал');
  }
  el('ssh-expand').onclick = () => {
    expand(!dialog.classList.contains('expanded'));
    if (session?.ready) session.term.focus();
  };
  el('ssh-close').onclick = close;
  // Escape belongs to interactive programs like vi. Shift+Escape closes the session.
  dialog.oncancel = event => { if (session && !session.done) event.preventDefault(); };
  dialog.onclose = () => { if (!dialog.open) close(); };
  el('account')?.addEventListener('submit',close);
  document.addEventListener('signedout',close);
  window.addEventListener('pagehide',close);
  return {open,sync};
})();
