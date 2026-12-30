const dbeaverDesktop = (() => {
  const el = id => document.getElementById(id);
  const dialog = el('dbeaver-dialog'), view = el('dbeaver-view'), expand = el('dbeaver-expand');
  const screen = el('dbeaver-screen'), ctx = screen.getContext('2d');
  const hint = el('dbeaver-hint'), status = el('dbeaver-status');
  const idle = 'Нажмите на экран для управления · Раскладка US';
  const codes = /^(Key[A-Z]|Digit[0-9]|F([1-9]|1[0-2])|Backquote|Minus|Equal|Backspace|Tab|Bracket(Left|Right)|Enter|(Control|Shift|Alt)(Left|Right)|Semicolon|Quote|Backslash|Comma|Period|Slash|Space|CapsLock|Escape|Home|End|Insert|Delete|Page(Up|Down)|Arrow(Left|Right|Up|Down)|Numpad([0-9]|Enter|Subtract|Add|Divide|Multiply|Decimal)|NumLock)$/;
  let session;

  function setExpanded(on) {
    dialog.classList.toggle('expanded',on);
    expand.setAttribute('aria-pressed',String(on));
    expand.title = on ? 'Свернуть' : 'На весь экран';
    expand.setAttribute('aria-label',expand.title);
  }
  expand.onclick = async () => {
    if (document.fullscreenElement === view) return document.exitFullscreen().catch(() => {});
    if (dialog.classList.contains('expanded')) return setExpanded(false);
    // A dialog cannot enter native fullscreen itself. Its child keeps the
    // recording indicator and stop control visible alongside the desktop.
    try { await view.requestFullscreen(); }
    catch { if (dialog.open) setExpanded(true); }
  };
  document.addEventListener('fullscreenchange',() => {
    if (document.fullscreenElement === view && !dialog.open) document.exitFullscreen().catch(() => {});
    setExpanded(document.fullscreenElement === view);
  });

  function send(s,message) {
    if (!s || s !== session || s.done || s.socket?.readyState !== WebSocket.OPEN) return;
    if (s.socket.bufferedAmount > 65536) return finish(s,'Сеть перегружена. Сеанс остановлен.');
    s.socket.send(JSON.stringify(message));
  }
  function finish(s,message) {
    if (!s || s !== session || s.done) return;
    s.done = true;
    clearTimeout(s.timer);
    cancelAnimationFrame(s.animation);
    s.frame = s.motion = null;
    screen.blur();
    screen.hidden = true;
    ctx.clearRect(0,0,screen.width,screen.height);
    if (s.socket?.readyState === WebSocket.OPEN) s.socket.send('{"type":"close"}');
    s.socket?.close(1000);
    el('dbeaver-close').textContent = 'Закрыть';
    el('dbeaver-progress').hidden = false;
    el('dbeaver-record').hidden = true;
    hint.textContent = '';
    status.textContent = message;
  }
  function close() {
    if (!session) return;
    finish(session,'');
    session = undefined;
    if (document.fullscreenElement === view) document.exitFullscreen().catch(() => {});
    dialog.close();
    setExpanded(false);
    status.textContent = el('dbeaver-title').textContent = el('dbeaver-context').textContent = '';
  }
  function sync(list) {
    const d = session?.desktop;
    if (d && !list.some(item => item.id === d.id && item.protocol === d.protocol &&
        item.control === d.control && item.database === d.database && item.dbeaver === true)) close();
  }

  // Decode one full frame at a time. A slow decoder may skip intermediate
  // pictures but must never show an old session after a reconnect or logout.
  async function paint(s,blob) {
    if (s.painting) {
      s.frame = blob;
      return;
    }
    s.painting = true;
    try {
      while (blob && !s.done) {
        const image = await createImageBitmap(blob);
        try {
          if (s.done) return;
          if (image.width !== screen.width || image.height !== screen.height) throw new Error();
          ctx.drawImage(image,0,0);
        } finally { image.close(); }
        if (!s.ready) {
          s.ready = true;
          clearTimeout(s.timer);
          el('dbeaver-progress').hidden = true;
          screen.hidden = false;
          hint.textContent = idle;
        }
        blob = s.frame;
        s.frame = null;
      }
    } catch { finish(s,'Не удалось показать удалённый экран. Откройте сеанс заново.'); }
    finally { s.painting = false; }
  }
  function receive(s,data) {
    if (s.done) return;
    if (data instanceof Blob) return paint(s,data);
    let response;
    try { response = JSON.parse(data); } catch { /* Invalid messages end this session. */ }
    if (typeof response?.message === 'string') {
      if (response.type === 'error') return finish(s,response.message);
      if (response.type === 'status') {
        if (!s.ready) status.textContent = response.message;
        return;
      }
    }
    finish(s,'Не удалось обработать ответ сервера.');
  }
  function open(d) {
    if (session || !isDatabase(d.protocol) || d.dbeaver !== true) return;
    const s = session = {desktop:d};
    el('dbeaver-title').textContent = 'DBeaver · ' + d.name;
    el('dbeaver-context').textContent = protocolName(d.protocol) + ' · ' + d.database + ' · ' + databaseAccess(d.control);
    el('dbeaver-close').textContent = 'Завершить';
    el('dbeaver-record').hidden = false;
    status.textContent = 'Запускаем удалённый рабочий стол…';
    hint.textContent = 'Запись экрана и ввода · Не вводите пароли';
    dialog.showModal();
    try {
      const url = new URL('/api/desktops/' + encodeURIComponent(d.id) + '/db/dbeaver',location.origin);
      url.protocol = 'wss:';
      const socket = s.socket = new WebSocket(url);
      socket.binaryType = 'blob';
      socket.onopen = () => send(s,{type:'start',consent:true});
      socket.onmessage = event => receive(s,event.data);
      socket.onclose = () => finish(s,'Соединение с удалённым рабочим столом закрыто.');
      socket.onerror = () => finish(s,'Не удалось подключиться к DBeaver. Проверьте доступ и повторите попытку.');
      s.timer = setTimeout(() => finish(s,'Время запуска истекло. Попробуйте ещё раз.'),120000);
    } catch { finish(s,'Не удалось начать сеанс DBeaver.'); }
  }

  // Only the focused canvas accepts physical keys and pointer input. Never
  // listen for keyboard, paste, composition or text events on the page.
  function focused() {
    return session?.ready && !session.done && dialog.open && document.activeElement === screen &&
      !document.hidden && document.hasFocus();
  }
  function release() {
    screen.blur();
  }
  screen.onfocus = () => { hint.textContent = 'Управление · Shift + Esc для выхода из области ввода'; };
  screen.onblur = () => {
    const s = session;
    if (!s?.ready || s.done) return;
    cancelAnimationFrame(s.animation);
    s.motion = null;
    s.drag = false;
    hint.textContent = idle;
    send(s,{type:'reset'});
  };
  for (const name of ['keydown','keyup']) {
    screen.addEventListener(name,e => {
      if (!focused() || !e.isTrusted || e.metaKey || !codes.test(e.code)) return;
      e.preventDefault();
      if (e.shiftKey && e.code === 'Escape') return release();
      send(session,{type:name === 'keydown' ? 'keyDown' : 'keyUp',code:e.code});
    });
  }
  function point(e) {
    const r = screen.getBoundingClientRect();
    const x = Math.floor((e.clientX-r.left)*screen.width/r.width);
    const y = Math.floor((e.clientY-r.top)*screen.height/r.height);
    if (x >= 0 && y >= 0 && x < screen.width && y < screen.height) return {x,y};
  }
  function pointer(e,type) {
    if (!e.isTrusted || !e.isPrimary || e.button > 2) return;
    const p = point(e);
    if (!p) {
      if (session?.drag) release();
      return;
    }
    if (type === 'down') {
      e.preventDefault();
      screen.focus({preventScroll:true});
    }
    if (!focused()) return;
    const s = session;
    if (type === 'move') {
      if (!s.motion) s.animation = requestAnimationFrame(() => {
        if (s === session && s.motion && focused()) send(s,s.motion);
        s.motion = null;
      });
      s.motion = {type,...p};
    } else {
      cancelAnimationFrame(s.animation);
      s.motion = null;
      s.drag = type === 'down';
      send(s,{type,...p,button:e.button+1});
    }
  }
  screen.onpointermove = e => pointer(e,'move');
  screen.onpointerdown = e => pointer(e,'down');
  screen.onpointerup = e => pointer(e,'up');
  screen.onpointerleave = () => { if (session?.drag) release(); };
  screen.onpointercancel = release;
  screen.oncontextmenu = e => e.preventDefault();
  screen.addEventListener('wheel',e => {
    if (!e.isTrusted || !focused() || !e.deltaY) return;
    const p = point(e);
    if (!p) return;
    e.preventDefault();
    const scale = e.deltaMode === 0 ? 100 : 1;
    const delta = Math.sign(e.deltaY)*Math.min(5,Math.ceil(Math.abs(e.deltaY)/scale));
    send(session,{type:'wheel',...p,delta});
  },{passive:false});

  dialog.oncancel = e => {
    e.preventDefault();
    if (focused()) release();
    else if (session?.done) close();
  };
  dialog.onclose = () => { if (!dialog.open) close(); };
  el('dbeaver-close').onclick = close;
  window.addEventListener('blur',release);
  document.addEventListener('visibilitychange',() => { if (document.hidden) release(); });
  el('account')?.addEventListener('submit',close);
  document.addEventListener('signedout',close);
  window.addEventListener('pagehide',close);
  return {open,sync};
})();
