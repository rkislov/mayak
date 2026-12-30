(() => {
  const el = id => document.getElementById(id);
  let entries = [], protocol = '', opening = false, previous;
  const dialog = el('native-dialog');
  const download = el('native-download');
  let grant;

  function reveal(visible) {
    el('native-reveal').setAttribute('aria-pressed',String(visible));
    el('native-reveal').textContent = visible ? 'Скрыть' : 'Показать';
    el('native-code').textContent = visible ? grant.code : '••••••••';
  }
  function clearGrant(message = '') {
    if (grant) {
      grant.controller.abort();
      clearInterval(grant.timer);
      grant.code = '';
      grant = undefined;
    }
    if (download.href) URL.revokeObjectURL(download.href);
    download.removeAttribute('href');
    download.hidden = true;
    if (!dialog.isConnected) return;
    el('native-details').hidden = true;
    for (const id of ['native-code','native-user','native-expires','native-copy-status']) el(id).textContent = '';
    el('native-status').textContent = message;
  }
  function closeNative() {
    clearGrant();
    dialog.close();
  }
  function remaining() {
    if (!grant?.expires) return false;
    const seconds = Math.ceil((grant.expires - Date.now()) / 1000);
    if (seconds <= 0) {
      clearGrant('Время на вход истекло. Закройте окно и запросите новый файл .rdp.');
      return false;
    }
    el('native-expires').textContent = Math.floor(seconds/60) + ':' + String(seconds%60).padStart(2,'0');
    return true;
  }
  async function copyCredential(password) {
    if (!remaining()) return;
    const current = grant;
    const status = el('native-copy-status');
    try {
      await navigator.clipboard.writeText(password ? current.code : el('native-user').textContent);
      if (current === grant) status.textContent = password ? 'Пароль скопирован.' : 'Логин скопирован.';
    } catch {
      if (current === grant) status.textContent = 'Не удалось скопировать. Выделите текст и скопируйте вручную.';
    }
  }
  el('native-close').onclick = closeNative;
  dialog.onclose = () => { if (!dialog.open) clearGrant(); };
  el('native-reveal').onclick = () => {
    if (remaining()) reveal(el('native-reveal').getAttribute('aria-pressed') !== 'true');
  };
  el('native-copy-user').onclick = () => copyCredential(false);
  el('native-copy-code').onclick = () => copyCredential(true);
  download.onclick = event => { if (!remaining()) event.preventDefault(); };
  el('account')?.addEventListener('submit',closeNative);
  document.addEventListener('visibilitychange',() => {
    if (remaining() && document.hidden) reveal(false);
  });

  async function requestNative(d) {
    if (dialog.open || opening) return;
    clearGrant();
    const current = grant = {id:d.id,control:d.control,controller:new AbortController()};
    el('native-title').textContent = d.name;
    el('native-status').textContent = 'Проверяем доступ и готовим файл .rdp…';
    dialog.showModal();
    try {
      const res = await fetch('/api/desktops/' + d.id + '/native',{
        method:'POST', cache:'no-store', redirect:'error',
        signal:AbortSignal.any([current.controller.signal,AbortSignal.timeout(30000)])
      });
      if (current !== grant || !dialog.open) return;
      if (res.status === 401) {closeNative();return signedOut();}
      if (res.status === 403 || res.status === 404) return clearGrant('Подключение по RDP недоступно. Проверьте права на этот стол.');
      if (res.status === 409 || res.status === 429) return clearGrant('Выдача файла временно занята. Повторите попытку позднее.');
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (current !== grant || !dialog.open) return;
      current.expires = Date.parse(data.expires);
      if (!current.expires || !data.username || !data.code || !data.file) throw new Error();
      if (!remaining()) return;
      current.code = data.code;
      reveal(false);
      el('native-user').textContent = data.username;
      el('native-status').textContent = 'Откройте файл .rdp в клиенте Microsoft и войдите с временными данными «Маяка».';
      el('native-details').hidden = false;
      const bytes = Uint8Array.from(atob(data.file),c => c.charCodeAt(0));
      download.download = /^[a-z0-9_-]+\.rdp$/i.test(data.filename) ? data.filename : 'mayak.rdp';
      download.href = URL.createObjectURL(new Blob([bytes],{type:'application/x-rdp'}));
      download.hidden = false;
      current.timer = setInterval(remaining,1000);
      download.click();
    } catch {
      if (current === grant) clearGrant('Не удалось получить файл .rdp. Закройте окно и повторите попытку.');
    }
  }

  function show() {
    const query = el('find-desktop').value.trim().toLowerCase();
    const filtered = entries.filter(d => (!protocol || d.protocol === protocol) && d.name.toLowerCase().includes(query));
    el('desktops').replaceChildren();
    el('empty').hidden = !!filtered.length;
    el('filters').hidden = !entries.length;
    el('empty-title').textContent = entries.length ? 'Ничего не найдено' : 'Пока нет доступных столов';
    el('empty-text').textContent = entries.length ? 'Измените запрос или выберите другой протокол.' :
      'Здесь появятся рабочие столы, доступные вашим группам Active Directory.';
    for (const d of filtered) {
      const row = el('card').content.cloneNode(true);
      for (const art of row.querySelectorAll('[data-art]')) {
        if (art.dataset.art !== d.protocol) art.remove();
      }
      row.querySelector('use').setAttribute('href',d.protocol === 'rdp' ? '#screen' : '#box');
      row.querySelector('p').textContent = d.protocol.toUpperCase();
      row.querySelector('h2').textContent = d.name;
      row.querySelector('span').textContent = d.control ? 'Просмотр и управление' : 'Только просмотр';
      const open = row.querySelector('.browser-open');
      const native = row.querySelector('.native-rdp');
      if (d.protocol === 'rdp' && d.native === true) {
        open.textContent = 'В браузере';
        open.setAttribute('aria-label','Открыть в браузере · ' + d.name);
        native.setAttribute('aria-label','Скачать .rdp · ' + d.name);
        native.disabled = opening;
        native.onclick = () => requestNative(d);
      } else native.remove();
      open.disabled = !d.available || opening;
      if (!d.available) open.textContent = 'Порт не настроен';
      open.onclick = async () => {
        if (opening) return;
        opening = true;
        el('launch-error').textContent = '';
        for (const item of el('desktops').querySelectorAll('button')) item.disabled = true;
        open.textContent = 'Подключаемся…';
        try {
          const res = await fetch('/api/desktops/' + d.id + '/open', {method:'POST',signal:AbortSignal.timeout(48000)});
          if (res.status === 401) return signedOut();
          if (!res.ok) throw new Error(res.status === 404 ? 'Доступ к столу отозван.' : 'Подключиться не удалось. Проверьте доступность стола у администратора.');
          const data = await res.json();
          const link = new URL('/',location.origin);
          link.port = data.port;
          location.assign(link);
        } catch (e) {
          if (!el('portal')) return;
          el('launch-error').textContent = e.message;
          opening = false;
          show();
          refresh();
        }
      };
      el('desktops').append(row);
    }
  }
  async function refresh() {
    if (!el('portal') || opening) return;
    try {
      const res = await fetch('/api/desktops',{signal:AbortSignal.timeout(5000)});
      if (res.status === 401) {closeNative();return signedOut();}
      if (!res.ok) throw new Error();
      const list = await res.json();
      if (opening || !el('portal')) return;
      if (grant && !list.some(d => d.id === grant.id && d.native && d.control === grant.control)) {
        clearGrant('Права на этот стол изменились. Закройте окно и проверьте список подключений.');
      }
      el('summary').textContent = 'Доступно по группам Active Directory · ' + list.length;
      const key = JSON.stringify(list);
      if (previous !== key) {
        previous = key;
        entries = list;
        show();
      }
    } catch {
      if (!el('portal')) return;
      if (grant) clearGrant('Не удалось подтвердить доступ. Закройте окно и повторите попытку.');
      previous = undefined;
      entries = [];
      show();
      el('summary').textContent = 'Не удалось проверить доступ. Повторяем запрос…';
    }
  }
  el('find-desktop').oninput = show;
  for (const item of document.querySelectorAll('[data-filter]')) item.onclick = () => {
    protocol = item.dataset.filter;
    for (const sibling of item.parentElement.children) sibling.setAttribute('aria-pressed',String(item === sibling));
    show();
  };
  window.addEventListener('pageshow',() => {
    opening = false;
    previous = undefined;
    refresh();
  });
  window.addEventListener('pagehide',() => {
    closeNative();
    el('desktops')?.replaceChildren();
  });
  setInterval(refresh,5000);
})();
