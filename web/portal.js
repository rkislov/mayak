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
    for (const id of ['native-code','native-user','native-expires','native-copy-status','ssh-command','ssh-fingerprint']) el(id).textContent = '';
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
      clearGrant('Время на вход истекло. Закройте окно и запросите новые данные.');
      return false;
    }
    el('native-expires').textContent = Math.floor(seconds/60) + ':' + String(seconds%60).padStart(2,'0');
    return true;
  }
  async function copyCredential(field,message) {
    if (!remaining()) return;
    const current = grant;
    const status = el('native-copy-status');
    try {
      await navigator.clipboard.writeText(field === 'native-code' ? current.code : el(field).textContent);
      if (current === grant) status.textContent = message;
    } catch {
      if (current === grant) status.textContent = 'Не удалось скопировать. Выделите текст и скопируйте вручную.';
    }
  }
  el('native-close').onclick = closeNative;
  dialog.onclose = () => { if (!dialog.open) clearGrant(); };
  el('native-reveal').onclick = () => {
    if (remaining()) reveal(el('native-reveal').getAttribute('aria-pressed') !== 'true');
  };
  el('native-copy-user').onclick = () => copyCredential('native-user','Логин скопирован.');
  el('native-copy-code').onclick = () => copyCredential('native-code','Пароль скопирован.');
  el('copy-ssh').onclick = () => copyCredential('ssh-command','Команда скопирована.');
  download.onclick = event => { if (!remaining()) event.preventDefault(); };
  el('account')?.addEventListener('submit',closeNative);
  document.addEventListener('signedout',closeNative);
  document.addEventListener('visibilitychange',() => {
    if (remaining() && document.hidden) reveal(false);
  });

  function sshCommand({host,port,username,fingerprint}) {
    // The result is intended for pasting into a shell. Only simple non-option
    // arguments are valid here, even when the response comes from our own API.
    if (typeof host !== 'string' || typeof username !== 'string' ||
        !/^[a-z0-9_][a-z0-9_.-]*$/i.test(username) ||
        !Number.isInteger(port) || port < 1 || port > 65535 ||
        !/^SHA256:[a-z0-9+/]{43}=?$/i.test(fingerprint)) throw new Error();
    if (/^\[[a-f0-9:.]+\]$/i.test(host)) host = host.slice(1,-1);
    if (!/^[a-z0-9][a-z0-9.-]*$/i.test(host) && !/^[a-f0-9:][a-f0-9:.]*:[a-f0-9:.]*$/i.test(host)) throw new Error();
    return 'ssh -p ' + port + ' ' + username + '@' + host;
  }
  async function requestNative(d) {
    if (dialog.open || opening) return;
    clearGrant();
    const ssh = d.protocol === 'ssh';
    const current = grant = {id:d.id,protocol:d.protocol,control:d.control,controller:new AbortController()};
    el('native-title').textContent = d.name;
    el('native-protocol').textContent = ssh ? 'SSH · OpenSSH' : 'Microsoft RDP';
    dialog.querySelector('use').setAttribute('href',ssh ? '#terminal' : '#screen');
    el('native-status').textContent = ssh ? 'Проверяем доступ по SSH…' : 'Проверяем доступ и готовим файл .rdp…';
    el('ssh-details').hidden = !ssh;
    el('native-login').hidden = ssh;
    dialog.showModal();
    try {
      const res = await fetch('/api/desktops/' + d.id + (ssh ? '/ssh/native' : '/native'),{
        method:'POST', cache:'no-store', redirect:'error',
        signal:AbortSignal.any([current.controller.signal,AbortSignal.timeout(30000)])
      });
      if (current !== grant || !dialog.open) return;
      if (res.status === 401) {closeNative();return signedOut();}
      if (res.status === 403 || res.status === 404) return clearGrant('Подключение недоступно. Проверьте права доступа.');
      if (res.status === 409 || res.status === 429) return clearGrant('Все подключения заняты. Повторите попытку позднее.');
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (current !== grant || !dialog.open) return;
      current.expires = Date.parse(data.expires);
      if (!current.expires || !data.username || !data.code || (!ssh && !data.file)) throw new Error();
      if (!remaining()) return;
      current.code = data.code;
      reveal(false);
      el('native-details').hidden = false;
      current.timer = setInterval(remaining,1000);
      if (ssh) {
        el('ssh-command').textContent = sshCommand(data);
        el('ssh-fingerprint').textContent = data.fingerprint;
        el('native-status').textContent = 'Выполните команду в терминале. Сверьте отпечаток ключа перед входом. Если он отличается, отмените подключение.';
        return;
      }
      el('native-user').textContent = data.username;
      el('native-status').textContent = 'Откройте файл .rdp в клиенте Microsoft и войдите с временными данными «Маяка».';
      const bytes = Uint8Array.from(atob(data.file),c => c.charCodeAt(0));
      download.download = /^[a-z0-9_-]+\.rdp$/i.test(data.filename) ? data.filename : 'mayak.rdp';
      download.href = URL.createObjectURL(new Blob([bytes],{type:'application/x-rdp'}));
      download.hidden = false;
      download.click();
    } catch {
      if (current === grant) clearGrant('Не удалось получить данные для входа. Закройте окно и повторите попытку.');
    }
  }

  function show() {
    const query = el('find-desktop').value.trim().toLowerCase();
    const protocols = new Set(entries.map(d => d.protocol));
    if (protocols.size < 2 || !protocols.has(protocol)) protocol = '';
    el('protocols').hidden = protocols.size < 2;
    for (const item of el('protocols').children) {
      const value = item.dataset.filter;
      item.hidden = !!value && !protocols.has(value);
      item.setAttribute('aria-pressed',String(protocol === value));
    }
    const filtered = entries.filter(d => (!protocol || d.protocol === protocol) && d.name.toLowerCase().includes(query));
    el('desktops').replaceChildren();
    el('empty').hidden = !!filtered.length;
    el('filters').hidden = entries.length < 2 && !query;
    el('empty-title').textContent = entries.length ? 'Ничего не найдено' : 'Пока нет доступных подключений';
    el('empty-text').textContent = entries.length ? 'Измените запрос или выберите другой протокол.' :
      'Здесь появятся подключения, к которым администратор предоставит вам доступ.';
    for (const d of filtered) {
      const row = el('card').content.cloneNode(true);
      for (const art of row.querySelectorAll('[data-art]')) {
        if (art.dataset.art !== d.protocol) art.remove();
      }
      const ssh = d.protocol === 'ssh';
      row.querySelector('use').setAttribute('href',ssh ? '#terminal' : d.protocol === 'rdp' ? '#screen' : '#box');
      row.querySelector('p').textContent = d.protocol.toUpperCase();
      row.querySelector('h2').textContent = d.name;
      row.querySelector('span').textContent = ssh ? 'Командная строка' : d.control ? 'Просмотр и управление' : 'Только просмотр';
      const open = row.querySelector('.browser-open');
      if (ssh) {
        open.textContent = 'Терминал';
        open.setAttribute('aria-label','Открыть терминал · ' + d.name);
        open.setAttribute('aria-haspopup','dialog');
        open.setAttribute('aria-controls','ssh-dialog');
      }
      row.querySelector(ssh ? '.native-rdp' : '.native-ssh').remove();
      const native = row.querySelector(ssh ? '.native-ssh' : '.native-rdp');
      if ((d.protocol === 'rdp' || (ssh && d.control)) && d.native === true) {
        if (!ssh) {
          open.textContent = 'В браузере';
          open.setAttribute('aria-label','Открыть в браузере · ' + d.name);
        }
        native.setAttribute('aria-label',(ssh ? 'Открыть в SSH-клиенте · ' : 'Скачать .rdp · ') + d.name);
        native.disabled = opening;
        native.onclick = () => requestNative(d);
      } else native.remove();
      open.disabled = !d.available || opening || (ssh && !d.control);
      if (!d.available) open.textContent = ssh ? 'Недоступно' : 'Порт не настроен';
      open.onclick = async () => {
        if (opening) return;
        if (ssh) return sshTerminal.open(d);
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
      if (grant && !list.some(d => d.id === grant.id && d.protocol === grant.protocol && d.native && d.control === grant.control)) {
        clearGrant('Права изменились. Закройте окно и проверьте список подключений.');
      }
      sshTerminal.sync(list);
      el('summary').textContent = 'Доступно подключений · ' + list.length;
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
