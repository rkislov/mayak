(() => {
  const el = id => document.getElementById(id);
  let entries = [], protocol = '', opening = false, previous;
  const dialog = el('native-dialog');
  const download = el('native-download');
  const notice = el('db-notice');
  const consent = el('dbeaver-consent'), proceed = el('db-notice-continue');
  let grant;

  const sshNotice = el('ssh-notice');
  const sshContinue = el('ssh-notice-continue');
  function openSSH(d,native) {
    const launch = current => native ? requestNative(current) : sshTerminal.open(current);
    if (!d.recording) return launch(d);
    el('ssh-notice-target').textContent = d.name + (native ? ' · SSH-клиент' : ' · Веб-терминал');
    el('ssh-notice-mode').textContent = d.controlled ?
      'Строгий режим. В терминале можно выбрать только разрешённые операции из списка.' :
      'Интерактивный режим. Команды определяются приблизительно по выводу терминала. Скрытый ввод не записывается.';
    if (d.chatApproval) el('ssh-notice-mode').textContent += ' Подключение откроется после одобрения аудитором в Telegram или Mattermost. Ожидание до двух минут.';
    if (d.requireObserver) el('ssh-notice-mode').textContent += ' Подключение откроется после присоединения независимого аудитора. Если он покинет эфир, сеанс завершится.';
    sshContinue.onclick = () => {
      if (!sshNotice.open) return;
      sshNotice.close();
      const current = entries.find(item => item.id === d.id && item.protocol === 'ssh' &&
        item.control && item.recording && item.ssh_version === d.ssh_version && item.controlled === d.controlled && !item.agent &&
        (native ? item.native : item.available));
      if (!current) {
        el('launch-error').textContent = 'Условия доступа изменились. Проверьте подключение и повторите попытку.';
        return;
      }
      launch(current);
    };
    sshNotice.showModal();
  }
  el('ssh-notice-back').onclick = () => sshNotice.close();
  sshNotice.onclose = () => { if (!sshNotice.open) sshContinue.onclick = null; };
  document.addEventListener('signedout',() => sshNotice.close());
  window.addEventListener('pagehide',() => sshNotice.close());

  function warnRecording(d,client) {
    if (notice.open || opening) return;
    const remote = client === 'dbeaver', native = client === 'native';
    el('dbeaver-agreement').hidden = !remote;
    consent.checked = false;
    proceed.disabled = remote;
    proceed.textContent = remote ? 'Открыть DBeaver' : 'Продолжить';
    el('db-notice-target').textContent = d.name + ' · ' + protocolName(d.protocol) + ' · ' + d.database;
    el('db-notice-message').textContent = remote ?
      'Сеанс длится до 15 минут. Маяк записывает экран DBeaver, все переданные нажатия клавиш, действия мыши, SQL и ответы базы. Запись доступна назначенным аудиторам. Ввод передаётся только при фокусе на удалённом экране. Другие окна и локальный буфер обмена не захватываются. Не вводите пароли.' :
      'Администраторы видят события подключения, запросы и решения правил доступа. ' +
      (native ? 'Журнал отражает обмен с сервером базы данных.' :
        'В SQL-редакторе также записываются действия для воспроизведения сеанса. Другие окна не захватываются.');
    proceed.onclick = () => {
      if (!notice.open || (remote && !consent.checked)) return;
      notice.close();
      const current = entries.find(item => item.id === d.id && item.protocol === d.protocol &&
        item.database === d.database && item.control === d.control &&
        (remote ? item.dbeaver === true : native ? item.native : item.available));
      if (!current) {
        el('launch-error').textContent = 'Права изменились. Проверьте список подключений.';
        return;
      }
      if (remote) dbeaverDesktop.open(current);
      else if (native) requestNative(current);
      else sqlEditor.open(current);
    };
    notice.showModal();
  }
  consent.onchange = () => { proceed.disabled = !consent.checked; };
  el('db-notice-back').onclick = () => notice.close();
  notice.onclose = () => {
    if (notice.open) return;
    consent.checked = false;
    proceed.onclick = null;
  };
  document.addEventListener('signedout',() => notice.close());
  window.addEventListener('pagehide',() => notice.close());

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
    for (const id of ['native-code','native-user','native-expires','native-copy-status','ssh-command','ssh-fingerprint',
      'db-command','db-host','db-port','db-name','db-tls']) el(id).textContent = '';
    el('db-details').querySelector('details').open = false;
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
  el('copy-db').onclick = () => copyCredential('db-command','Команда скопирована.');
  download.onclick = event => { if (!remaining()) event.preventDefault(); };
  el('account')?.addEventListener('submit',closeNative);
  document.addEventListener('signedout',closeNative);
  document.addEventListener('visibilitychange',() => {
    if (remaining() && document.hidden) reveal(false);
  });

  function clientHost({host,port,username}) {
    // The result is intended for pasting into a shell. Only simple non-option
    // arguments are valid here, even when the response comes from our own API.
    if (typeof host !== 'string' || typeof username !== 'string' ||
        !/^[a-z0-9_][a-z0-9_.-]*$/i.test(username) ||
        !Number.isInteger(port) || port < 1 || port > 65535) throw new Error();
    if (/^\[[a-f0-9:.]+\]$/i.test(host)) host = host.slice(1,-1);
    if (!/^[a-z0-9][a-z0-9.-]*$/i.test(host) && !/^[a-f0-9:][a-f0-9:.]*:[a-f0-9:.]*$/i.test(host)) throw new Error();
    return host;
  }
  function databaseClient(d,data) {
    const host = clientHost(data);
    const {port,username,database} = data;
    if (!database || database !== d.database) throw new Error();
    const pg = d.protocol === 'postgres';
    el('db-host').textContent = host;
    el('db-port').textContent = port;
    el('db-name').textContent = database;
    el('db-tls').textContent = pg ? 'verify-full' : 'VERIFY_IDENTITY';
    el('native-status').textContent = 'Для DBeaver включите проверку имени сервера и укажите доверенный CA прокси. Отключите дополнительные соединения и сохранение пароля.';
    // Keep connection strings, options and shell syntax out of the generated command.
    const safe = /^[a-z0-9_][a-z0-9_.-]*$/i.test(database);
    el('db-details').querySelector('details').hidden = !safe;
    if (!safe) return;
    el('db-cli').textContent = (pg ? 'psql' : 'mysql') + ' для macOS и Linux';
    el('db-command').textContent = pg ?
      'PGSSLMODE=verify-full PGSSLROOTCERT=./mayak-ca.pem psql -X -W -v HISTFILE=/dev/null -h ' + host +
        ' -p ' + port + ' -U ' + username + ' -d ' + database :
      'MYSQL_HISTFILE=/dev/null mysql --no-defaults --protocol=TCP -A --ssl-mode=VERIFY_IDENTITY --ssl-ca=./mayak-ca.pem --host=' +
        host + ' --port=' + port + ' --user=' + username + ' --database=' + database + ' --password';
  }
  async function requestNative(d) {
    if (dialog.open || opening) return;
    clearGrant();
    const ssh = d.protocol === 'ssh';
    const db = isDatabase(d.protocol);
    const current = grant = {id:d.id,protocol:d.protocol,control:d.control,sshVersion:d.ssh_version,controller:new AbortController()};
    el('native-title').textContent = d.name;
    el('native-protocol').textContent = db ? protocolName(d.protocol) + ' · ' + databaseAccess(d.control) : ssh ? 'SSH · OpenSSH' : 'Microsoft RDP';
    dialog.querySelector('use').setAttribute('href',protocolIcon(d.protocol));
    el('native-status').textContent = ssh || db ? 'Проверяем доступ…' : 'Проверяем доступ и готовим файл .rdp…';
    el('ssh-details').hidden = !ssh;
    el('db-details').hidden = !db;
    el('native-login').hidden = ssh;
    dialog.showModal();
    try {
      const res = await fetch('/api/desktops/' + d.id + (db ? '/db/native' : ssh ? '/ssh/native' : '/native'),{
        method:'POST', cache:'no-store', redirect:'error',
        headers:ssh ? {'X-Mayak-SSH-Policy':d.ssh_version || 'off'} : {},
        signal:AbortSignal.any([current.controller.signal,AbortSignal.timeout(30000)])
      });
      if (current !== grant || !dialog.open) return;
      if (res.status === 401) {closeNative();return signedOut();}
      if (res.status === 403 || res.status === 404) return clearGrant('Подключение недоступно. Проверьте права доступа.');
      if (res.status === 412) return clearGrant('Правила SSH изменились. Закройте окно и откройте подключение заново.');
      if (res.status === 409 || res.status === 429) return clearGrant('Все подключения заняты. Повторите попытку позднее.');
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (current !== grant || !dialog.open) return;
      current.expires = Date.parse(data.expires);
      if (!current.expires || !data.username || !data.code || (!ssh && !db && !data.file)) throw new Error();
      if (!remaining()) return;
      current.code = data.code;
      reveal(false);
      el('native-details').hidden = false;
      current.timer = setInterval(remaining,1000);
      if (ssh) {
        if (!/^SHA256:[a-z0-9+/]{43}=?$/i.test(data.fingerprint)) throw new Error();
        el('ssh-command').textContent = 'ssh -p ' + data.port + ' ' + data.username + '@' + clientHost(data);
        el('ssh-fingerprint').textContent = data.fingerprint;
        el('native-status').textContent = 'Выполните команду в терминале. Сверьте отпечаток ключа перед входом. Если он отличается, отмените подключение.';
        return;
      }
      el('native-user').textContent = data.username;
      if (db) return databaseClient(d,data);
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
      const db = isDatabase(d.protocol);
      row.querySelector('article').dataset.protocol = d.protocol;
      row.querySelector('use').setAttribute('href',protocolIcon(d.protocol));
      row.querySelector('p').textContent = protocolName(d.protocol);
      row.querySelector('h2').textContent = d.name;
      row.querySelector('span').textContent = db ? d.database + ' · ' + databaseAccess(d.control) :
        ssh ? (d.controlled ? 'Разрешённые операции' : 'Командная строка') + (d.recording ? ' · Запись' : '') :
        d.control ? 'Просмотр и управление' : 'Только просмотр';
      const open = row.querySelector('.browser-open');
      if (ssh || db) {
        open.textContent = db ? 'SQL-редактор' : 'Терминал';
        open.setAttribute('aria-label',(db ? 'Открыть SQL-редактор · ' : 'Открыть терминал · ') + d.name);
        open.setAttribute('aria-haspopup','dialog');
        open.setAttribute('aria-controls',db ? 'sql-dialog' : 'ssh-dialog');
      }
      const native = row.querySelector(db ? '.native-db' : ssh ? '.native-ssh' : '.native-rdp');
      for (const button of row.querySelectorAll('[aria-controls="native-dialog"]')) {
        if (button !== native) button.remove();
      }
      if ((db || d.protocol === 'rdp' || (ssh && d.control)) && d.native === true) {
        if (!ssh && !db) {
          open.textContent = 'В браузере';
          open.setAttribute('aria-label','Открыть в браузере · ' + d.name);
        }
        native.setAttribute('aria-label',(db ? 'Открыть в клиенте БД · ' : ssh ? 'Открыть в SSH-клиенте · ' : 'Скачать .rdp · ') + d.name);
        native.disabled = opening;
        native.onclick = () => db ? warnRecording(d,'native') : ssh ? openSSH(d,true) : requestNative(d);
      } else native.remove();
      const remote = row.querySelector('.dbeaver-open');
      if (db && d.dbeaver === true) {
        remote.disabled = opening;
        remote.setAttribute('aria-label','Открыть DBeaver · ' + d.name);
        remote.onclick = () => warnRecording(d,'dbeaver');
      } else remote.remove();
      if (d.agent) { open.textContent = 'Меню SSH · личный ключ'; open.setAttribute('aria-controls','ssh-menu'); open.setAttribute('aria-label','Вход с личным ключом · ' + d.name); }
      open.disabled = !d.available || opening || (ssh && !d.control);
      if (!d.available) open.textContent = ssh || db ? 'Недоступно' : 'Порт не настроен';
      open.onclick = async () => {
        if (opening) return;
        if (d.agent) {
          const menu = el('ssh-menu-open');
          if (menu && !menu.hidden && menu.dataset.agent === 'true') return menu.click();
          el('launch-error').textContent = 'Для входа нужен открытый ключ SSH в локальной учётной записи. Проверьте настройки меню SSH.';
          return;
        }
        if (ssh) return openSSH(d,false);
        if (db) return warnRecording(d,'web');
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
      if (grant && !list.some(d => d.id === grant.id && d.protocol === grant.protocol && d.native && d.control === grant.control && d.ssh_version === grant.sshVersion)) {
        clearGrant('Права изменились. Закройте окно и проверьте список подключений.');
      }
      sshTerminal.sync(list);
      sqlEditor.sync(list);
      dbeaverDesktop.sync(list);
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
  document.addEventListener('sshsettingssaved',refresh);
  setInterval(refresh,5000);
})();
