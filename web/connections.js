(() => {
  const el = id => document.getElementById(id);
  const value = id => el(id).value.trim();
  const usesViewer = protocol => protocol === 'rdp' || protocol === 'spice';
  const split = target => [target.slice(0,target.lastIndexOf(':')).replace(/^\[|\]$/g,''),target.slice(target.lastIndexOf(':')+1)];
  let data, original, busy = false;
  function notice(message) {
    el('notice').hidden = !message;
    el('notice').textContent = message;
  }
  async function request(edit) {
    const res = await fetch('/api/connections',{
      method:edit ? 'PUT' : 'GET',headers:{'Content-Type':'application/json'},
      body:edit && JSON.stringify({...edit,revision:data.revision}),signal:AbortSignal.timeout(30000)
    });
    if (res.status === 401) {
      signedOut();
      throw new Error();
    }
    if (!res.ok) throw new Error((await res.text()).trim() || 'Не удалось сохранить подключение');
    return res.json();
  }
  function show(next) {
    data = next;
    el('capacity').textContent = 'Подключений ' + Object.keys(data.entries).length +
      (data.local ? '' : ' · Свободных портов RDP и SPICE ' + data.free);
    el('add').disabled = !data.destinations?.some(d => data.free || !usesViewer(d.protocol));
    el('list').replaceChildren();
    if (!data.destinations?.length) return notice(data.local ? 'В конфигурации сервера нет разрешённых терминалов и баз данных.' :
      'Для добавления подключений задайте раздел publisher в конфигурации сервера.');
    if (!Object.keys(data.entries).length) return notice('Добавьте первое подключение и настройте права доступа.');
    for (const [key,d] of Object.entries(data.entries)) {
      const row = el('connection-card').content.cloneNode(true);
      row.querySelector('use').setAttribute('href',protocolIcon(d.protocol));
      row.querySelector('h2').textContent = d.name;
      row.querySelector('p').textContent = [protocolName(d.protocol),d.target,d.database,d.domain,d.user].filter(Boolean).join(' · ');
      const mode = d.protocol === 'ssh' ? (d.auth === 'agent' ? 'Личный ключ' : d.auth === 'key' ? 'Закрытый ключ' : 'Пароль') :
        d.auth ? (d.auth === 'kerberos' ? 'Только Kerberos' : 'NLA · Negotiate') :
        ({auto:'Мышь автоматически',absolute:'Абсолютная мышь',relative:'Относительная мышь'})[d.mouse];
      row.querySelector('small').textContent = isDatabase(d.protocol) ? databaseAccess(d.control) + ' · TLS' :
        [d.protocol === 'ssh' ? 'Терминал' : d.control ? 'Можно назначить управление' : 'Только просмотр',mode].join(' · ');
      const link = row.querySelector('a');
      if (data.local && !usesViewer(d.protocol)) {
        link.href = '/users';
        link.textContent = 'Права пользователей';
      } else if (data.local) link.remove();
      else link.href = '/directory#' + encodeURIComponent(key);
      row.querySelector('.edit').onclick = () => editor(key);
      row.querySelector('.remove').onclick = () => {
        original = key;
        el('remove-title').textContent = 'Удалить «' + d.name + '»?';
        el('remove-dialog').showModal();
      };
      el('list').append(row);
    }
  }
  function spec() {
    const host = value('host').replace(/^\[|\]$/g,'');
    const target = (host.includes(':') ? '['+host+']' : host) + ':' + value('port');
    const d = {protocol:value('protocol'),name:value('name'),target,control:el('control').checked};
    if (isDatabase(d.protocol)) {
      d.user = value('user');
      d.database = value('database');
    } else if (d.protocol === 'rdp') {
      d.user = value('user');
      d.domain = value('domain-name');
      d.auth = value('auth');
    } else if (d.protocol === 'ssh') {
      d.user = value('user');
      d.auth = value('ssh-auth');
      d.control = true;
    } else d.mouse = d.control ? value('mouse') : 'auto';
    return d;
  }
  function update() {
    const d = spec();
    const old = data.entries[original];
    const changed = old && ['target','protocol','user','domain','auth','database'].some(k => (old[k] || '') !== (d[k] || ''));
    const rdp = d.protocol === 'rdp';
    const ssh = d.protocol === 'ssh';
    const db = isDatabase(d.protocol);
    const agent = ssh && d.auth === 'agent';
    const key = ssh && d.auth === 'key';
    el('identity-fields').hidden = d.protocol === 'spice';
    el('user-label').textContent = db ? 'Роль в СУБД' : ssh ? 'Пользователь SSH' : 'Пользователь RDP';
    el('db-target-field').hidden = el('db-name-field').hidden = el('db-access').hidden = !db;
    el('db-destination').required = db;
    el('destinations').hidden = db;
    for (const id of ['user','host','port']) el(id).readOnly = db;
    el('control-label').textContent = db ? 'Разрешить запись в базе данных' : 'Разрешить назначение управления';
    el('control').disabled = db && !data.destinations[value('db-destination')]?.control;
    el('db-access').textContent = 'Сертификат сервера и роль заданы в конфигурации. ' +
      (d.control ? 'Для записи нужно начать транзакцию и подтвердить изменения.' :
        el('control').disabled ? 'Для этой роли разрешено только чтение.' : 'Сейчас доступно только чтение.');
    el('ssh-fields').hidden = !ssh;
    el('domain-field').hidden = !rdp;
    el('rdp-fields').hidden = !rdp;
    el('user').required = rdp || ssh;
    el('domain-name').required = rdp && d.auth === 'kerberos';
    el('mouse-field').hidden = d.protocol !== 'spice' || !d.control;
    el('control-field').hidden = ssh;
    el('ssh-access').hidden = !ssh;
    el('secret-field').hidden = key || agent;
    el('key-field').hidden = !key;
    el('secret-label').textContent = db ? 'Пароль роли в СУБД' : ssh ? 'Пароль SSH' : rdp ? 'Пароль RDP' : 'Билет SPICE';
    el('secret').required = !agent && !key && (!old || changed);
    el('ssh-key').required = key && (!old || changed);
    el('secret').placeholder = el('ssh-key').placeholder = !old || changed ? 'Обязательно' : 'Пусто — оставить прежний';
    const rights = data.local ? 'Права пользователей' : 'Права групп';
    el('hint').textContent = agent ? 'Только через меню SSH с ключом локальной учётной записи и ssh -A. Пароль и закрытый ключ не требуются.' : !old ? 'Новое подключение закрыто для всех. После сохранения выберите «' + rights + '».' :
      !usesViewer(old.protocol) ? (changed ? 'Введите новый секрет. Прежние права будут сняты. ' : '') +
        (db && old.control && !d.control && !data.local ? 'У групп AD останется только чтение. ' : '') +
        'При смене секрета или любых параметров, кроме названия, нужно заново назначить локальный доступ.' :
      changed ? 'Цель или параметры входа изменились. Введите новый секрет. При сохранении прежние права групп будут сняты.' :
      old.control && !d.control ? 'Управление будет заменено просмотром у всех назначенных групп.' :
      'При смене параметров подключения или секрета текущий сеанс завершится. Переименование сохранит сеанс.';
  }
  function chooseDatabase() {
    const target = data.destinations[value('db-destination')];
    [el('host').value,el('port').value] = target ? split(target.target) : ['',''];
    el('database').value = target?.database || '';
    el('user').value = target?.user || '';
    el('control').checked = false;
  }
  function options(old) {
    const list = data.destinations.filter(d => d.protocol === value('protocol'));
    if (isDatabase(value('protocol'))) {
      const select = el('db-destination');
      select.replaceChildren(new Option('Выберите сервер, базу и роль',''));
      for (const target of list) {
        const label = [target.target,target.database,target.user,databaseAccess(target.control)].join(' · ');
        select.add(new Option(label,data.destinations.indexOf(target)));
      }
      const selected = old ? list.find(t => ['target','database','user'].every(k => t[k] === old[k])) :
        list.length === 1 ? list[0] : null;
      if (selected) select.value = String(data.destinations.indexOf(selected));
      chooseDatabase();
      return;
    }
    el('destinations').textContent = list.length ? 'Разрешены ' + list.map(d => d.target + (d.control ? '' : ' (просмотр)')).join(', ') : 'Нет разрешённых целей этого протокола';
    el('hosts').replaceChildren(...list.filter(d=>!d.target.startsWith('*')).map(d=>new Option(split(d.target)[0])));
    el('port').value = list.length === 1 ? split(list[0].target)[1] : {rdp:3389,spice:5901,ssh:22}[value('protocol')];
    el('host').value = list.length === 1 && !list[0].target.startsWith('*') ? split(list[0].target)[0] : '';
  }
  function editor(key) {
    original = key;
    const d = data.entries[key];
    el('form').reset();
    el('heading').textContent = d ? 'Изменить подключение' : 'Новое подключение';
    el('form-error').hidden = true;
    for (const option of el('protocol').options) {
      option.disabled = option.value !== d?.protocol && (!data.destinations.some(dst => dst.protocol === option.value) ||
        (!data.free && !usesViewer(d?.protocol) && usesViewer(option.value)));
    }
    el('protocol').value = d?.protocol || data.destinations.find(t => data.free || !usesViewer(t.protocol)).protocol;
    options(d);
    if (d) {
      [el('host').value,el('port').value] = split(d.target);
      el('name').value = d.name;
      el('user').value = d.user || '';
      el('domain-name').value = d.domain || '';
      el('control').checked = d.control;
      if (d.protocol === 'ssh') el('ssh-auth').value = d.auth;
      else el('auth').value = d.auth || 'negotiate';
      el('mouse').value = d.mouse || 'auto';
    }
    update();
    el('dialog').showModal();
  }
  async function save(remove) {
    if (busy) return;
    busy = true;
    const dialog = el(remove ? 'remove-dialog' : 'dialog');
    const edit = remove ? {original,remove} : {original,spec:spec(),secret:el('key-field').hidden && el('secret-field').hidden ? '' : el('key-field').hidden ? el('secret').value : el('ssh-key').value};
    el('fields').disabled = true;
    for (const btn of dialog.querySelectorAll('button')) btn.disabled = true;
    try {
      const next = await request(edit);
      clearSecrets();
      dialog.close();
      notice(remove ? 'Подключение удалено.' : 'Подключение сохранено. Проверьте права доступа.');
      show(next);
    } catch (e) {
      if (!el('connections')) return;
      if (remove) {
        dialog.close();
        notice(e.message);
      } else {
        el('form-error').textContent = e.message;
        el('form-error').hidden = false;
      }
    } finally {
      busy = false;
      if (el('connections')) {
        el('fields').disabled = false;
        for (const btn of dialog.querySelectorAll('button')) btn.disabled = false;
      }
    }
  }
  el('form').oninput = update;
  function clearSecrets() {
    if (!el('connections')) return;
    el('secret').value = '';
    el('ssh-key').value = '';
  }
  el('protocol').onchange = () => {
    el('user').value = el('domain-name').value = el('database').value = '';
    el('control').checked = false;
    options(); clearSecrets(); update();
  };
  el('db-destination').onchange = () => { chooseDatabase(); clearSecrets(); update(); };
  el('ssh-auth').onchange = () => { clearSecrets(); update(); };
  el('host').onchange = () => {
    const matching = data.destinations.filter(d => d.protocol === value('protocol') && split(d.target)[0] === value('host'));
    if (matching.length === 1) el('port').value = split(matching[0].target)[1];
    update();
  };
  el('add').onclick = () => editor('');
  el('cancel').onclick = () => el('dialog').close();
  el('dialog').onclose = () => { if (!el('dialog')?.open) clearSecrets(); };
  window.addEventListener('pagehide',clearSecrets);
  document.addEventListener('signedout',clearSecrets);
  for (const dialog of document.querySelectorAll('dialog')) dialog.oncancel = e => { if (busy) e.preventDefault(); };
  el('back').onclick = () => el('remove-dialog').close();
  el('delete').onclick = () => save(true);
  el('form').onsubmit = e => {e.preventDefault();save(false);};
  request().then(show).catch(e => { if (el('connections')) notice(e.message); });
})();
