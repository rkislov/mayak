(() => {
  const el = id => document.getElementById(id);
  const value = id => el(id).value.trim();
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
    el('add').disabled = !data.destinations?.some(d => data.free || d.protocol === 'ssh');
    el('list').replaceChildren();
    if (!data.destinations?.length) return notice(data.local ? 'В конфигурации сервера нет разрешённых целей SSH.' :
      'Для добавления подключений задайте раздел publisher в конфигурации сервера.');
    if (!Object.keys(data.entries).length) return notice('Добавьте первое подключение и настройте права доступа.');
    for (const [key,d] of Object.entries(data.entries)) {
      const row = el('connection-card').content.cloneNode(true);
      row.querySelector('use').setAttribute('href',d.protocol === 'ssh' ? '#terminal' : d.protocol === 'rdp' ? '#screen' : '#box');
      row.querySelector('h2').textContent = d.name;
      row.querySelector('p').textContent = [d.protocol.toUpperCase(),d.target,d.domain,d.user].filter(Boolean).join(' · ');
      const mode = d.protocol === 'ssh' ? (d.auth === 'key' ? 'Закрытый ключ' : 'Пароль') :
        d.auth ? (d.auth === 'kerberos' ? 'Только Kerberos' : 'NLA · Negotiate') :
        ({auto:'Мышь автоматически',absolute:'Абсолютная мышь',relative:'Относительная мышь'})[d.mouse];
      row.querySelector('small').textContent = [d.protocol === 'ssh' ? 'Терминал' : d.control ? 'Можно назначить управление' : 'Только просмотр',mode].join(' · ');
      const link = row.querySelector('a');
      if (data.local && d.protocol === 'ssh') {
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
    if (d.protocol === 'rdp') {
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
    const changed = old && ['target','protocol','user','domain','auth'].some(k => (old[k] || '') !== (d[k] || ''));
    const rdp = d.protocol === 'rdp';
    const ssh = d.protocol === 'ssh';
    const key = ssh && d.auth === 'key';
    el('identity-fields').hidden = !rdp && !ssh;
    el('user-label').textContent = ssh ? 'Пользователь SSH' : 'Пользователь RDP';
    el('ssh-fields').hidden = !ssh;
    el('domain-field').hidden = !rdp;
    el('rdp-fields').hidden = !rdp;
    el('user').required = rdp || ssh;
    el('domain-name').required = rdp && d.auth === 'kerberos';
    el('mouse-field').hidden = d.protocol !== 'spice' || !d.control;
    el('control-field').hidden = ssh;
    el('ssh-access').hidden = !ssh;
    el('secret-field').hidden = key;
    el('key-field').hidden = !key;
    el('secret-label').textContent = ssh ? 'Пароль SSH' : rdp ? 'Пароль RDP' : 'Билет SPICE';
    el('secret').required = !key && (!old || changed);
    el('ssh-key').required = key && (!old || changed);
    el('secret').placeholder = el('ssh-key').placeholder = !old || changed ? 'Обязательно' : 'Пусто — оставить прежний';
    const rights = data.local ? 'Права пользователей' : 'Права групп';
    el('hint').textContent = !old ? 'Новое подключение закрыто для всех. После сохранения выберите «' + rights + '».' :
      old.protocol === 'ssh' ? (changed ? 'Введите новый секрет. Прежние права будут сняты. ' : '') +
        'При смене пароля, ключа или любых параметров, кроме названия, нужно заново назначить локальный доступ к SSH.' :
      changed ? 'Цель или параметры входа изменились. Введите новый секрет. При сохранении прежние права групп будут сняты.' :
      old.control && !d.control ? 'Управление будет заменено просмотром у всех назначенных групп.' :
      'При смене параметров подключения или секрета текущий сеанс завершится. Переименование сохранит сеанс.';
  }
  function options() {
    const list = data.destinations.filter(d => d.protocol === value('protocol'));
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
        (!data.free && (!d || d.protocol === 'ssh') && option.value !== 'ssh'));
    }
    el('protocol').value = d?.protocol || (data.free ? data.destinations[0].protocol : 'ssh');
    options();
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
    const edit = remove ? {original,remove} : {original,spec:spec(),secret:el('key-field').hidden ? el('secret').value : el('ssh-key').value};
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
  el('protocol').onchange = () => { options(); clearSecrets(); update(); };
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
