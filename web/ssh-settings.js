(() => {
  const el = key => document.getElementById('ssh-settings' + (key ? '-' + key : ''));
  const root = el(), open = el('open'), confirm = el('confirm');
  const path = '/api/ssh-audit/settings';
  const put = (id,text) => { el(id).textContent = text; };
  const names = value => value.split(/[\s,]+/).filter(Boolean);
  const same = (a,b) => JSON.stringify(a) === JSON.stringify(b);
  const valid = /^[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,63}$/;
  let state;

  function node(tag,text,classes = '') {
    const n = document.createElement(tag);
    n.className = classes;
    n.textContent = text;
    return n;
  }
  function status(message,error = false) {
    put('status',message);
    el('status').dataset.error = String(error);
  }
  function payload(s) {
    return {
      revision:s.revision, enabled:el('enabled').checked, reviewers:[...s.reviewers].sort(),
      servers:s.servers.map(server => ({
        target:server.target, mode:server.mode,
        allow:server.mode === 'controlled' ? [...server.allow] : [],
        deny:server.mode === 'controlled' ? names(server.deny) : [],
        alert:names(server.alert)
      }))
    };
  }
  function validate(s,data) {
    if (s.required && !data.enabled) return 'На этом шлюзе запись обязательна.';
    if (data.reviewers.some(name => !s.available.has(name))) return 'Снимите отметки с аудиторов вне списка пользователей.';
    if (data.enabled && !data.reviewers.length) return 'Выберите хотя бы одного аудитора для просмотра записей.';
    for (const server of data.servers) {
      const prefix = server.target + ' · ';
      if (!data.enabled && (server.mode === 'controlled' || server.alert.length))
        return prefix + 'Перед отключением записи выберите интерактивный режим и очистите тревоги.';
      if (server.mode === 'controlled' && !server.allow.length)
        return prefix + 'В строгом режиме отметьте хотя бы одну разрешённую команду.';
      for (const field of ['deny','alert']) {
        const list = server[field];
        if (list.length > 128) return prefix + 'Допускается до 128 имён в каждом списке.';
        if (list.some(name => !valid.test(name)))
          return prefix + 'В имени команды допустимы латинские буквы, цифры и _ . + - до 64 знаков. Начните с буквы, цифры или _.';
        if (new Set(list).size !== list.length) return prefix + 'Уберите повторяющиеся имена в списке команд.';
      }
    }
    return '';
  }

  function update() {
    const s = state;
    const data = payload(s);
    s.dirty = !same(data,s.original);
    const error = validate(s,data);
    el('save').disabled = s.busy || !s.dirty || !!error || s.stale;
    el('enabled').disabled = s.required;
    put('requirement',s.required ? 'Запись обязательна по настройкам шлюза.' : data.enabled ?
      'Маяк сохраняет команды и вывод SSH на всех серверах.' :
      'В новых сеансах сохранятся только сведения о подключении. Прежние записи останутся доступны аудиторам.');
    put('reviewer-count','Выбрано · '+s.reviewers.size);
    for (const [i,server] of data.servers.entries()) {
      const marked = !same(server,s.original.servers[i]);
      const row = s.servers[i].button;
      row.dataset.changed = String(marked);
      row.setAttribute('aria-pressed',String(i === s.index));
      const mode = server.mode === 'controlled' ? 'Строгий' : 'Интерактивный';
      row.querySelector('small').textContent = mode + (marked ? ' · Изменён' : '');
    }
    const current = data.servers[s.index];
    if (current) {
      el('controlled').disabled = !data.enabled && current.mode !== 'controlled';
      const strict = current.mode === 'controlled';
      const hadRules = s.original.servers[s.index].mode === 'controlled';
      put('description',strict ?
        'На сервере нужен mayak-ssh-exec. Оператор сможет выполнить только отмеченные команды с указанными параметрами.' :
        'Оператор получает обычную оболочку SSH.' + (data.enabled ? ' Маяк распознаёт команды приблизительно по выводу терминала.' : ' Для строгого режима и тревог включите запись.') +
        (hadRules ? ' При сохранении будут удалены разрешения и запреты этого сервера.' : ''));
      const denied = new Set(current.deny);
      for (const input of el('allow').querySelectorAll('input')) {
        input.parentElement.dataset.denied = String(denied.has(input.value));
      }
      const effective = current.allow.filter(name => !denied.has(name)).length;
      put('effective','Доступно команд после запретов · ' + effective);
      el('effective').dataset.empty = String(!effective);
    }
    status(s.stale ? 'Настройки устарели. Нажмите «Обновить», чтобы загрузить актуальные данные.' :
      error || (s.dirty ? 'Есть несохранённые изменения.' : ''),s.stale || !!error);
  }

  function checkbox(value,title,subtitle,selected,onchange) {
    const label = node('label','','ssh-setting-option');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.value = value;
    input.checked = selected.has(value);
    input.autocomplete = 'off';
    input.onchange = () => {
      if (input.checked) selected.add(value);
      else selected.delete(value);
      onchange();
    };
    const body = node('span','','min-w-0');
    body.append(node('bdi',title,'block text-sm font-semibold'),node('small',subtitle,'block text-xs text-muted mt-1'));
    label.append(input,body);
    return label;
  }

  function choose(index) {
    const s = state;
    s.index = index;
    const server = s.servers[index];
    el('empty').hidden = !!server;
    el('server').hidden = !server;
    if (server) {
      put('name',server.names.join(' · ') || server.target);
      put('target',server.names.length ? server.target : '');
      put('active','Активно · '+server.active);
      el('interactive').checked = server.mode === 'interactive';
      el('controlled').checked = server.mode === 'controlled';
      el('strict').hidden = server.mode !== 'controlled';
      el('deny').value = server.deny;
      el('alert').value = server.alert;
      el('allow').replaceChildren();
      for (const {name,usage} of s.operations)
        el('allow').append(checkbox(name,name,usage,server.allow,update));
      if (!s.operations.length) el('allow').append(node('p','Нет доступных операций.','text-sm text-muted'));
      el('editor').scrollTop = 0;
    }
    update();
  }

  function filterServers() {
    const needle = el('server-search').value.toLowerCase().trim();
    let count = 0;
    for (const server of state.servers) {
      server.button.hidden = ![server.target,...server.names].join(' ').toLowerCase().includes(needle);
      if (!server.button.hidden) count++;
    }
    put('server-count',count+' / '+state.servers.length);
  }
  function filterReviewers() {
    const needle = el('reviewer-search').value.toLowerCase().trim();
    let visible = 0, missing = 0;
    for (const input of el('access-list').querySelectorAll('input')) {
      const row = input.parentElement;
      row.hidden = !input.value.toLowerCase().includes(needle);
      if (row.hidden) continue;
      visible++;
      if (row.parentElement === el('missing')) missing++;
    }
    el('obsolete').hidden = !missing;
    el('no-match').hidden = !!visible;
  }

  function populate(s,data) {
    const previous = s.servers?.[s.index]?.target;
    s.revision = data.revision;
    s.required = !!data.required;
    s.stale = false;
    s.servers = (data.servers || []).map(server => ({
      target:server.target,names:server.names || [],active:server.active || 0,
      mode:server.mode,allow:new Set(server.allow || []),
      deny:(server.deny || []).join(', '),alert:(server.alert || []).join(', ')
    }));
    s.operations = data.operations || [];
    s.reviewers = new Set(data.reviewers || []);
    el('enabled').checked = !!data.enabled;
    el('servers').replaceChildren();
    s.servers.forEach((server,i) => {
      const button = server.button = node('button','','ssh-setting-node');
      button.dataset.target = server.target;
      button.append(node('bdi',server.names.join(' · ') || server.target,'block text-sm font-semibold'));
      if (server.names.length) button.append(node('span',server.target,'block text-xs text-muted font-mono mt-1'));
      button.append(node('small','','text-xs text-accent block mt-2'));
      button.onclick = () => {
        choose(i);
        if (matchMedia('(max-width:999px)').matches) el('editor').scrollIntoView({block:'start'});
      };
      el('servers').append(button);
    });
    el('reviewers').replaceChildren();
    el('missing').replaceChildren();
    const available = s.available = new Set();
    for (const {principal,admin} of data.candidates || []) {
      available.add(principal);
      el('reviewers').append(checkbox(principal,principal,admin ? 'Администратор' : 'Только просмотр',s.reviewers,update));
    }
    for (const principal of s.reviewers) {
      if (!available.has(principal))
        el('missing').append(checkbox(principal,principal,'Прежнее назначение',s.reviewers,update));
    }
    el('server-search').value = el('reviewer-search').value = '';
    filterReviewers();
    filterServers();
    el('loading').hidden = true;
    el('layout').hidden = false;
    s.original = payload(s);
    choose(Math.max(0,s.servers.findIndex(server => server.target === previous)));
  }

  function clear() {
    state?.controller.abort();
    state = null;
    confirm.close();
    el('apply').onclick = null;
    for (const id of ['servers','reviewers','missing','allow','changes']) el(id).replaceChildren();
    for (const id of ['deny','alert','reviewer-search','server-search']) el(id).value = '';
    for (const id of ['name','target','active','requirement','status','description','effective','reviewer-count','server-count']) put(id,'');
    el('layout').hidden = true;
    el('loading').hidden = false;
    el('enabled').checked = false;
    el('save').disabled = true;
  }
  function close() {
    clear();
    root.close();
  }
  function busy(s,on) {
    s.busy = on;
    el('layout').disabled = el('reload').disabled = on;
    el('close').disabled = on && !!s.original;
    el('save').disabled = on || s.stale || !s.dirty;
  }

  async function request(s,body) {
    busy(s,true);
    if (body) status('Сохраняем настройки…');
    try {
      const res = await fetch(path,{
        cache:'no-store',redirect:'error',signal:AbortSignal.any([s.controller.signal,AbortSignal.timeout(20000)]),
        ...(body ? {method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)} : {})
      });
      if (state !== s) return;
      if (res.status === 401) return signedOut();
      if (res.status === 403) {
        clear();
        busy(s,false);
        put('loading','У вас нет прав на изменение настроек аудита SSH.');
        el('save').disabled = true;
        open.hidden = true;
        return;
      }
      if (!res.ok) {
        const text = res.status === 422 ? (await res.text()).trim() : '';
        if (state !== s) return;
        s.stale = res.status === 409;
        const message = s.stale ? 'Настройки уже изменены. Нажмите «Обновить», чтобы загрузить актуальные данные.' :
          res.status === 503 ? 'Служба аудита недоступна. Настройки не удалось подтвердить.' :
          text || 'Не удалось обработать настройки. Повторите попытку.';
        status(message,true);
        if (!body) put('loading','Нет данных о настройках.');
        return;
      }
      const data = await res.json();
      if (state !== s) return;
      populate(s,data);
      if (body) {
        status('Настройки аудита SSH сохранены.');
        document.dispatchEvent(new Event('sshsettingssaved'));
      }
    } catch {
      if (state !== s) return;
      if (!body) put('loading','Не удалось загрузить настройки.');
      status(body ? 'Не удалось подтвердить сохранение. Обновите настройки перед повторной попыткой.' :
        'Проверьте соединение и нажмите «Обновить».',true);
    } finally { if (state === s) busy(s,false); }
  }
  function reload() {
    clear();
    put('loading','Загружаем настройки…');
    state = {controller:new AbortController()};
    request(state);
  }
  function ask(title,lines,action,run) {
    put('confirm-title',title);
    const box = el('changes');
    box.replaceChildren();
    for (const [message,warn] of lines) {
      box.append(node('p',message,warn ? 'p-3 bg-orange-100 text-orange-900 rounded-xl' : ''));
    }
    put('apply',action);
    el('apply').onclick = () => {
      confirm.close();
      el('apply').onclick = null;
      run();
    };
    confirm.showModal();
  }
  function save() {
    const s = state;
    if (!s?.original || s.busy || s.stale || !s.dirty) return;
    const data = payload(s);
    if (validate(s,data)) return update();
    const original = s.original;
    const lines = [];
    const changed = data.servers.filter((server,i) => !same(server,original.servers[i]));
    if (original.enabled !== data.enabled) {
      lines.push(data.enabled ? ['Запись команд и вывода будет включена на всех серверах.'] :
        ['Запись команд и вывода SSH будет отключена на всех серверах. Прежние записи сохранятся.',true]);
    }
    for (const server of changed) {
      const strict = server.mode === 'controlled';
      lines.push([server.target + ' · ' + (strict ? 'Строгий режим. Разрешены ' +
        (server.allow.filter(name => !server.deny.includes(name)).join(', ') || 'только служебные действия') :
        'Интерактивный режим с доступом к оболочке') +
        (server.deny.length ? '. Запреты — '+server.deny.join(', ') : '') +
        (server.alert.length ? '. Тревоги — '+server.alert.join(', ') : '')]);
    }
    const added = data.reviewers.filter(name => !original.reviewers.includes(name));
    const removed = original.reviewers.filter(name => !s.reviewers.has(name));
    if (added.length) lines.push(['Получат доступ ко всем записям SSH, включая прежние сеансы — '+added.join(', ')]);
    if (removed.length) lines.push(['Потеряют доступ к записям — '+removed.join(', ')]);
    if (changed.length || original.enabled !== data.enabled) {
      const affected = s.servers.filter((server,i) => original.enabled !== data.enabled || !same(data.servers[i],original.servers[i]));
      const count = affected.reduce((sum,server) => sum + server.active,0);
      lines.push(['Активные сеансы на затронутых серверах завершатся. При загрузке настроек их было '+count+'.',true]);
    }
    ask('Применить изменения?',lines,'Применить',() => request(s,data));
  }
  function discard(run) {
    if (state?.busy && state.original) return;
    if (!state?.dirty) return run();
    ask('Отменить несохранённые изменения?',[['Изменения режимов, команд и прав просмотра будут потеряны.']],
      'Отменить изменения',run);
  }

  open.onclick = () => {
    if (open.hidden || root.open) return;
    root.showModal();
    reload();
  };
  open.addEventListener('accesslost',() => { if (root.open) close(); });
  el('enabled').onchange = update;
  el('server-search').oninput = filterServers;
  el('reviewer-search').oninput = filterReviewers;
  for (const mode of ['controlled','interactive']) el(mode).onchange = () => {
    const s = state;
    s.servers[s.index].mode = mode;
    choose(s.index);
  };
  for (const field of ['deny','alert']) el(field).oninput = () => {
    state.servers[state.index][field] = el(field).value;
    update();
  };
  el('close').onclick = () => discard(close);
  el('save').onclick = save;
  el('reload').onclick = () => discard(reload);
  el('back').onclick = () => confirm.close();
  confirm.onclose = () => {
    if (confirm.open) return;
    el('apply').onclick = null;
    el('changes').replaceChildren();
  };
  root.oncancel = e => { e.preventDefault(); discard(close); };
  document.addEventListener('signedout',close);
  document.getElementById('account')?.addEventListener('submit',close);
  window.addEventListener('pagehide',() => { if (root.isConnected) close(); });
})();
