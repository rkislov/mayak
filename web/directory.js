(() => {
  const el = id => document.getElementById(id);
  const text = (id, value) => { if (el(id)) el(id).textContent = value; };
  const make = (tag, style, value) => {
    const item = document.createElement(tag);
    item.className = style;
    if (value !== undefined) item.textContent = value;
    return item;
  };
  const pageSize = 6;
  let current;
  try { current = decodeURIComponent(location.hash.slice(1)); } catch {}
  let state, draft, groups, page = 0, busy = false, conflict = false;

  async function request(path = '', method = 'GET', body) {
    const response = await fetch('/api/directory' + path, {
      method, headers: {'Content-Type': 'application/json'},
      body: body && JSON.stringify(body), signal: AbortSignal.timeout(30000)
    });
    if (response.status === 401) {
      signedOut();
      throw new Error('Войдите снова');
    }
    if (!response.ok) throw new Error((await response.text()).trim() || 'Не удалось обновить настройки');
    return response.json();
  }

  const dirty = () => state && JSON.stringify(draft) !== JSON.stringify(state.settings);
  const counts = (protocol,c) => protocol === 'ssh' ? 'Доступ к терминалу ' + (c?.control || 0) :
    isDatabase(protocol) ? 'Только чтение ' + (c?.view || 0) + ' · Чтение и запись ' + (c?.control || 0) :
    'Просмотр ' + (c?.view || 0) + ' · Управление ' + (c?.control || 0);
  function controls() {
    if (!el('directory')) return;
    el('editor').disabled = busy || !state || conflict;
    el('review').disabled = busy || !dirty() || conflict;
    el('reset').disabled = busy || (!dirty() && !conflict);
    el('sync').disabled = busy || !state?.settings.enabled || dirty() || conflict;
    el('reset').textContent = conflict ? 'Обновить' : 'Отменить';
  }
  function status(s) {
    const active = s.settings.enabled;
    text('health', !active ? 'Синхронизация выключена' : s.error ? 'Доступ приостановлен' : 'Синхронизация включена');
    const stamp = new Date(s.snapshot.synced);
    text('last', stamp.getTime() > 0 ? 'Последняя сверка ' + stamp.toLocaleString('ru-RU') : 'Успешных сверок пока нет');
    el('warning').hidden = !s.error;
    text('warning', s.error || '');
  }
  function changed() {
    controls();
    text('feedback', !dirty() ? 'Все изменения сохранены' :
      draft.enabled ? 'Есть несохранённые изменения' : 'При отключении доступ по группам AD закроется');
  }
  async function run(label, action) {
    if (busy) return;
    busy = true;
    controls();
    text('feedback', label);
    try {
      await action();
    } catch (error) {
      text('feedback', error.message);
    } finally {
      busy = false;
      controls();
    }
  }

  function showTargets() {
    const row = el('targets');
    row.replaceChildren();
    for (const [key, desktop] of Object.entries(state.desktops)) {
      const item = make('button', 'ad-target');
      item.setAttribute('aria-pressed', String(current === key));
      item.dataset.protocol = desktop.protocol;
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('class', 'size-6 fill-none stroke-current stroke-[1.7]');
      const use = document.createElementNS(svg.namespaceURI, 'use');
      use.setAttribute('href', protocolIcon(desktop.protocol));
      svg.append(use);
      const label = make('span', 'min-w-0');
      label.append(make('strong','text-sm block break-words',desktop.name),
        make('span','block text-xs break-all mt-0.5',protocolName(desktop.protocol) + ' · ' + desktop.target));
      if (desktop.user) label.append(make('span','block text-xs break-all mt-0.5',
        [desktop.database, desktop.domain, desktop.user].filter(Boolean).join(' / ')));
      item.append(svg, label);
      item.onclick = () => {
        current = key;
        page = 0;
        for (const other of row.children) other.setAttribute('aria-pressed', String(other === item));
        showGroups();
      };
      row.append(item);
    }
  }

  function showGroups() {
    const target = state.desktops[current];
    el('group-tools').hidden = !target;
    if (!target) {
      el('groups').replaceChildren(make('p','rounded-2xl bg-soft p-5 text-accent text-sm','Добавьте подключение, чтобы назначить права группам.'));
      el('pages').hidden = true;
      return;
    }
    const rules = draft.rules[current] || {};
    const all = new Map(groups.map(g => [g.id, g.name]));
    for (const id of Object.keys(rules)) {
      if (!all.has(id)) all.set(id, groups.length ? 'Группа недоступна' : 'Загрузите группы для проверки');
    }
    const needle = el('search-group').value.trim().toLowerCase();
    const items = [...all].filter(([id,name]) =>
      (!el('assigned').checked || rules[id]) && (name.toLowerCase().includes(needle) || id.includes(needle)));
    const box = el('groups');
    const pages = Math.ceil(items.length / pageSize);
    page = Math.max(0, Math.min(page, pages - 1));
    text('group-count', 'Найдено групп ' + items.length + ' · Назначено ' + Object.keys(rules).length);
    const ssh = target.protocol === 'ssh';
    const db = isDatabase(target.protocol);
    text('permissions', db ? databaseAccess(target.control) : ssh ? 'Терминал позволяет выполнять команды на сервере' : target.control ? '' : 'Только просмотр');
    const choices = db ? [['','Нет'],['view','Чтение'],['control','Чтение и запись']] :
      ssh ? [['','Нет'],['control','Терминал']] : [['','Нет'],['view','Просмотр'],['control','Управление']];
    el('pages').hidden = pages <= 1;
    el('previous').disabled = !page;
    el('next').disabled = page + 1 >= pages;
    text('page', (page + 1) + ' из ' + pages);
    box.replaceChildren();
    if (!items.length) box.append(make('p', 'p-6 rounded-2xl bg-soft text-sm text-center text-accent',
      !all.size ? 'Проверьте подключение, чтобы загрузить группы AD.' : 'Нет подходящих групп. Измените поиск или фильтр.'));
    for (const [id,name] of items.slice(page * pageSize, (page + 1) * pageSize)) {
      const row = make('div','flex items-center justify-between flex-wrap gap-2 border-t border-line py-3');
      row.dataset.guid = id;
      const label = make('div','min-w-0 flex-1 basis-44');
      label.append(make('bdi','block text-sm font-medium break-all',name), make('small','block text-xs break-all text-muted',id));
      const roles = make('div','ad-roles max-sm:w-full');
      roles.setAttribute('role','group');
      roles.setAttribute('aria-label',name);
      for (const [role,caption] of choices) {
        const button = make('button','',caption);
        button.dataset.role = role;
        button.disabled = role === 'control' && !target.control;
        button.setAttribute('aria-pressed',String((rules[id] || '') === role));
        button.onclick = () => {
          if (role) (draft.rules[current] ||= {})[id] = role;
          else if (draft.rules[current]) {
            delete draft.rules[current][id];
            if (!Object.keys(draft.rules[current]).length) delete draft.rules[current];
          }
          changed();
          showGroups();
          el('groups').querySelector('[data-guid="' + id + '"] [data-role="' + role + '"]')?.focus({preventScroll:true});
        };
        roles.append(button);
      }
      row.append(label, roles);
      box.append(row);
    }
  }

  function load(s) {
    state = s;
    draft = structuredClone(s.settings);
    conflict = false;
    current = Object.hasOwn(state.desktops,current) ? current : Object.keys(s.desktops)[0];
    groups = s.snapshot.groups || [];
    el('connection').replaceChildren(...s.connections.map((c,i) =>
      new Option(c.server + (s.connections.some(t => t.server === c.server && t.reader !== c.reader) ? ' · ' + c.reader : ''), i)));
    el('connection').value = s.connections.findIndex(c => c.server === draft.server && c.reader === draft.reader);
    el('enabled').checked = draft.enabled;
    el('seconds').value = draft.seconds;
    text('domain',s.realm);
    text('reader',draft.reader);
    text('check-result','Пароль и сертификат заданы на сервере.');
    status(s);
    showTargets();
    showGroups();
  }

  el('connection').onchange = () => {
    Object.assign(draft,state.connections[el('connection').value]);
    text('reader',draft.reader);
    text('check-result','Проверьте выбранное подключение.');
    groups = [];
    showGroups();
    changed();
  };
  el('enabled').onchange = () => { draft.enabled = el('enabled').checked; changed(); };
  el('seconds').oninput = () => { draft.seconds = Number(el('seconds').value); changed(); };
  el('search-group').oninput = el('assigned').onchange = () => { page = 0; showGroups(); };
  el('next').onclick = () => { page++; showGroups(); };
  el('previous').onclick = () => { page--; showGroups(); };
  el('reset').onclick = () => run('Загрузка…', async () => {
    load(await request());
    text('feedback','Показаны сохранённые настройки');
  });

  async function preview(settings) {
    text('check-result','Проверяем подключение…');
    try {
      const snap = await request('/preview','POST',settings);
      groups = snap.groups;
      text('check-result','Подключение проверено. Групп безопасности ' + groups.length);
      showGroups();
      return snap;
    } catch (error) {
      text('check-result','Проверка не пройдена');
      throw error;
    }
  }
  el('check-ad').onclick = () => {
    if (el('seconds').reportValidity()) run('Проверяем подключение…',async () => {
      // Reload the directory even if an assigned group was deleted in AD.
      await preview({...draft, rules: {}});
      text('feedback','Группы загружены для настройки. Права не изменены.');
    });
  };
  el('review').onclick = () => {
    if (!el('seconds').reportValidity()) return;
    run('Проверяем права…', async () => {
      const snap = draft.enabled ? await preview(draft) : null;
      text('impact', draft.enabled ?
        'Сверка каждые ' + draft.seconds + ' с. Ниже указано число пользователей по ролям. При смене роли сеанс завершится.' :
        'Синхронизация остановится. Сеансы пользователей AD завершатся, а доступ по группам закроется.');
      const totals = el('totals');
      totals.replaceChildren();
      for (const [key,d] of Object.entries(state.desktops)) {
        const line = make('div','rounded-xl bg-soft text-accent p-3 break-words');
        line.append(make('strong','text-sm block',d.name + ' · ' + protocolName(d.protocol)),
          make('span','text-sm block',counts(d.protocol,snap?.counts[key])));
        totals.append(line);
      }
      text('feedback','Проверьте права перед сохранением');
      el('confirm').showModal();
    });
  };
  el('cancel').onclick = () => el('confirm').close();
  el('apply').onclick = () => {
    el('confirm').close();
    run('Сохраняем настройки…',async () => {
      const saved = await request('', 'PUT', draft);
      const checked = groups;
      load(saved);
      if (!draft.enabled) {
        groups = checked;
        showGroups();
      }
      text('feedback','Настройки сохранены. Права обновлены.');
    });
  };
  el('sync').onclick = () => run('Сверяем группы с AD…',async () => {
    try {
      load(await request('/sync','POST'));
      text('feedback','Сверка завершена. Групп безопасности ' + groups.length);
    } catch (e) {
      status(await request());
      throw e;
    }
  });

  // Refresh status without overwriting an administrator's draft.
  async function refresh() {
    if (busy || !el('directory') || el('confirm').open) return;
    const before = state;
    try {
      const next = await request();
      if (busy || state !== before || el('confirm').open) return;
      if (!state || (!dirty() && state.settings.revision !== next.settings.revision)) {
        load(next);
        changed();
      } else {
        status(next);
        if (state.settings.revision !== next.settings.revision) {
          conflict = true;
          controls();
          text('feedback','Настройки изменились в другой вкладке. Обновите данные.');
        } else if (!dirty() && state.snapshot.synced !== next.snapshot.synced) {
          state = next;
          groups = next.snapshot.groups || [];
          showGroups();
        }
      }
    } catch {
      text('health','Не удалось получить состояние AD');
    }
  }
  window.addEventListener('beforeunload',event => {
    if (dirty() && el('directory')) { event.preventDefault(); event.returnValue = true; }
  });
  setInterval(refresh,15000);
  run('Загрузка…',async () => {
    load(await request());
    text('feedback',draft.enabled ? 'Показаны действующие настройки' : 'Включите синхронизацию, чтобы открыть доступ');
  });
})();
