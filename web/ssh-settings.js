(() => {
  const el = key => document.getElementById('ssh-settings' + (key ? '-' + key : ''));
  const root = el(), open = el('open'), confirm = el('confirm'), rules = el('rules');
  const path = '/api/ssh-audit/settings';
  const put = (id,text) => { el(id).textContent = text; };
  const names = value => value.split(/[\s,]+/).filter(Boolean);
  const same = (a,b) => JSON.stringify(a) === JSON.stringify(b);
  const valid = /^[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,63}$/;
  const commandServer = () => state.servers[state.index];
  const ruleName = rule => rule.kind === 'local' ? rule.subject : 'AD · '+(state.groups.get(rule.subject) || rule.subject);
  const rebound = (server,rule) => !rule.obsolete && rule.kind === 'local' && server.obsolete.has(rule.subject);
  const reboundAny = server => server.mode === 'controlled' && server.commandRules.some(rule => rebound(server,rule));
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
      revision:s.revision, enabled:el('enabled').checked,
      servers:s.servers.map(server => ({
        target:server.target, mode:server.mode,
        reviewers:[...server.reviewers].sort(), groups:[...server.groups].sort(),
        allow:server.mode === 'controlled' ? [...server.allow] : [],
        deny:server.mode === 'controlled' ? names(server.deny) : [],
        commandRules:server.mode === 'controlled' ? server.commandRules.map(({kind,subject,allow,deny}) =>
          ({kind,subject,allow:[...allow],deny:names(deny)})) : [],
        requireCommandRule:server.mode === 'controlled' && server.requireCommandRule,
        alert:names(server.alert)
      }))
    };
  }
  function invalidNames(list) {
    if (list.length > 128) return 'Допускается до 128 имён в каждом списке.';
    if (list.some(name => !valid.test(name)))
      return 'В имени команды допустимы латинские буквы, цифры и _ . + - до 64 знаков. Начните с буквы, цифры или _.';
    if (new Set(list).size !== list.length) return 'Уберите повторяющиеся имена в списке команд.';
    return '';
  }
  function ruleError(server,rule) {
    if (rule.kind === 'local') {
      if (!state.users.has(rule.subject)) return 'Удалите правило для недоступного пользователя.';
      if (rule.obsolete) return 'Удалите правило или назначьте его заново.';
    } else if (!state.groupsStale && !state.groups.has(rule.subject))
      return 'Удалите правило для недоступной группы.';
    if (!rule.allow.size && !names(rule.deny).length) return 'Выберите разрешённую команду или укажите запрет.';
    for (const name of rule.allow)
      if (!server.allow.has(name)) return 'Снимите отметку с '+name+' или разрешите команду на сервере.';
    return invalidNames(names(rule.deny));
  }
  function commandError(server) {
    if (server.requireCommandRule && !server.commandRules.length)
      return 'Добавьте правило или снимите требование назначенного правила.';
    const denied = new Set(names(server.deny));
    for (const rule of server.commandRules) {
      const error = ruleError(server,rule);
      if (error) return ruleName(rule)+' · '+error;
      for (const name of names(rule.deny)) denied.add(name);
    }
    return denied.size > 128 ? 'Во всех списках запретов сервера допускается до 128 разных имён.' : '';
  }
  function validate(s,data) {
    if (s.required && !data.enabled) return 'На этом шлюзе запись обязательна.';
    for (const [i,server] of data.servers.entries()) {
      const prefix = server.target + ' · ';
      if (server.reviewers.some(name => !s.users.has(name)) ||
          (!s.groupsStale && server.groups.some(id => !s.groups.has(id))))
        return prefix + 'Снимите отметки с недоступных пользователей или групп.';
      if (data.enabled && !server.reviewers.length && !server.groups.length)
        return prefix + 'Выберите хотя бы одного аудитора или группу AD.';
      if (!data.enabled && (server.mode === 'controlled' || server.alert.length))
        return prefix + 'Перед отключением записи выберите интерактивный режим и очистите тревоги.';
      if (server.mode === 'controlled' && !server.allow.length)
        return prefix + 'В строгом режиме отметьте хотя бы одну разрешённую команду.';
      const error = invalidNames(server.deny) || invalidNames(server.alert) ||
        (server.mode === 'controlled' && commandError(s.servers[i]));
      if (error) return prefix + error;
    }
    return '';
  }

  function update() {
    const s = state;
    const data = payload(s);
    s.dirty = !same(data,s.original) || s.servers.some(reboundAny);
    const error = validate(s,data);
    el('save').disabled = s.busy || !s.dirty || !!error || s.stale;
    el('enabled').disabled = s.required;
    put('requirement',s.required ? 'Запись обязательна по настройкам шлюза.' : data.enabled ?
      'Маяк сохраняет команды и вывод SSH на всех серверах.' :
      'В новых сеансах сохранятся только сведения о подключении. Прежние записи останутся доступны аудиторам.');
    for (const [i,server] of data.servers.entries()) {
      const marked = !same(server,s.original.servers[i]) || reboundAny(s.servers[i]);
      const row = s.servers[i].button;
      row.dataset.changed = String(marked);
      row.setAttribute('aria-pressed',String(i === s.index));
      const mode = server.mode === 'controlled' ? 'Строгий' : 'Интерактивный';
      row.querySelector('small').textContent = mode +
        (server.commandRules.length ? ' · Правил '+server.commandRules.length : '') + (marked ? ' · Изменён' : '');
      const users = server.reviewers.length, groups = server.groups.length;
      row.dataset.unassigned = String(data.enabled && !users && !groups);
      row.querySelector('.ssh-setting-access').textContent = users || groups ?
        'Пользователи '+users+' · Группы '+groups : 'Нет аудиторов';
    }
    const current = data.servers[s.index];
    if (current) {
      put('reviewer-count','Выбрано · '+(current.reviewers.length + current.groups.length));
      el('controlled').disabled = !data.enabled && current.mode !== 'controlled';
      const strict = current.mode === 'controlled';
      const hadRules = s.original.servers[s.index].mode === 'controlled';
      put('description',strict ?
        'На сервере нужен mayak-ssh-exec. Правила пользователей и групп могут только ограничивать общий список команд.' :
        'Оператор получает обычную оболочку SSH.' + (data.enabled ? ' Маяк распознаёт команды приблизительно по выводу терминала.' : ' Для строгого режима и тревог включите запись.') +
        (hadRules ? ' При сохранении удалятся разрешения, запреты и правила для пользователей и групп.' : ''));
      put('rules-summary','Правил · '+current.commandRules.length+' · '+
        (current.requireCommandRule ? 'Без правила команды запрещены' : 'Без правила действует общий список'));
      const denied = new Set(current.deny);
      for (const input of el('allow').querySelectorAll('input')) {
        input.parentElement.dataset.denied = String(denied.has(input.value));
      }
      const effective = current.allow.filter(name => !denied.has(name)).length;
      put('effective','Доступно до применения правил пользователей и групп · ' + effective);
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

  // Large directories may have thousands of groups. Filter the entire list,
  // but create controls in small batches in both pickers.
  function showCandidates(box,rows,render) {
    const more = node('button','','choice text-accent bg-soft');
    let offset = 0;
    function nextPage() {
      more.remove();
      const page = rows.slice(offset,offset+25);
      for (const [id,label] of page) box.append(render(id,label));
      offset += page.length;
      if (offset < rows.length) {
        more.textContent = 'Показать ещё · осталось '+(rows.length-offset);
        box.append(more);
      }
    }
    more.onclick = nextPage;
    nextPage();
  }

  // The dialog edits the same per-server draft as the main settings form.
  // Changing rules never writes anything until the common confirmation.
  function closeRules() {
    rules.close();
    if (state) state.rule = null;
    for (const id of ['rule-list','rule-candidates','rule-allow']) el(id).replaceChildren();
    for (const id of ['rule-filter','rule-search','rule-deny']) el(id).value = '';
    for (const id of ['rules-target','rule-count','rule-status','rule-name','rule-type','rule-reason','rule-preview']) put(id,'');
    el('rule-required').checked = false;
  }
  function listRules() {
    const server = commandServer();
    const box = el('rule-list'), needle = el('rule-filter').value.trim().toLowerCase();
    const scroll = box.scrollTop;
    put('rule-count','Правил · '+server.commandRules.length);
    box.replaceChildren();
    for (const rule of server.commandRules) {
      const title = ruleName(rule);
      if (needle && !(title+' '+rule.subject).toLowerCase().includes(needle)) continue;
      const button = node('button','','ssh-setting-node');
      button.dataset.subject = rule.subject;
      button.setAttribute('aria-pressed',String(rule === state.rule));
      const error = ruleError(server,rule);
      button.dataset.error = String(!!error);
      const count = names(rule.deny).length;
      const text = error ? 'Проверьте правило' :
        (rule.allow.size ? 'Выбрано · '+rule.allow.size : 'Общий список') + (count ? ' · Запретов '+count : '');
      button.append(node('bdi',title,'block text-sm font-semibold'),node('small',text,'block text-xs text-muted mt-1'));
      button.onclick = () => showRule(rule);
      box.append(button);
    }
    if (!box.childElementCount) box.append(node('p',needle ? 'Правила не найдены.' :
      'Для этого сервера ещё нет отдельных правил.','text-sm text-muted'));
    box.scrollTop = scroll;
  }
  function updateRule() {
    const server = commandServer(), rule = state.rule;
    listRules();
    el('rule-required').checked = server.requireCommandRule;
    el('rule-required').disabled = !server.commandRules.length && !server.requireCommandRule;
    put('rule-fallback',server.requireCommandRule ?
      'Если для пользователя нет подходящего правила, все команды будут заблокированы.' :
      'Если для пользователя нет подходящего правила, действуют разрешения и запреты сервера.');
    const error = commandError(server);
    el('rule-status').dataset.error = String(!!error);
    put('rule-status',error || 'После нажатия «Готово» сохраните изменения в настройках аудита.');
    if (rule) {
      const denied = new Set([...names(server.deny),...names(rule.deny)]);
      for (const input of el('rule-allow').querySelectorAll('input')) {
        input.parentElement.dataset.denied = String(denied.has(input.value));
        input.disabled = !server.allow.has(input.value) && !input.checked;
      }
      const allowed = [...server.allow].filter(name => (!rule.allow.size || rule.allow.has(name)) && !denied.has(name));
      put('rule-preview',el('rule-fields').disabled ? 'Правило недоступно' :
        ruleError(server,rule) ? 'Проверьте правило' : allowed.join(', ') || 'Нет доступных команд');
    }
    update();
  }
  function ruleCandidates() {
    const server = commandServer(), group = state.kind === 'group';
    const box = el('rule-candidates'), needle = el('rule-search').value.trim().toLowerCase();
    box.replaceChildren();
    if (group && (state.groupsStale || !state.groups.size)) {
      box.append(node('p','Чтобы добавить правило для группы, синхронизируйте Active Directory и обновите настройки.','text-sm text-muted'));
      return;
    }
    const assigned = new Set(server.commandRules.map(rule => rule.subject));
    const matches = [];
    for (const [subject,label] of group ? state.groups : state.users) {
      if (assigned.has(subject) || !group && !subject.startsWith('local:')) continue;
      if (needle && !(subject+' '+(group ? label : '')).toLowerCase().includes(needle)) continue;
      matches.push([subject,label]);
    }
    if (!matches.length) {
      box.append(node('p',needle ? 'Ничего не найдено.' : 'Нет кандидатов без правила.','text-sm text-muted'));
      return;
    }
    showCandidates(box,matches,(subject,label) => {
      const button = node('button','','ssh-setting-node flex items-center justify-between gap-2');
      button.dataset.subject = subject;
      const body = node('span','','min-w-0');
      body.append(node('bdi',group ? label : subject,'block text-sm font-semibold'));
      if (group) body.append(node('small',subject,'block text-xs text-muted mt-1 font-mono break-all'));
      button.append(body,node('span','+ Добавить','text-accent font-medium text-xs shrink-0'));
      button.onclick = () => {
        const rule = {kind:state.kind,subject,allow:new Set(),deny:''};
        server.commandRules.unshift(rule);
        el('rule-filter').value = '';
        el('rule-list').scrollTop = 0;
        showRule(rule);
      };
      return button;
    });
  }
  function chooseKind(kind) {
    state.kind = kind;
    for (const key of ['local','group']) el('rule-'+key).setAttribute('aria-pressed',String(key === kind));
    el('rule-search').value = '';
    el('rule-search').placeholder = kind === 'local' ? 'Логин пользователя' : 'Название или GUID группы AD';
    ruleCandidates();
  }
  function showRule(rule,scroll = true) {
    const server = commandServer();
    state.rule = rule;
    el('rule-picker').hidden = !!rule;
    el('rule-edit').hidden = !rule;
    if (!rule) {
      chooseKind('local');
    } else {
      el('rule-candidates').replaceChildren();
      put('rule-name',ruleName(rule));
      put('rule-type',rule.kind === 'group' ? 'Группа AD · '+rule.subject : 'Локальный пользователь');
      const local = rule.kind === 'local';
      const missing = local ? !state.users.has(rule.subject) : !state.groups.has(rule.subject);
      const stale = !local && state.groupsStale;
      const blocked = missing || stale || !!rule.obsolete;
      el('rule-warning').hidden = !blocked;
      el('rule-fields').disabled = blocked;
      el('rule-rebind').hidden = !local || missing || !rule.obsolete;
      put('rule-reason',stale ? 'Синхронизация AD отключена или устарела. Правило можно оставить без изменений или удалить.' :
        missing ? 'Пользователь или группа недоступны. Удалите это правило перед сохранением.' :
        rule.obsolete ? 'Учётная запись изменилась. Команды для этого логина заблокированы. Проверьте владельца перед повторным назначением.' : '');
      el('rule-deny').value = rule.deny;
      el('rule-allow').replaceChildren();
      for (const {name,usage} of state.operations) {
        const caption = server.allow.has(name) ? usage : 'Нет в разрешениях сервера';
        el('rule-allow').append(checkbox(name,name,caption,rule.allow,updateRule));
      }
    }
    updateRule();
    el('rule-panel').scrollTop = 0;
    if (scroll && matchMedia('(max-width:780px)').matches) el('rule-panel').scrollIntoView({block:'start'});
  }
  el('rules-open').onclick = () => {
    const server = commandServer();
    if (server.mode !== 'controlled' || state.busy || rules.open) return;
    put('rules-target',server.target);
    rules.showModal();
    showRule(server.commandRules.find(rule => ruleError(server,rule)) || server.commandRules[0],false);
  };
  el('rules-done').onclick = closeRules;
  rules.oncancel = e => { e.preventDefault(); closeRules(); };
  el('rule-new').onclick = () => showRule(null);
  for (const key of ['local','group']) el('rule-'+key).onclick = () => chooseKind(key);
  el('rule-filter').oninput = listRules;
  el('rule-search').oninput = ruleCandidates;
  el('rule-required').onchange = () => {
    commandServer().requireCommandRule = el('rule-required').checked;
    updateRule();
  };
  el('rule-deny').oninput = () => {
    state.rule.deny = el('rule-deny').value;
    updateRule();
  };
  el('rule-delete').onclick = () => {
    const server = commandServer();
    server.commandRules = server.commandRules.filter(rule => rule !== state.rule);
    el('rule-filter').value = '';
    showRule(server.commandRules[0]);
  };
  el('rule-rebind').onclick = () => {
    state.rule.obsolete = false;
    showRule(state.rule);
  };

  function choose(index) {
    const s = state;
    s.index = index;
    const server = s.servers[index];
    el('empty').hidden = !!server;
    el('server').hidden = !server;
    el('access').hidden = !server;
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
      put('access-target',server.target);
      el('reviewer-search').value = '';
      el('assigned').checked = false;
      el('access').scrollTop = 0;
      filterReviewers();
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
    const s = state;
    const server = s.servers[s.index], original = s.original.servers[s.index];
    const needle = el('reviewer-search').value.toLowerCase().trim();
    const assigned = el('assigned').checked;
    const changed = () => {
      update();
      if (assigned) filterReviewers();
    };
    const matches = (id,name,selected) => (!assigned || selected.has(id)) &&
      (!needle || id.toLowerCase().includes(needle) || name.toLowerCase().includes(needle));
    const missing = el('missing');
    missing.replaceChildren();
    for (const name of original.reviewers) {
      if (!s.users.has(name) && matches(name,'',server.reviewers))
        missing.append(checkbox(name,name,'Пользователь недоступен',server.reviewers,changed));
    }
    const groups = new Map(s.groups);
    for (const id of original.groups) {
      if (groups.has(id)) continue;
      if (s.groupsStale) groups.set(id,'Группа AD');
      else if (matches(id,'',server.groups))
        missing.append(checkbox(id,id,'Группа AD недоступна',server.groups,changed));
    }
    // Load large candidate lists in batches and show assignments first.
    function show(list,items,selected,isGroup) {
      const box = el(list);
      box.replaceChildren();
      const checked = [], rest = [];
      for (const [id,label] of items) {
        if (matches(id,isGroup ? label : '',selected))
          (selected.has(id) ? checked : rest).push([id,label]);
      }
      const rows = checked.concat(rest);
      showCandidates(box,rows,(id,label) => {
        const item = checkbox(id,isGroup ? label : id,isGroup ? id : label,selected,changed);
        if (isGroup && s.groupsStale && !original.groups.includes(id))
          item.querySelector('input').disabled = true;
        return item;
      });
      return rows.length;
    }
    const usersFound = show('reviewers',s.users,server.reviewers,false);
    const groupsFound = show('groups',groups,server.groups,true);
    const emptyAD = !groups.size && !assigned && !needle;
    if (emptyAD) el('groups').append(node('p','Чтобы назначить группы, синхронизируйте Active Directory и обновите список.','text-xs text-muted'));
    el('stale').hidden = !s.groupsStale || !groups.size;
    el('obsolete').hidden = !missing.childElementCount;
    el('users-section').hidden = !usersFound;
    el('groups-section').hidden = !groupsFound && !emptyAD;
    el('find-groups').hidden = !groupsFound || !usersFound;
    el('no-match').hidden = !!(missing.childElementCount || usersFound || groupsFound || emptyAD);
    el('access-list').scrollTop = 0;
  }

  function populate(s,data) {
    const previous = s.servers?.[s.index]?.target;
    s.revision = data.revision;
    s.required = !!data.required;
    s.stale = false;
    s.servers = (data.servers || []).map(server => ({
      target:server.target,names:server.names || [],active:server.active || 0,
      mode:server.mode,allow:new Set(server.allow || []),
      reviewers:new Set(server.reviewers || []),groups:new Set(server.groups || []),
      commandRules:(server.commandRules || []).map(rule => ({
        kind:rule.kind,subject:rule.subject,allow:new Set(rule.allow || []),
        deny:(rule.deny || []).join(', '),obsolete:!!rule.obsolete
      })),
      requireCommandRule:!!server.requireCommandRule,
      obsolete:new Set((server.commandRules || []).filter(r => r.obsolete).map(r => r.subject)),
      deny:(server.deny || []).join(', '),alert:(server.alert || []).join(', ')
    }));
    s.operations = data.operations || [];
    s.users = new Map((data.candidates || []).map(u => [u.principal,u.admin ? 'Администратор' : 'Только просмотр']));
    s.groups = new Map((data.groups || []).map(g => [g.id,g.name]));
    s.groupsStale = !!data.groupsStale;
    el('enabled').checked = !!data.enabled;
    el('servers').replaceChildren();
    s.servers.forEach((server,i) => {
      const button = server.button = node('button','','ssh-setting-node');
      button.dataset.target = server.target;
      button.append(node('bdi',server.names.join(' · ') || server.target,'block text-sm font-semibold'));
      if (server.names.length) button.append(node('span',server.target,'block text-xs text-muted font-mono mt-1'));
      button.append(node('small','','text-xs text-accent block mt-2'));
      button.append(node('span','','ssh-setting-access block text-xs text-muted mt-1'));
      button.onclick = () => {
        choose(i);
        if (matchMedia('(max-width:999px)').matches) el('editor').scrollIntoView({block:'start'});
      };
      el('servers').append(button);
    });
    el('server-search').value = el('reviewer-search').value = '';
    filterServers();
    el('loading').hidden = true;
    el('layout').hidden = false;
    s.original = payload(s);
    choose(Math.max(0,s.servers.findIndex(server => server.target === previous)));
  }

  function clear() {
    state?.controller.abort();
    closeRules();
    state = null;
    confirm.close();
    el('apply').onclick = null;
    for (const id of ['servers','reviewers','groups','missing','allow','changes']) el(id).replaceChildren();
    for (const id of ['deny','alert','reviewer-search','server-search']) el(id).value = '';
    for (const id of ['name','target','active','access-target','requirement','status','description','effective','reviewer-count','server-count','rules-summary']) put(id,'');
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
    el('save').disabled = on || state !== s || s.stale || !s.dirty || !!validate(s,payload(s));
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
  function ruleChanges(server,old,draft) {
    const lines = [];
    if (server.mode !== 'controlled') {
      if (old.commandRules.length)
        lines.push([server.target+' · Переход в интерактивный режим удалит все правила команд пользователей и групп AD.',true]);
      return lines;
    }
    const removed = new Map(old.commandRules.map(rule => [rule.subject,rule]));
    for (const [i,rule] of server.commandRules.entries()) {
      const previous = removed.get(rule.subject);
      removed.delete(rule.subject);
      const renew = rebound(draft,draft.commandRules[i]);
      if (same(rule,previous) && !renew) continue;
      const action = renew ? 'Назначить заново' : previous ? 'Изменить правило' : 'Добавить правило';
      lines.push([server.target+' · '+action+' · '+ruleName(rule)+' · '+
        (rule.allow.length ? 'Разрешить только '+rule.allow.join(', ') : 'Общий список разрешений')+
        (rule.deny.length ? '. Запретить '+rule.deny.join(', ') : ''),renew]);
    }
    for (const rule of removed.values()) lines.push([server.target+' · Удалить правило · '+ruleName(rule),true]);
    if (old.requireCommandRule !== server.requireCommandRule) lines.push([server.target+' · '+
      (server.requireCommandRule ? 'Без назначенного правила все команды будут заблокированы.' :
        'Без назначенного правила будут действовать общие разрешения сервера.'),true]);
    return lines;
  }
  function save() {
    const s = state;
    if (!s?.original || s.busy || s.stale || !s.dirty) return;
    const data = payload(s);
    if (validate(s,data)) return update();
    if (new TextEncoder().encode(JSON.stringify(data)).length > 256*1024)
      return status('Объём настроек превышает 256 КиБ. Сократите списки правил и назначений.',true);
    const original = s.original;
    const lines = [];
    const affected = [];
    if (original.enabled !== data.enabled) {
      lines.push(data.enabled ? ['Запись команд и вывода будет включена на всех серверах.'] :
        ['Запись команд и вывода SSH будет отключена на всех серверах. Прежние записи сохранятся.',true]);
    }
    for (const [i,server] of data.servers.entries()) {
      const old = original.servers[i];
      const rulesChanged = server.mode !== old.mode ||
        ['allow','deny','alert'].some(key => !same([...server[key]].sort(),[...old[key]].sort()));
      const personal = ruleChanges(server,old,s.servers[i]);
      if (rulesChanged || personal.length || original.enabled !== data.enabled) affected.push(s.servers[i]);
      if (rulesChanged) {
        const strict = server.mode === 'controlled';
        lines.push([server.target + ' · ' + (strict ? 'Строгий режим. Разрешены ' +
          (server.allow.filter(name => !server.deny.includes(name)).join(', ') || 'только служебные действия') :
          'Интерактивный режим с доступом к оболочке') +
          (server.deny.length ? '. Запреты — '+server.deny.join(', ') : '') +
          (server.alert.length ? '. Тревоги — '+server.alert.join(', ') : '')]);
      }
      lines.push(...personal);
      const changes = (a,b) => [
        ...a.reviewers.filter(name => !b.reviewers.includes(name)),
        ...a.groups.filter(id => !b.groups.includes(id)).map(id => 'AD · '+(s.groups.get(id) || id))
      ];
      const added = changes(server,old), removed = changes(old,server);
      if (added.length) lines.push([server.target+' · Назначить для просмотра эфира и архива — '+added.join(', ')]);
      if (removed.length) lines.push([server.target+' · Снять назначения — '+removed.join(', ')]);
    }
    if (affected.length) {
      const count = affected.reduce((sum,server) => sum + server.active,0);
      lines.push(['Завершатся только сеансы, для которых изменились условия записи или действующие правила команд. На серверах '+
        affected.map(server => server.target).join(', ')+' при загрузке настроек было активных сеансов · '+count+'.',true]);
    }
    if (!lines.length) lines.push(['Изменился только порядок правил или команд.']);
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
  el('reviewer-search').oninput = el('assigned').onchange = filterReviewers;
  el('find-groups').onclick = () => {
    el('groups-title').focus({preventScroll:true});
    el('groups-title').scrollIntoView({block:'start'});
  };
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
