// The report is local to the unsaved editor. Only the settings editor can publish.
function setupSSHSimulation({current,payload,node,suspend,stale}) {
  const el = key => document.getElementById('ssh-sim'+(key ? '-'+key : ''));
  const root = el(), settings = document.getElementById('ssh-settings-open');
  const put = (id,value) => { el(id).textContent = value; };
  const labels = {newDeny:'Новые запреты',newAllow:'Новые разрешения',obligations:'Изменились условия',
    insufficient:'Недостаточно данных',unchanged:'Без изменений'};
  const duties = {record:'Запись',observer:'Обязательный эфир',chat:'Согласование входа в чате',
    approval:'Согласование команды',alert:'Оповещение'};
  const effects = {allow:'Разрешено',deny:'Запрещено',unknown:'Недостаточно данных',
    allowed:'Разрешено',denied:'Запрещено',guessed:'Предположение по выводу'};
  const reasons = {echo:'Команда определена по выводу',redacted:'Нет точной команды или параметров',
    event:'Нет точного решения',format:'Неизвестный формат записи',subject:'Нет снимка учётной записи или групп',
    interactive:'В интерактивном режиме нет проверки каждой команды',catalog:'Команда и параметры есть в каталоге',
    'not-allowed':'Команды нет в разрешённом списке','invalid-arguments':'Параметры отсутствуют в каталоге',
    'subject-deny':'Ограничение пользователя или группы',deny:'Явный запрет сервера',
    'approval-denied':'Согласование не получено'};
  const stamp = time => new Date(time).toLocaleString('ru-RU');
  const count = v => v.toLocaleString('ru-RU');
  let result, request, timer, verifying;
  function message(text,error = false) {
    put('status',text);
    el('status').dataset.error = String(error);
  }
  function stop() {
    clearInterval(timer);
    request?.abort();
    request = null;
    verifying?.abort();
    verifying = null;
    el('fields').disabled = false;
  }
  function clear() {
    stop();
    result = null;
    root.close();
    el('return').hidden = true;
    el('intro').hidden = false;
    el('report').hidden = true;
    for (const id of ['servers','contour','versions','impact','filters','examples','missing','added','status','total','coverage','hint']) el(id).replaceChildren();
  }
  function day(date) {
    return new Date(date.getTime()-date.getTimezoneOffset()*60000).toISOString().slice(0,10);
  }
  function month() {
    const date = new Date();
    el('to').value = day(date);
    date.setDate(date.getDate()-29);
    el('from').value = day(date);
  }
  function selection() {
    const from = new Date(el('from').value+'T00:00:00'), end = new Date(el('to').value+'T00:00:00');
    end.setDate(end.getDate()+1);
    return {from,until:end,contour:el('contour').value ? JSON.parse(el('contour').value) : null,
      targets:[...el('servers').querySelectorAll('input:checked')].map(input=>input.value)};
  }
  function servers() {
    const box = el('servers'), {contour} = selection();
    box.replaceChildren();
    for (const server of current().servers) {
      if (contour!==null && contour!==server.contour) continue;
      const label = node('label',''), check = node('input','','size-4 shrink-0 accent-accent');
      check.type = 'checkbox';
      check.value = server.target;
      check.checked = true;
      const caption = node('span',server.names[0] || server.target,'min-w-0');
      if (server.names.length) caption.append(node('span',server.target,'block text-muted text-xs'));
      label.append(check,caption);
      box.append(label);
    }
    changed();
  }
  function changed(edit) {
    const s = current();
    if (!s || !el('contour').options.length) return;
    const scope = selection(), n = scope.targets.length, total = el('servers').children.length;
    put('count',n+' / '+total);
    put('all',n === total ? 'Снять выбор' : 'Выбрать все');
    const invalid = !(scope.from < scope.until);
    el('run').disabled = !!request || !n || invalid || s.stale;
    const outdated = result && (result.data.stale || result.edit!==JSON.stringify(edit || payload(s)) ||
      result.scope!==JSON.stringify(scope));
    if (s.stale || result?.data.stale) message('Отчёт устарел. Обновите настройки и повторите проверку.',true);
    else if (!n) message('Выберите хотя бы один сервер.',true);
    else if (invalid) message('Проверьте даты начала и окончания периода.',true);
    else if (outdated) message('Отчёт устарел. Изменились правила или выборка. Сравните их ещё раз.',true);
    else message('');
  }
  function decision(title,effect,reason,obligations) {
    const box = node('div','','min-w-0');
    box.append(node('p',title,'text-xs text-muted'),node('p',effects[effect] || effect,'font-semibold mt-1'));
    if (reason?.startsWith('deny:')) reason = 'Явный запрет · '+reason.slice(5);
    if (reason) box.append(node('p',reasons[reason] || reason,'text-xs text-muted mt-1 break-words'));
    if (obligations?.length) box.append(node('p',obligations.map(k=>duties[k]).join(' · '),'text-xs text-accent mt-2'));
    return box;
  }
  function playback(e) {
    const event = new CustomEvent('playexample',{cancelable:true,detail:{session:e.session,seq:e.seq,access:result.data.access}});
    if (settings.dispatchEvent(event)) {
      message('Просмотр недоступен. Проверьте права на запись и наличие активного наблюдения.',true);
      return;
    }
    stop();
    root.close();
    suspend();
    el('return').hidden = false;
  }
  function filter(key) {
    const r = result.data;
    for (const b of el('filters').children) b.setAttribute('aria-pressed',String(b.value===key));
    const examples = (r.examples || []).filter(e=>e.change===key);
    const box = el('examples');
    box.replaceChildren();
    const hints = [labels[key]+' · показано '+examples.length+' из '+count(r.summary[key])];
    if (r.restricted) hints.push('Для '+count(r.restricted)+' событий доступна только сводка. Просмотр требует прав аудитора на сервер.');
    put('hint',hints.join('. '));
    for (const e of examples) {
      const row = node('article','','tile p-4 text-sm min-w-0');
      const header = node('div','','flex gap-2 items-center flex-wrap justify-between');
      const open = node('button','Открыть сеанс','choice bg-soft text-accent');
      open.onclick = () => playback(e);
      header.append(node('code',e.command || 'Нет точной команды','font-medium break-all'),open);
      const grid = node('div','','grid sm:grid-cols-3 gap-3 mt-4 border-t border-line pt-3');
      grid.append(decision('В журнале',e.original,e.rule),
        decision('Сейчас',e.baseline.effect,e.baseline.reason,e.baseline.obligations),
        decision('Черновик',e.draft.effect,e.draft.reason,e.draft.obligations));
      row.append(header,node('p',[stamp(e.at),e.target,e.subject && 'Участник '+e.subject,e.version].filter(Boolean).join(' · '),
        'text-xs text-muted mt-2 break-all'),grid);
      box.append(row);
    }
  }
  function render(r) {
    el('intro').hidden = true;
    el('report').hidden = false;
    const s = r.summary, covered = s.total-s.insufficient;
    put('total',s.total ? 'Команд в выборке · '+count(s.total) : 'Нет записанных команд');
    const percent = n => (n/s.total).toLocaleString('ru-RU',{style:'percent',maximumFractionDigits:2});
    put('coverage',s.total ? 'Покрытие '+percent(covered)+' · пропуски '+percent(s.insufficient) : '');
    el('progress').hidden = !s.total;
    el('progress').max = s.total || 1;
    el('progress').value = covered;
    const groups = r.groups.map(id=>current().groups.get(id) || id);
    put('impact',s.total ? 'Затронуто пользователей · '+count(r.affected)+(groups.length ? '. Группы из правил · '+groups.join(', ') : '') :
      'Измените период или набор серверов. Сеансы без записи команд в выборку не входят.');
    put('missing',Object.entries(r.missing).map(([k,n])=>reasons[k]+' · '+count(n)).join('. '));
    el('added').replaceChildren();
    for (const [k,n] of Object.entries(s.added || {})) {
      el('added').append(node('span',duties[k]+' +'+count(n),'rounded-xl bg-soft text-accent px-3 py-1 text-xs font-medium'));
    }
    const p = r.selection;
    put('versions',[stamp(p.from)+' — '+stamp(p.until)+' (до начала дня)',
      'Контур · '+(p.contour===null ? 'Все' : p.contour || 'Без контура'),'Серверы · '+p.targets.join(', '),
      'Действующая версия · '+r.revision,'Черновик · '+r.draft,'Снимок · '+r.snapshot,'Вычислитель · '+r.engine].join('\n'));
    const filters = el('filters');
    filters.replaceChildren();
    for (const [key,label] of Object.entries(labels)) {
      const b = node('button','','tile');
      b.value = key;
      b.append(node('strong',count(s[key]),'block text-xl mb-1 tabular-nums'),node('span',label));
      b.onclick = () => filter(key);
      filters.append(b);
    }
    filters.hidden = !s.total;
    filter(Object.keys(labels).find(key=>s[key]) || 'unchanged');
    el('hint').hidden = !s.total;
    el('panel').scrollTop = 0;
    if (matchMedia('(max-width:800px),(max-height:630px)').matches) el('panel').scrollIntoView();
  }
  async function checkRevision() {
    const s = current();
    if (!root.open || document.hidden || !s || s.stale || !result || verifying || request) return;
    const controller = verifying = new AbortController();
    try {
      const res = await fetch('/api/ssh-audit/settings',{cache:'no-store',redirect:'error',
        signal:AbortSignal.any([controller.signal,AbortSignal.timeout(10000)])});
      if (verifying!==controller) return;
      if (res.status===401) return signedOut();
      if (res.status===403) return settings.dispatchEvent(new Event('accesslost'));
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (verifying===controller && data.revision!==s.revision) stale();
    } catch {
      if (verifying===controller) message('Не удалось проверить актуальность отчёта.',true);
    } finally { if (verifying===controller) verifying = null; }
  }
  async function run(event) {
    event.preventDefault();
    if (el('run').disabled) return;
    verifying?.abort();
    verifying = null;
    const s = current(), draft = payload(s), scope = selection();
    const controller = request = new AbortController();
    el('fields').disabled = el('run').disabled = true;
    el('report').hidden = el('intro').hidden = true;
    result = null;
    message('Сравниваем правила на снимке журнала…');
    try {
      const res = await fetch('/api/ssh-audit/simulate',{method:'POST',cache:'no-store',redirect:'error',
        signal:AbortSignal.any([controller.signal,AbortSignal.timeout(95000)]),
        headers:{'Content-Type':'application/json'},body:JSON.stringify({draft,selection:scope})});
      if (request!==controller) return;
      if (res.status===401) return signedOut();
      if (res.status===403) return settings.dispatchEvent(new Event('accesslost'));
      if (res.status===409) return stale();
      if (res.status===429) throw new Error('Выполняется другая проверка или синхронизация. Повторите позже.');
      if (res.status===422) throw new Error((await res.text()).trim());
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (request!==controller) return;
      result = {data,scope:JSON.stringify(scope),edit:JSON.stringify(draft)};
      render(data);
      if (data.stale) stale();
      else message('');
    } catch (error) {
      if (request===controller) message(error.name==='Error' && error.message || 'Не удалось сравнить правила. Проверьте доступность журнала.',true);
    } finally {
      if (request===controller) {
        request = null;
        el('fields').disabled = false;
        el('run').disabled = s.stale;
      }
    }
  }
  function show() {
    el('return').hidden = true;
    if (!el('contour').options.length) {
      month();
      el('contour').add(new Option('Все контуры',''));
      for (const c of new Set(current().servers.map(s=>s.contour))) el('contour').add(new Option(c || 'Без контура',JSON.stringify(c)));
      servers();
    }
    el('intro').hidden = !!result;
    changed();
    root.showModal();
    checkRevision();
    timer = setInterval(checkRevision,15000);
  }
  el('return').onclick = () => settings.click();
  el('back').onclick = () => { stop(); root.close(); };
  root.oncancel = stop;
  el('month').onclick = () => { month(); changed(); };
  el('fields').onchange = e => { if (e.target===el('contour')) servers(); else changed(); };
  el('all').onclick = () => {
    const boxes = [...el('servers').querySelectorAll('input')], all = boxes.every(b=>b.checked);
    for (const b of boxes) b.checked = !all;
    changed();
  };
  el('form').onsubmit = run;
  return {show,changed,clear};
}
