// The editor keeps its draft only while the parent audit dialog is open.
function setupSQLSimulation({make,openSession}) {
  const el = key => document.getElementById('sql-sim'+(key ? '-'+key : ''));
  const root = el(), api = '/api/db-audit/';
  const put = (id,text) => { el(id).textContent = text; };
  const labels = {newDeny:'Новые запреты',newAllow:'Новые разрешения',insufficient:'Недостаточно данных',unchanged:'Без изменений'};
  const kinds = {table:'Таблица',view:'Представление',materialized:'Материализованное представление',unknown:'Тип неизвестен'};
  const rights = {current:'Как в сеансе',read:'Только чтение',write:'Чтение и запись',none:'Закрыть доступ'};
  const effects = {allow:'Разрешено',deny:'Запрещено',unknown:'Недостаточно данных'};
  const dbLabels = {granted:'Права подтверждены',denied:'Нет прав у роли',filtered:'RLS скрывает все строки',
    rejected:'RLS запрещает запись',conditional:'RLS зависит от строки',indirect:'Зависимости представления',unknown:'Нет сведений о правах'};
  const rlsLabels = {off:'RLS выключена',active:'RLS действует',bypass:'Роль освобождена от RLS',indirect:'Доступ через представление'};
  const outcomes = {ok:'Успешно',error:'Ошибка выполнения',unknown:'Исход неизвестен',denied:'Отказ шлюза'};
  const clients = {web:'Веб',native:'Штатный клиент',ssh:'Меню SSH',dbeaver:'DBeaver'};
  const reasons = {access:'Не записан уровень доступа',groups:'Нет снимка групп AD',identity:'Не записан логин',
    legacy:'Недостаточно данных в старой записи',format:'Неизвестный формат записи',asset:'Подключение не совпадает с записью',
    grammar:'Вне разрешённого подмножества SQL',protocol:'Нельзя восстановить этап отказа клиента',
    'no-access':'Нет доступа к подключению','read-only':'Разрешено только чтение',
    transaction:'Не выполнены условия транзакции',gateway:'Проверки шлюза пройдены'};
  const reason = key => key?.startsWith('db-') ? dbLabels[key.slice(3)] : key?.startsWith('rule:') ? 'Запрет · '+key.slice(5) : reasons[key] || key;
  const engine = p => p==='postgres' ? 'PostgreSQL' : 'MySQL';
  const date = t => new Date(t).toLocaleString('ru-RU');
  const join = parts => parts.filter(Boolean).join(' · ');
  const caption = a => join([engine(a.protocol),a.database,a.role]);
  const button = text => {
    const b = make('button',text,'text-accent font-semibold text-xs cursor-pointer');
    b.type = 'button';
    return b;
  };
  let view,assets,report,request,check,timer,stale;
  const status = (text,error = false) => {
    put('status',text);
    el('status').dataset.error = String(error);
  };

  function dates() {
    const d = new Date();
    const day = () => new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,10);
    el('until').value = day();
    d.setDate(d.getDate()-29);
    el('from').value = day();
  }
  function selection() {
    const from = new Date(el('from').value+'T00:00:00');
    const until = new Date(el('until').value+'T00:00:00');
    until.setDate(until.getDate()+1);
    const plans = [];
    for (const row of el('assets').children) {
      if (!row.hidden && row.querySelector('input').checked) plans.push({id:row.dataset.id,access:row.querySelector('select').value});
    }
    return {from,until,plans,protocol:el('protocol').value,contour:JSON.parse(el('contour').value),includePrepare:el('prepare').checked,
      includePrivileges:el('privileges').checked,dbFilter:el('dbfilter').value};
  }
  function draft() {
    const who = el('who').value, rules = [];
    for (const row of el('rules').children) {
      const rule = {};
      for (const input of row.querySelectorAll('[data-key]')) rule[input.dataset.key] = input.value.trim();
      rules.push(rule);
    }
    return {revision:view.revision,rules,selection:selection(),user:who==='user'?el('user').value.trim():'',
      group:who==='user'?'':who};
  }
  function changed() {
    if (!view) return;
    const user = el('who').value==='user';
    el('login').hidden = !user;
    el('user').required = user;
    const protocol = el('protocol').value, contour = JSON.parse(el('contour').value);
    let visible = 0;
    for (const row of el('assets').children) {
      const a = assets.get(row.dataset.id);
      row.hidden = !!(protocol && a.protocol!==protocol || contour!==null && a.contour!==contour);
      if (!row.hidden) visible++;
      row.querySelector('select').disabled = !row.querySelector('input').checked;
    }
    const model = draft(), s = model.selection;
    put('all',visible && s.plans.length===visible ? 'Снять выбор' : 'Выбрать все');
    const invalid = stale ? 'Действующие правила изменились. Загрузите их заново.' :
      user && !model.user ? 'Укажите логин в «Маяке».' :
      !visible ? 'В этой выборке нет подключений.' : !s.plans.length ? 'Выберите хотя бы одно подключение.' :
      !(s.from<s.until) ? 'Проверьте границы периода.' : '';
    el('run').disabled = !!request || !!invalid;
    const outdated = !!report && report.input!==JSON.stringify(model);
    status(invalid || (outdated ? 'Отчёт устарел. Повторите сравнение с новым черновиком.' : ''),!!invalid || outdated);
  }

  function addRule(rule) {
    const row = make('details','','rounded-xl border border-line p-3 min-w-0');
    const title = make('summary','','font-semibold text-sm text-accent break-all');
    const grid = make('div','','grid grid-cols-2 gap-2 mt-3');
    const inputs = {};
    for (const [key,label,options,placeholder] of [
      ['name','Имя правила',null,'block-items'],['operation','Операция',['SELECT','INSERT','UPDATE','DELETE','SHOW']],
      ['protocol','СУБД',['','postgres','mysql']],['database','База',null,'lab'],
      ['object','Таблица или представление',null,'items или public.items'],
      ['role','Роль в СУБД',null,'editor'],['user','Логин в «Маяке»',null,'local:operator']
    ]) {
      const field = make('label',label,key==='object'?'col-span-2':'');
      const input = make(options?'select':'input','','ad-field');
      if (options) for (const v of options) input.add(new Option(v ? key==='protocol' ? engine(v) : v : 'Обе СУБД',v));
      else { input.placeholder = placeholder; input.autocomplete='off'; }
      if (key==='name') {input.required=true; input.maxLength=60;}
      input.dataset.key = key;
      input.value = rule?.[key] || (key==='operation'?'SELECT':'');
      inputs[key] = input;
      field.append(input);
      grid.append(field);
    }
    const remove = button('Убрать из черновика');
    remove.classList.add('mt-3');
    remove.onclick = () => { row.remove(); changed(); };
    row.append(title,grid,remove);
    const update = () => { title.textContent = join([inputs.name.value || 'Новый запрет',inputs.operation.value,inputs.object.value || 'Все объекты']); };
    row.oninput = update;
    update();
    el('rules').append(row);
    if (!rule) {
      row.open=true;
      inputs.name.focus();
      row.scrollIntoView({block:'nearest'});
      changed();
    }
  }

  function populate(data) {
    view = data;
    assets = new Map(view.assets.map(a=>[a.id,a]));
    el('contour').replaceChildren(new Option('Все контуры','null'));
    for (const c of new Set(view.assets.map(a=>a.contour))) el('contour').add(new Option(c || 'Без контура',JSON.stringify(c)));
    el('who').replaceChildren(new Option('Все пользователи',''),new Option('Один логин','user'));
    for (const g of view.groups) el('who').add(new Option('AD · '+g.name,g.id));
    for (const a of view.assets) {
      const row = make('div','','rounded-xl bg-soft p-3 min-w-0');
      row.dataset.id = a.id;
      const label = make('label','','flex items-center gap-2');
      const check = make('input','','size-4 shrink-0 accent-accent');
      check.type = 'checkbox';
      check.checked = true;
      label.append(check,make('span',caption(a),'text-sm text-accent font-semibold break-all'));
      const select = make('select','','ad-field');
      select.setAttribute('aria-label','Права · '+caption(a));
      for (const [key,title] of Object.entries(rights)) if (key!=='write' || a.canWrite) select.add(new Option(title,key));
      row.append(label,make('p',join([a.name,a.target]),'my-1 text-xs text-muted break-all'),select);
      el('assets').append(row);
    }
    view.rules.forEach(addRule);
    el('fields').disabled = false;
  }
  function objects() {
    const needle = el('search').value.trim().toLowerCase();
    const box = el('objects');
    box.replaceChildren();
    const headers = [...box.closest('table').querySelectorAll('th')].map(th=>th.textContent);
    const count = o => o.summary.newDeny + o.summary.newAllow;
    const rows = [...(report.data.objects || [])].sort((a,b)=>count(b)-count(a));
    for (const o of rows) {
      const a = assets.get(o.asset), s = o.summary, type = kinds[o.kind];
      const checks = Object.entries(o.dbResults || {}).map(([key,n])=>dbLabels[key]+' · '+n);
      if (!join([caption(a),a.target,type,o.object,o.operation,...checks]).toLowerCase().includes(needle)) continue;
      const tr = make('tr','');
      const db = make('td',a.database+' · '+a.role,'font-medium');
      db.append(make('small',join([engine(a.protocol),a.target]),'block text-muted mt-1'));
      const object = make('td',o.object || '—','font-mono');
      if (type) object.append(make('small',type,'block text-muted font-sans mt-1'));
      const op = make('td',o.operation,'font-mono');
      for (const check of checks) op.append(make('small',check,'block text-muted font-sans mt-1'));
      tr.append(db,object,op);
      for (const n of [s.total,s.newDeny,s.newAllow,s.insufficient]) tr.append(make('td',String(n),n?'font-semibold':'text-muted'));
      for (let i=3;i<tr.cells.length;i++) tr.cells[i].dataset.label = headers[i];
      box.append(tr);
    }
    put('truncated',!box.children.length?'Нет подходящих объектов.':report.data.truncated?'Показаны первые 500 сочетаний. Итоги включают всю выборку.':'');
  }
  function decision(title,effect,reasonText) {
    const col = make('div','','grid content-start gap-1 min-w-0');
    col.append(make('span',title,'text-xs text-muted'),make('strong',effects[effect],'text-sm'),make('span',reasonText,'text-xs text-muted break-words'));
    return col;
  }
  function roleDetails(e) {
    const f = e.privileges;
    const block = make('div','','rounded-xl bg-soft mt-3 px-3 py-2 text-xs break-words');
    const grant = f?.grant==='allow'?'У роли есть нужные права':f?.grant==='deny'?'Не хватает права '+f.required:'';
    const extra = join([grant,f?.column && 'Проверка по столбцам',rlsLabels[f?.rls],f?.forced && 'FORCE RLS',
      f?.at && !f.at.startsWith('0001-') && 'Снимок от '+date(f.at)]);
    block.append(make('strong',dbLabels[e.dbResult],'text-accent'));
    if (extra) block.append(make('p',extra,'mt-1 text-muted'));
    if (e.dbResult==='filtered') block.append(make('p','Запрос может завершиться успешно без доступа к строкам.','mt-1'));
    if (e.dbResult==='rejected') block.append(make('p','Ни одна новая версия строки не проходит WITH CHECK.','mt-1'));
    if (f?.rls==='active') {
      const values = {true:'да',false:'нет',row:'зависит от строки'};
      const list = make('details','','mt-2');
      list.append(make('summary','Применимые политики RLS · '+(f.policies?.length || 0),'font-medium text-accent'));
      for (const p of f.policies || []) {
        const op = p.command==='ALL' ? e.operation : p.command;
        list.append(make('p',join([p.name,p.command,p.permissive?'Разрешающая':'Ограничивающая',
          op!=='INSERT' && 'USING — '+values[p.using],(op==='INSERT'||op==='UPDATE') && 'WITH CHECK — '+values[p.check]]),'mt-2 break-all'));
      }
      list.append(make('p','Для каждой требуемой операции нужна хотя бы одна разрешающая политика и выполнение всех ограничивающих.','text-muted mt-2'));
      block.append(list);
    }
    return block;
  }
  function filter(key) {
    const data = report.data, box = el('examples');
    for (const b of el('filters').children) b.setAttribute('aria-pressed',String(b.value===key));
    const examples = (data.examples || []).filter(e=>e.change===key);
    put('hint',labels[key]+' · показано '+examples.length+' из '+data.summary[key]);
    box.replaceChildren();
    for (const e of examples) {
      const card = make('article','','tile p-4 min-w-0');
      const header = make('div','','flex gap-2 items-center justify-between flex-wrap');
      const open = button('Открыть сеанс');
      open.onclick = () => { if (openSession(e)) { leave(); put('open','К отчёту SQL'); } };
      header.append(make('code',e.template,'text-sm break-all'),open);
      const info = join([date(e.at),caption(assets.get(e.asset)),clients[e.client],e.channel && 'Канал '+e.channel,
        e.stage==='prepare' && 'Подготовка',e.subject && 'Участник '+e.subject,e.tx?'В транзакции':'Вне транзакции']);
      const grid = make('div','','grid sm:grid-cols-3 gap-3 mt-4 border-t border-line pt-3');
      grid.append(decision('В журнале',e.original,join([e.rule,outcomes[e.outcome],e.version])),
        decision('Действующие правила',e.baseline.effect,join([rights[e.access],reason(e.baseline.reason)])),
        decision('Черновик',e.draft.effect,join([rights[e.projected],reason(e.draft.reason)])));
      card.append(header,make('p',info,'text-xs text-muted mt-2 break-all'));
      if (e.dbResult) card.append(roleDetails(e));
      card.append(grid);
      if (data.selection.includePrivileges && e.dbResult) {
        card.append(make('p','Только шлюз · '+effects[e.gateway.baseline.effect]+' → '+effects[e.gateway.draft.effect],'text-xs text-muted mt-3'));
      }
      box.append(card);
    }
  }
  function render(r) {
    const s = r.summary;
    const groups = new Map(view.groups.map(g=>[g.id,g.name]));
    el('intro').hidden = true;
    el('report').hidden = false;
    put('total',s.total?'Решений по SQL · '+s.total:'В журнале нет подходящих запросов');
    const percent = n => (n/s.total).toLocaleString('ru-RU',{style:'percent',maximumFractionDigits:2});
    put('coverage',s.total?'Покрытие '+percent(s.total-s.insufficient)+' · пропуски '+percent(s.insufficient):'');
    el('meter').hidden = !s.total;
    el('meter').max = s.total || 1;
    el('meter').value = s.total-s.insufficient;
    put('impact',join(['Затронуто пользователей '+r.affected,(r.selection.includePrepare?'Подготовок в отчёте ':'Исключено подготовок ')+r.prepared,
      s.added?.transaction && 'Новых разрешений с обязательной транзакцией при выполнении '+s.added.transaction,
      r.groups?.length && 'Затронутые группы AD · '+r.groups.map(id=>groups.get(id)||id).join(', '),
      r.legacy && 'Старых записей '+r.legacy+' (пользователи оценены по логинам)']));
    put('mode',r.selection.includePrivileges ?
      'Новые разрешения · шлюз '+r.gateway.newAllow+' → с учётом СУБД '+s.newAllow+'. Новые запреты · '+r.gateway.newDeny+' → '+s.newDeny :
      'В итогах учтены только правила шлюза. Права СУБД показаны для справки.');
    const counts = el('counts');
    counts.replaceChildren();
    for (const [k,label] of Object.entries(dbLabels)) {
      if (!r.dbResults[k]) continue;
      const item = make('div','','flex gap-2 items-center bg-soft rounded-xl px-3 py-2 min-w-0');
      item.append(make('strong',String(r.dbResults[k]),'text-lg text-accent tabular-nums'),make('span',label,'text-xs font-medium'));
      counts.append(item);
    }
    el('db').hidden = !counts.children.length;
    const tags = el('operations');
    tags.replaceChildren();
    for (const [op,n] of Object.entries(r.operations)) tags.append(make('span',op+' · '+n,'rounded-xl bg-soft text-accent px-3 py-1 text-xs font-medium'));
    put('missing',Object.entries(r.missing).map(([k,n])=>reason(k)+' · '+n).join('. '));
    put('versions',[date(r.selection.from)+' — '+date(r.selection.until)+' (до начала дня)',
      'Фильтр СУБД · '+report.dbFilter,
      'Профиль доступа · '+(report.audience || 'Все пользователи'),
      ...r.selection.plans.map(p=>join([caption(assets.get(p.id)),assets.get(p.id).target,rights[p.access]])),
      'Правила · '+r.revision,'Черновик · '+r.draft,'Снимок · '+r.snapshot,'Вычислитель · '+r.engine].join('\n'));
    el('search').value = '';
    objects();
    const filters = el('filters');
    filters.replaceChildren();
    for (const [key,label] of Object.entries(labels)) {
      const b = make('button','','tile');
      b.value = key;
      b.append(make('strong',String(s[key]),'block text-xl mb-1 tabular-nums'),make('span',label));
      b.onclick = () => filter(key);
      filters.append(b);
    }
    filter(Object.keys(labels).find(key=>s[key]) || 'unchanged');
    for (const id of ['breakdown','filters','hint']) el(id).hidden=!s.total;
    el('panel').scrollTop = 0;
    if (matchMedia('(max-width:860px),(max-height:520px)').matches) el('panel').scrollIntoView();
  }
  async function fetchJSON(controller,body) {
    const res = await fetch(api+(body?'simulate':'simulation'),{cache:'no-store',redirect:'error',
      signal:AbortSignal.any([controller.signal,AbortSignal.timeout(body?95000:15000)]),
      ...(body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{})});
    if (res.status===401) signedOut();
    if (res.status===403) clear();
    if (res.status===409) {stale=true;throw new Error('Правила изменились. Загрузите их заново.');}
    if (res.status===422) throw new Error((await res.text()).trim());
    if (res.status===429) throw new Error('Идёт другое сравнение. Повторите позже.');
    if (!res.ok) throw new Error('Не удалось получить данные. Проверьте доступность журнала.');
    return res.json();
  }
  async function verify() {
    if (!root.open || document.hidden || !report || request || check || stale) return;
    const controller = check = new AbortController();
    try {
      const state = await fetchJSON(controller);
      if (check===controller && state.revision!==view.revision) { stale = true; changed(); }
    } catch { if (check===controller) status('Не удалось проверить актуальность отчёта.',true); }
    finally { if (check===controller) check=null; }
  }
  async function load(body) {
    check?.abort();
    check=null;
    const controller = request = new AbortController();
    el('fields').disabled = el('run').disabled = el('reset').disabled = true;
    status(body?'Сравниваем правила на снимке журнала…':'Загружаем настройки…');
    try {
      const data = await fetchJSON(controller,body);
      if (request!==controller) return;
      if (body) {
        report = {data,input:JSON.stringify(body),dbFilter:el('dbfilter').selectedOptions[0].text,audience:body.user || el('who').selectedOptions[0].text};
        stale = data.stale;
        render(data);
      } else populate(data);
      request=null;
      changed();
    } catch (e) {
      if (request===controller) status(e.name==='Error'?e.message:'Не удалось завершить проверку.',true);
    } finally {
      if (!request || request===controller) {
        request=null;
        el('reset').disabled=false;
        el('fields').disabled=!view;
        el('run').disabled=!view || stale || !selection().plans.length;
      }
    }
  }
  function leave() {
    clearInterval(timer);
    request?.abort();
    check?.abort();
    request=check=null;
    root.close();
  }
  function clear() {
    leave();
    view=assets=report=null;
    stale=false;
    el('form').reset();
    el('intro').hidden=false;
    el('report').hidden=true;
    for (const key of ['assets','rules','who','contour','versions','mode','counts','examples','objects','filters','total','hint','missing','impact','operations','coverage','status']) el(key).replaceChildren();
    put('open','Проверить на истории');
  }
  function show() {
    root.showModal();
    put('open','Проверить на истории');
    timer=setInterval(verify,15000);
    if (!view) {dates();load();}
    else {el('fields').disabled=el('reset').disabled=false;changed();verify();}
  }
  el('open').onclick = () => {if (!el('open').disabled) show();};
  el('back').onclick=leave;
  root.oncancel=leave;
  el('month').onclick=()=>{dates();changed();};
  el('fields').oninput=changed;
  el('fields').onchange=changed;
  el('search').oninput=objects;
  el('add').onclick=()=>addRule();
  el('all').onclick=()=>{
    const rows=[...el('assets').children].filter(row=>!row.hidden);
    const selected=rows.every(row=>row.querySelector('input').checked);
    for(const row of rows) row.querySelector('input').checked=!selected;
    changed();
  };
  el('form').onsubmit=e=>{
    e.preventDefault();
    if(!view||request||stale||el('run').disabled)return;
    const body=draft();
    if(body.selection.plans.length && (el('who').value!=='user'||body.user))load(body);
  };
  el('reset').onclick=()=>{clear();show();};
  return {clear};
}
