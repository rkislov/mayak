const sqlEditor = (() => {
  const el = id => document.getElementById(id);
  const dialog = el('sql-dialog'), confirm = el('sql-confirm');
  const label = (id,text) => { el(id).textContent = text; };
  const make = (name,text) => {
    const node = document.createElement(name);
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const pageSize = 25;
  let session, query = el('sql-query');

  // Only semantic actions inside our editor are recorded. The API has no
  // fields for key values, clipboard data, selected text or unsent SQL.
  function record(action,index = 0,event) {
    const s = session;
    if (!s?.token || !dialog.open || s.stopping) return;
    const interval = {scroll:750,edit:2000,select:300,click:100}[action] || 0;
    const now = performance.now();
    if (now - s.last[action] < interval) return;
    s.last[action] = now;
    if (event) {
      const bounds = dialog.getBoundingClientRect();
      const norm = n => Math.round(Math.max(0,Math.min(1,n))*1000);
      s.x = norm((event.clientX - bounds.left) / bounds.width);
      s.y = norm((event.clientY - bounds.top) / bounds.height);
    }
    post(s,'action',{token:s.token,action,x:s.x,y:s.y,index:Math.min(1000000,Math.max(0,Math.round(index)))})
      .then(response => {
        if (session !== s) return;
        if (response.status === 401) return signedOut();
        if (response.status === 403 || response.status === 404) return stop(s,'Сеанс базы данных завершён.');
        if (!response.ok) throw new Error();
      }).catch(() => {
        if (session === s) label('sql-record','Сбой записи');
      });
  }
  dialog.addEventListener('click',event => {
    if (event.detail) record('click',0,event);
  },true);
  el('sql-results').onscroll = event => {
    const box = event.target;
    if (box.scrollTop) record('scroll',1000*box.scrollTop/Math.max(1,box.scrollHeight-box.clientHeight));
  };

  function status(message,error = false) {
    label('sql-status',message);
    el('sql-status').dataset.error = String(error);
  }
  function selection() {
    const {value,selectionStart:start,selectionEnd:end} = query;
    return (start === end ? value : value.slice(start,end)).trim();
  }
  function controls() {
    const s = session;
    if (!s) return;
    const locked = !s.token || s.busy || s.stopping;
    const selected = query.selectionStart !== query.selectionEnd;
    label('sql-run-label',selected ? 'Выполнить выделение' : 'Выполнить');
    el('sql-run').disabled = locked || !selection();
    el('sql-cancel').hidden = !s.busy;
    el('sql-cancel').disabled = !!s.stopping;
    el('sql-shortcut').hidden = !!s.busy;
    el('sql-begin').hidden = s.transaction;
    el('sql-commit').hidden = el('sql-rollback').hidden = !s.transaction;
    for (const id of ['sql-begin','sql-commit','sql-rollback']) el(id).disabled = !!locked;
    el('sql-transaction').dataset.active = String(s.transaction);
    label('sql-transaction',!s.token ? 'Подключение…' : s.transaction ? 'Транзакция открыта' :
      s.card.control ? 'Для записи начните транзакцию' : 'Нет открытой транзакции');
  }

  // Cosmetic highlighting only. Validation and permissions belong to the gateway.
  const keywords = new Set(('SELECT FROM WHERE LIMIT ORDER BY ASC DESC AS DISTINCT GROUP HAVING JOIN LEFT RIGHT ON AND OR IS ' +
    'NOT IN LIKE BETWEEN NULL TRUE FALSE COUNT SUM MIN MAX AVG SHOW TABLES BEGIN START TRANSACTION COMMIT ROLLBACK ' +
    'INSERT INTO VALUES UPDATE SET DELETE RETURNING').split(' '));
  function align() {
    el('sql-lines').scrollTop = el('sql-highlight').scrollTop = query.scrollTop;
    el('sql-highlight').scrollLeft = query.scrollLeft;
  }
  function highlight() {
    const text = query.value;
    const nodes = document.createDocumentFragment();
    let offset = 0;
    if (text.length <= 65536) {
      const tokens = /--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|'(?:''|[^'])*(?:'|$)|"(?:""|[^"])*(?:"|$)|\x60(?:\x60\x60|[^\x60])*(?:\x60|$)|\b[a-z_][a-z0-9_]*\b|\b\d+(?:\.\d+)?\b/gi;
      for (const match of text.matchAll(tokens)) {
        const word = match[0], first = word[0];
        const type = keywords.has(word.toUpperCase()) ? 'keyword' : first === "'" ? 'literal' :
          first === '"' || first === '\x60' ? 'quote' : first === '-' || first === '/' ? 'comment' : /\d/.test(first) ? 'number' : '';
        if (!type) continue;
        const span = make('span',word);
        span.className = 'sql-' + type;
        nodes.append(text.slice(offset,match.index),span);
        offset = match.index + word.length;
      }
    }
    nodes.append(text.slice(offset) + '\n');
    el('sql-highlight').replaceChildren(nodes);
    label('sql-lines',text.length > 65536 ? '' : text.split('\n').map((_,i) => i+1).join('\n'));
    align();
    controls();
  }
  function resetEditor() {
    // Drop the browser's textarea undo stack together with this session.
    const empty = query.cloneNode(false);
    empty.value = '';
    query.replaceWith(empty);
    query = empty;
    query.oninput = () => { highlight(); record('edit'); };
    query.onscroll = align;
    query.onselectionchange = controls;
    query.onselect = () => { controls(); if (query.selectionEnd !== query.selectionStart) record('select'); };
    query.onkeydown = event => {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter' && !event.isComposing) {
        event.preventDefault();
        if (!event.repeat) run(selection());
      }
    };
    highlight();
  }

  function browse(show) {
    el('sql-explorer').hidden = !show;
    el('sql-toggle').setAttribute('aria-expanded',String(show));
  }
  function insertTable(table) {
    record('table',session.tables.indexOf(table)+1);
    const pg = session.card.protocol === 'postgres';
    const delimiter = pg ? '"' : '\x60';
    const quote = name => delimiter + name.replaceAll(delimiter,delimiter + delimiter) + delimiter;
    const identifier = (pg && table.schema ? quote(table.schema) + '.' : '') + quote(table.name);
    if (query.value.trim()) query.setRangeText(identifier,query.selectionStart,query.selectionEnd,'end');
    else query.value = 'SELECT *\nFROM ' + identifier + '\nLIMIT 100;';
    if (matchMedia('(max-width:767px)').matches) browse(false);
    query.focus();
    highlight();
  }
  function tree() {
    if (!session) return;
    const needle = el('sql-find').value.trim().toLowerCase();
    const groups = new Map();
    let count = 0;
    for (const table of session.tables) {
      if (!(table.schema + '.' + table.name).toLowerCase().includes(needle)) continue;
      if (!groups.has(table.schema)) groups.set(table.schema,[]);
      groups.get(table.schema).push(table);
      count++;
    }
    label('sql-count',count);
    const tree = el('sql-tree');
    tree.replaceChildren();
    if (!count) tree.textContent = needle ? 'Ничего не найдено' : 'Нет доступных таблиц';
    for (const [schema,tables] of groups) {
      const group = make('details');
      group.open = !!needle || groups.size < 4 || !tree.firstChild;
      group.append(make('summary',schema || session.card.database));
      for (const table of tables) {
        const item = make('button',table.name);
        if (table.kind === 'view' || table.kind === 'materialized') {
          const badge = make('span',table.kind === 'view' ? 'VIEW' : 'MATERIALIZED VIEW');
          badge.className = 'block text-xs font-sans font-medium text-accent';
          item.append(badge);
        }
        item.onclick = () => insertTable(table);
        group.append(item);
      }
      tree.append(group);
    }
  }

  function clearResults() {
    el('sql-results').replaceChildren();
    el('sql-pages').hidden = true;
    label('sql-page','');
    label('sql-stat','');
    if (session) session.result = null;
  }
  // Browse one bounded result set. A page change must never execute SQL again.
  function page(number) {
    if (!session?.result) return;
    const {columns,rows} = session.result;
    const pages = Math.max(1,Math.ceil(rows.length/pageSize));
    if (number < 0 || number >= pages) return;
    session.page = number;
    const table = make('table');
    const header = table.createTHead().insertRow();
    for (const name of ['№',...columns]) {
      const th = make('th',name);
      th.scope = 'col';
      header.append(th);
    }
    const body = table.createTBody();
    const first = number * pageSize;
    for (const [index,row] of rows.slice(first,first+pageSize).entries()) {
      const tr = body.insertRow();
      tr.onclick = () => {
        body.querySelector('[aria-selected]')?.removeAttribute('aria-selected');
        tr.setAttribute('aria-selected','true');
        record('select',first+index+1);
      };
      const seq = make('th',first + index + 1);
      seq.scope = 'row';
      tr.append(seq);
      for (const value of row) {
        const cell = tr.insertCell();
        cell.textContent = value === null ? 'NULL' : value;
        if (value === null) cell.dataset.null = '';
      }
    }
    const container = el('sql-results');
    container.replaceChildren(table);
    container.scrollTop = container.scrollLeft = 0;
    el('sql-pages').hidden = pages <= 1;
    label('sql-page',(number + 1) + ' из ' + pages);
    el('sql-prev').disabled = number === 0;
    el('sql-next').disabled = number === pages-1;
  }
  function display(result,elapsed) {
    const {columns,rows,affected,tag,truncated} = result;
    const count = columns?.length ? 'Строк ' + (rows?.length || 0) : 'Затронуто строк ' + affected;
    label('sql-stat',[tag,count,elapsed + ' мс'].join(' · '));
    if (columns?.length) {
      session.result = {columns,rows:rows || []};
      page(0);
      status(truncated ? 'Достигнут лимит выдачи. Уточните условие запроса.' : rows?.length ? '' : 'Запрос не вернул строк.');
    } else status(({BEGIN:'Транзакция начата.',COMMIT:'Изменения подтверждены.',ROLLBACK:'Изменения отменены.'})[tag] ||
      (result.transaction ? 'Запрос выполнен в открытой транзакции.' : 'Запрос выполнен.'));
  }

  function post(s,action = '',body) {
    const stop = action === 'cancel' || action === 'close';
    return fetch(s.path + (action ? '/' + action : ''),{
      method:'POST',cache:'no-store',redirect:'error',keepalive:stop,
      headers:body ? {'Content-Type':'application/json'} : {},
      body:body ? JSON.stringify(body) : undefined,
      signal:AbortSignal.timeout(stop ? 15000 : 90000)
    });
  }
  function release(s) {
    if (session !== s) return;
    session = undefined;
    s.token = '';
    s.tables = [];
    s.result = null;
    confirm.close();
    el('sql-confirm-apply').onclick = null;
    clearResults();
    el('sql-tree').replaceChildren();
    el('sql-find').value = '';
    for (const id of ['sql-title','sql-context','sql-count','sql-confirm-text','sql-status']) label(id,'');
    resetEditor();
    dialog.close();
  }
  function notice(message) {
    if (!session && el('launch-error')) label('launch-error',message);
  }
  async function stop(s,reason = '') {
    if (!s || session !== s || s.stopping) return;
    if (s.busy && !reason) record('cancel');
    s.stopping = true;
    const action = s.busy ? 'cancel' : 'close';
    const request = s.token && post(s,action,{token:s.token});
    release(s);
    notice(reason);
    if (!request) return;
    try {
      const response = await request;
      if (response.status === 401) return signedOut();
      if (!response.ok) throw new Error();
      if (s.busy && !reason) notice('Сервер принял запрос на отмену и закрытие сеанса. Проверьте результат операции перед повтором.');
    } catch {
      notice('Не удалось подтвердить закрытие сеанса. Проверьте результат последней операции перед повтором.');
    }
  }
  function ask(title,description,button,action) {
    if (confirm.open) return;
    label('sql-confirm-title',title);
    label('sql-confirm-text',description);
    label('sql-confirm-apply',button);
    el('sql-confirm-apply').onclick = () => {
      confirm.close();
      action();
    };
    confirm.showModal();
  }
  function requestClose() {
    const s = session;
    if (!s) return;
    if (s.busy || s.transaction) {
      ask('Закрыть сеанс?',s.busy ? 'Запрос ещё выполняется. «Маяк» запросит его отмену и закроет соединение.' :
        'Открытая транзакция будет отменена. Несохранённые изменения пропадут.','Закрыть сеанс',() => stop(s));
    } else stop(s);
  }

  async function run(sql,confirmed = false) {
    const s = session;
    if (!s?.token || s.busy || !sql || confirm.open) return;
    if (new TextEncoder().encode(sql).length >= 65536) return status('Размер запроса должен быть меньше 64 КиБ.',true);
    if (!confirmed && /^COMMIT\s*;?$/i.test(sql)) {
      return ask('Подтвердить транзакцию?','Изменения будут сохранены в базе «' + s.card.database + '».',
        'Подтвердить',() => run(sql,true));
    }
    s.busy = true;
    record(/^BEGIN\b/i.test(sql) ? 'begin' : /^COMMIT\b/i.test(sql) ? 'commit' : /^ROLLBACK\b/i.test(sql) ? 'rollback' : 'execute');
    clearResults();
    controls();
    status('Выполняем запрос…');
    const start = performance.now();
    try {
      const response = await post(s,'query',{token:s.token,sql});
      if (session !== s) return;
      if (response.status === 401) return signedOut();
      if ([403,404].includes(response.status)) {
        release(s);
        return notice('Сеанс базы данных завершён. Проверьте доступ и откройте подключение заново.');
      }
      if (!response.ok && response.status !== 422) throw new Error();
      const result = await response.json();
      if (session !== s) return;
      if (typeof result.transaction !== 'boolean') throw new Error();
      s.transaction = result.transaction;
      if (!response.ok || result.error) status(result.error || 'Запрос отклонён.',true);
      else display(result,Math.round(performance.now()-start));
    } catch {
      if (session === s) stop(s,'Не удалось получить ответ базы данных. Проверьте результат операции перед повтором.');
    } finally {
      if (session === s) {
        s.busy = false;
        controls();
      }
    }
  }
  async function open(card) {
    if (session || !card.available) return;
    const s = session = {card,path:'/api/desktops/' + encodeURIComponent(card.id) + '/db',tables:[],transaction:false,last:{},x:0,y:0};
    label('sql-record','Запись');
    label('launch-error','');
    label('sql-title',card.name);
    label('sql-context',[protocolName(card.protocol),card.database,databaseAccess(card.control)].join(' · '));
    status('Подключаемся к базе данных…');
    label('sql-count','');
    browse(!matchMedia('(max-width:767px)').matches);
    dialog.showModal();
    controls();
    try {
      const response = await post(s);
      if (session !== s && !response.ok) return;
      if (response.status === 401) return signedOut();
      if (!response.ok) {
        release(s);
        return notice(response.status === 409 ? 'Сеанс занят. Повторите попытку позднее.' :
          [403,404].includes(response.status) ? 'Нет доступа к базе данных.' : 'Не удалось установить соединение с базой данных.');
      }
      const data = await response.json();
      if (!data.token) throw new Error();
      if (session !== s) {
        // If the user left before the admission arrived, close it immediately.
        await post(s,'close',{token:data.token});
        return;
      }
      s.token = data.token;
      if (data.control !== card.control || data.database !== card.database) return stop(s,'Параметры подключения изменились. Обновите список.');
      if (data.version) label('sql-context',[protocolName(card.protocol) + ' ' + data.version,card.database,databaseAccess(card.control)].join(' · '));
      s.tables = data.tables || [];
      tree();
      status('Запустите один запрос или выделите нужный фрагмент SQL.');
      controls();
      query.focus();
    } catch {
      if (session === s) stop(s,'Не удалось открыть сеанс базы данных.');
    }
  }
  function sync(cards) {
    const s = session;
    if (s && !cards.some(d => d.id === s.card.id && d.protocol === s.card.protocol && d.database === s.card.database &&
      d.control === s.card.control && d.available)) stop(s,'Доступ к базе данных изменился. Сеанс закрыт.');
  }
  el('sql-run').onclick = () => run(selection());
  el('sql-begin').onclick = () => run('BEGIN');
  el('sql-commit').onclick = () => run('COMMIT');
  el('sql-rollback').onclick = () => run('ROLLBACK');
  el('sql-cancel').onclick = () => stop(session);
  el('sql-close').onclick = requestClose;
  el('sql-prev').onclick = () => { page(session.page-1); record('page',session.page+1); };
  el('sql-next').onclick = () => { page(session.page+1); record('page',session.page+1); };
  el('sql-find').oninput = tree;
  el('sql-toggle').onclick = () => {
    browse(el('sql-explorer').hidden);
    if (!el('sql-explorer').hidden) el('sql-find').focus();
  };
  el('sql-confirm-back').onclick = () => confirm.close();
  confirm.onclose = () => { if (!confirm.open) el('sql-confirm-apply').onclick = null; };
  dialog.oncancel = event => { event.preventDefault(); requestClose(); };
  dialog.onclose = () => { if (!dialog.open) stop(session); };
  el('account')?.addEventListener('submit',() => stop(session));
  document.addEventListener('signedout',() => stop(session));
  window.addEventListener('pagehide',() => stop(session));
  resetEditor();
  return {open,sync};
})();
