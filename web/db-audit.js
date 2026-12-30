(() => {
  const el = id => document.getElementById(id);
  const put = (id,value) => { el(id).textContent = value; };
  const make = (name,text,style = '') => {
    const node = document.createElement(name);
    node.textContent = text;
    node.className = style;
    return node;
  };
  const root = el('db-audit'), confirm = el('audit-confirm'), canvas = el('audit-canvas');
  const video = el('audit-video'), download = el('audit-download');
  const ctx = canvas.getContext('2d');
  const kinds = {policy:'Проверка политики SQL',open:'Подключение',close:'Закрытие',query:'Запрос',reply:'Ответ',prepare:'Подготовка',denied:'Отказ',
    client:'Клиент',ui:'Действие',read:'Чтение',stop:'Завершение',login:'Вход',input:'Ввод',video:'Запись экрана'};
  const inputs = {move:'Движение мыши',down:'Нажатие кнопки мыши',up:'Отпускание кнопки мыши',wheel:'Прокрутка',
    keyDown:'Нажатие клавиши',keyUp:'Отпускание клавиши',reset:'Сброс ввода'};
  const actions = {click:'Щелчок',select:'Выделение',table:'Выбор объекта',execute:'Запуск SQL',page:'Страница',
    begin:'Начало транзакции',commit:'Подтверждение',rollback:'Откат',cancel:'Отмена',scroll:'Прокрутка',edit:'Редактирование'};
  const statuses = {ok:'Успешно',denied:'Запрещено',error:'Ошибка',running:'Выполняется',unknown:'Исход неизвестен'};
  const desc = e => e.kind === 'client' && e.data?.metadata ? e.message :
    e.kind === 'reply' && e.data?.tag === 'METADATA' ? 'Ответ · метаданные' : e.kind === 'input' ? [inputs[e.data?.type] || 'Ввод',e.data?.code].filter(Boolean).join(' · ') :
    e.kind === 'ui' ? (actions[e.data?.action] || 'Действие') +
    (e.data?.index && ['table','page','select'].includes(e.data.action) ? ' №' + e.data.index : '') : kinds[e.kind] || e.kind;
  const dateTime = new Intl.DateTimeFormat('ru-RU',{dateStyle:'short',timeStyle:'medium'});
  const stamp = e => dateTime.format(new Date(e.at));
  const client = e => e.kind==='policy' ? 'Проверка политики' : e.kind === 'read' ? 'Просмотр записей' : e.client === 'web' ? 'SQL-редактор' :
    e.client === 'dbeaver' ? 'DBeaver' : e.client === 'ssh' ? 'Меню SSH' : 'Внешний клиент';
  const engine = e => e.protocol ? protocolName(e.protocol) : 'СУБД';
  const api = '/api/db-audit';
  const canExport = typeof canvas.captureStream === 'function' && typeof MediaRecorder !== 'undefined' &&
    MediaRecorder.isTypeSupported('video/webm');
  let summary = {}, group = 'sessions', current, active = new Set(), checking = false, disposed = false;
  let frames = [], position = 0, timer, exportJob;
  const simulation = setupSQLSimulation({make,openSession:e=>{
    if (exportJob || disposed || !root.open) return false;
    select({session:e.session,seq:e.seq,client:e.client},true);
    return true;
  }});
  el('sql-sim-open').addEventListener('click',()=>{pause();video.pause();});
  async function request(url,stop = false) {
    const res = await fetch(url,{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(20000),
      ...(stop ? {method:'POST',headers:{'Content-Type':'application/json'},body:'{}'} : {})});
    if (res.status === 401) signedOut();
    if (res.status === 403) dispose();
    if (!res.ok) throw new Error();
    return stop ? null : res.json();
  }
  function item(title,description,warning) {
    const button = make('button','');
    button.dataset.warning = String(!!warning);
    button.append(make('strong',title,'block text-sm font-medium'),make('span',description,'block text-xs text-muted mt-1'));
    return button;
  }
  function list() {
    const needle = el('audit-search').value.trim().toLowerCase();
    const box = el('audit-list');
    const old = box.scrollTop;
    box.replaceChildren();
    // The server sorts by time. Sequence numbers are local to each session.
    for (const e of summary[group] || []) {
      const match = [e.session,e.user,e.protocol,e.database,e.role,e.connection,e.rule,e.kind,e.status,e.message,e.sql,
        e.name,e.operation,e.object,e.client,client(e),active.has(e.session) ? 'активен' : 'завершён'].join(' ').toLowerCase();
      if (needle && !match.includes(needle)) continue;
      if (group === 'rules') {
        const rule = make('section','','p-3 rounded-xl bg-soft break-words text-sm');
        rule.append(make('strong',e.name),make('p',[e.protocol || '*',e.database || '*',e.operation || '*',e.object || '*',e.user && 'Вход ' + e.user,e.role && 'Роль ' + e.role].filter(Boolean).join(' · ')));
        box.append(rule);
        continue;
      }
      const alert = group === 'alerts';
      const title = [alert && (e.rule || 'Тревога'),e.user,e.database].filter(Boolean).join(' · ');
      const meta = [active.has(e.session) ? 'Активен' : 'Завершён',engine(e),client(e),stamp(e)].join(' · ');
      const button = item(title,meta,alert || e.alert);
      button.setAttribute('aria-current',String(current?.session === e.session));
      button.onclick = () => select(e,alert);
      box.append(button);
    }
    if (!box.childNodes.length) box.append(make('p',needle ? 'Ничего не найдено' :
      ({sessions:'Нет сеансов',alerts:'Тревог нет',rules:'Нет заданных правил'})[group],'text-sm text-muted p-3'));
    box.scrollTop = old;
  }
  async function refresh() {
    if (checking || disposed || document.hidden) return;
    checking = true;
    try {
      const data = await request(api);
      if (disposed || !root.isConnected) return;
      const n = data.alerts?.length || 0;
      put('audit-count','Тревоги · ' + n);
      el('audit-count').dataset.warn = String(n > 0);
      if (!root.open) return;
      const wasActive = current && active.has(current.session);
      active = new Set(data.active || []);
      summary = data;
      put('audit-mode',data.full ? 'Доступны SQL, параметры и ответы' : 'Доступны события и шаблоны SQL');
      list();
      if (current) {
        el('audit-stop').hidden = !active.has(current.session);
        if (!exportJob && (wasActive || active.has(current.session))) await load(current);
      }
    } catch {
      if (!disposed && root.isConnected) {
        put('audit-count','Нет связи');
        put('audit-status','Не удалось обновить журнал. Повторяем запрос…');
      }
    } finally { checking = false; }
  }
  function select(e,alert) {
    if (exportJob) return;
    pause();
    clearDetails();
    current = {session:e.session,meta:e,events:[],jump:alert ? e.seq : null,remote:e.client === 'dbeaver',start:0};
    list();
    load(current);
  }
  async function load(s) {
    if (s.loading || !root.open || exportJob) return;
    s.loading = true;
    if (!s.events.length) put('audit-empty','Загружаем события…');
    try {
      const incoming = [];
      let after = s.events.at(-1)?.seq || 0;
      if (!s.session || s.session === '.' || s.session === '..') incoming.push(s.meta);
      else {
        for (;;) {
          const page = await request(api + '/' + encodeURIComponent(s.session) + '?after=' + after);
          if (current !== s || exportJob) return;
          if (!page.events?.length) break;
          for (const e of page.events) {
            if (e.session !== s.session || !Number.isSafeInteger(e.seq) || e.seq <= after) throw new Error();
            incoming.push(e);
            after = e.seq;
          }
        }
      }
      if (!incoming.length && s.events.length) {
        if (s.remote) recording(s);
        return;
      }
      if (incoming.some(e => e.client === 'dbeaver')) s.remote = true;
      for (const e of incoming) s.events.push(e);
      if (!s.events.length) {
        put('audit-empty','Для этого сеанса нет событий.');
        return;
      }
      if (!s.meta.protocol && s.events[0].protocol) s.meta=s.events[0];
      const first = !frames.length;
      appendFrames(incoming);
      filterEvents(false);
      el('audit-empty').hidden = true;
      el('audit-content').hidden = false;
      el('audit-stop').hidden = !active.has(s.session);
      put('audit-session',[s.meta.user,s.meta.database].filter(Boolean).join(' · '));
      put('audit-meta',[engine(s.meta),client(s.meta),s.meta.role,s.meta.connection].filter(Boolean).join(' · '));
      el('audit-replay').hidden = s.remote;
      if (s.remote) recording(s);
      else {
        el('audit-seek').max = frames.length-1;
        el('audit-play').disabled = frames.length === 0;
        el('audit-export').disabled = !canExport;
        if (!canExport) put('audit-video-status','В этом браузере нет записи WebM.');
      }
      const next = first ? Math.max(0,frames.findIndex(f => f.event.seq === s.jump)) : position;
      seek(next,first);
      if (first && matchMedia('(max-width:1023px)').matches) el('audit-inspector').scrollIntoView();
    } catch {
      if (current === s) put('audit-status','Не удалось получить хронологию. Выберите сеанс повторно.');
    } finally { s.loading = false; }
  }
  function offset(ms) {
    const seconds = Math.floor(ms/1000);
    return Math.floor(seconds/60) + ':' + String(seconds%60).padStart(2,'0') +
      '.' + String(ms%1000).padStart(3,'0');
  }
  function clearVideo() {
    video.onloadedmetadata = video.onerror = null;
    if (video.hasAttribute('src')) {
      video.pause();
      video.removeAttribute('src');
      video.load();
    }
    download.removeAttribute('href');
    download.removeAttribute('download');
    el('audit-recording').hidden = true;
    put('audit-duration','');
  }
  function recording(s) {
    if (video.hasAttribute('src')) return;
    const event = s.events.findLast(e => e.kind === 'video');
    if (!event || event.status !== 'ok' || !event.data || !s.session || s.session === '.' || s.session === '..') {
      put('audit-video-status',active.has(s.session) ? 'Запись экрана будет готова после завершения сеанса.' :
        event?.status === 'ok' ? 'Нет доступа к записи экрана.' : 'Запись экрана недоступна.');
      return;
    }
    const path = api + '/' + encodeURIComponent(s.session) + '/video';
    const ms = event.data.durationMs;
    put('audit-duration','Экран DBeaver' + (Number.isSafeInteger(ms) ? ' · ' + offset(ms) : ''));
    put('audit-video-status','');
    download.href = path;
    download.download = 'mayak-dbeaver-' + s.session + '.webm';
    video.onerror = () => {
      if (current === s && video.error) put('audit-video-status','Не удалось воспроизвести WebM. Проверьте права или скачайте запись.');
    };
    el('audit-recording').hidden = false;
    video.src = path;
  }
  function seekVideo(e) {
    if ((e.kind !== 'input' && !e.data?.metadata) || !Number.isSafeInteger(e.data?.ms) || e.data.ms < 0 || !video.hasAttribute('src')) return;
    video.pause();
    function jump() {
      video.onloadedmetadata = null;
      video.currentTime = Math.min(e.data.ms/1000,video.duration || Infinity);
    }
    if (video.readyState >= 1) jump();
    else video.onloadedmetadata = jump;
  }
  // Pointer events can fill a long session. Search all available records,
  // but keep only a single page of buttons and handlers in the DOM.
  const pageSize = 200;
  const timeline = el('audit-timeline');
  function filterEvents(reset = true) {
    if (!current) return;
    const needle = el('audit-event-filter').value.trim().toLowerCase();
    const matches = current.matches = [];
    for (let i=0; i<frames.length; i++) {
      const e = frames[i].event;
      if (!needle || [e.sql,e.data?.sql,e.data?.metadata?.schema,e.data?.metadata?.table,e.message,e.rule,desc(e),statuses[e.status],stamp(e)].join(' ').toLowerCase().includes(needle)) matches.push(i);
    }
    renderPage(reset ? 0 : current.start,!reset);
  }
  function renderPage(start,keepScroll = false) {
    const scroll = keepScroll ? timeline.scrollTop : 0;
    current.start = start;
    const matches = current.matches;
    const end = Math.min(start+pageSize,matches.length);
    el('audit-pages').hidden = matches.length <= pageSize;
    el('audit-prev').disabled = start === 0;
    el('audit-next').disabled = end === matches.length;
    put('audit-range',(start+1) + '–' + end + ' из ' + matches.length);
    const nodes = document.createDocumentFragment();
    for (const i of matches.slice(start,end)) {
      const e = frames[i].event;
      const button = item(desc(e),[stamp(e),statuses[e.status],e.rule].filter(Boolean).join(' · '),e.alert || e.kind === 'denied');
      button.dataset.kind = e.kind;
      button.dataset.index = i;
      if (i === position) button.setAttribute('aria-current','true');
      button.onclick = () => {
        if (exportJob) return;
        pause();
        seek(i);
        if (current.remote) seekVideo(e);
        if (matchMedia('(max-width:1023px)').matches) el('audit-inspector').scrollIntoView();
      };
      nodes.append(button);
    }
    if (!matches.length) nodes.append(make('p','Ничего не найдено','text-sm text-muted p-3'));
    timeline.replaceChildren(nodes);
    timeline.scrollTop = scroll;
  }
  el('audit-prev').onclick = () => renderPage(current.start-pageSize);
  el('audit-next').onclick = () => renderPage(current.start+pageSize);
  el('audit-event-filter').oninput = () => filterEvents();
  function appendFrames(events) {
    for (const e of events) {
      if (current.remote) {
        frames.push({event:e});
        continue;
      }
      const prev = frames.at(-1);
      const frame = {...prev,event:e};
      const data = e.data || {};
      if (data.tables) frame.tables = data.tables;
      if (['query','prepare','denied'].includes(e.kind)) {
        frame.sql = data.sql || e.sql;
        frame.params = data.params;
        frame.result = null;
        frame.page = 1;
        frame.row = frame.scroll = 0;
      }
      if (e.kind === 'reply') {
        frame.result = data;
        frame.rows = e.rows;
        frame.tx = e.tx || data.transaction;
      }
      if (e.kind === 'ui') {
        if (data.action === 'click') frame.cursor = {x:data.x,y:data.y};
        if (data.action === 'table') frame.table = data.index;
        if (data.action === 'page') {
          frame.page = data.index;
          frame.scroll = frame.row = 0;
        }
        if (data.action === 'select') frame.row = data.index;
        if (data.action === 'scroll') frame.scroll = data.index;
      }
      frames.push(frame);
    }
  }

  function table(data) {
    const box = make('div','','min-w-0');
    const scroll = make('div','','overflow-auto max-h-64');
    const output = make('table','');
    const head = output.createTHead().insertRow();
    for (const name of data.columns) head.append(make('th',name));
    const rows = data.rows || [];
    const body = output.createTBody();
    const bar = make('div','','flex gap-2 items-center text-xs mb-1');
    const prev = make('button','←','choice bg-soft text-accent'), next = make('button','→','choice bg-soft text-accent');
    const page = make('span','');
    let index = 0;
    function render() {
      body.replaceChildren();
      for (const values of rows.slice(index,index+25)) {
        const tr = body.insertRow();
        for (const value of values) {
          const td = tr.insertCell();
          td.textContent = value === null ? 'NULL' : value;
          if (value === null) td.dataset.null = '';
        }
      }
      prev.disabled = index === 0;
      next.disabled = index+25 >= rows.length;
      page.textContent = (rows.length ? index+1 : 0) + '–' + Math.min(index+25,rows.length) + ' из ' + rows.length;
      scroll.scrollTop = 0;
    }
    prev.onclick = () => { index -= 25; render(); };
    next.onclick = () => { index += 25; render(); };
    bar.append(prev,page,next);
    bar.hidden = rows.length <= 25;
    render();
    scroll.append(output);
    box.append(bar,scroll);
    return box;
  }
  function detail(e) {
    const box = el('audit-detail'), data = e.data || {};
    const fields = [stamp(e),'№' + e.seq,e.channel && 'JDBC ' + e.channel,desc(e),statuses[e.status],e.alert && 'Тревога',e.rule && 'Правило ' + e.rule];
    box.replaceChildren(make('p',fields.filter(Boolean).join(' · '),'font-medium text-accent'));
    if (e.message && e.message !== data.tag && e.message !== desc(e)) box.append(make('p',e.message));
    if (e.sql) box.append(make('strong','Шаблон SQL'),make('pre',e.sql));
    if (data.sql && data.sql !== e.sql) box.append(make('strong','SQL'),make('pre',data.sql));
    if (data.metadata) {
      const {schema,table,offset:start} = data.metadata;
      const fields = ['Схема ' + (schema || 'любая'),'Объект ' + (table || 'любой'),'Смещение ' + start];
      if (Number.isSafeInteger(data.ms)) fields.push('Время на записи ' + offset(data.ms));
      box.append(make('p',fields.join(' · ')));
    }
    if (data.params != null) box.append(make('strong','Параметры'),make('pre',JSON.stringify(data.params,null,2)));
    if (e.kind === 'ui') box.append(make('p','Координаты ' + data.x + ' × ' + data.y + ' из 1000'));
    if (e.kind === 'input') {
      if (!e.data) box.append(make('p','Детали ввода недоступны.'));
      else {
        const parts = [];
        if (Number.isSafeInteger(data.ms)) parts.push('Время на записи ' + offset(data.ms));
        if (['move','down','up','wheel'].includes(data.type)) parts.push('Координаты ' + (data.x || 0) + ' × ' + (data.y || 0));
        if (data.button) parts.push(['','Левая кнопка','Средняя кнопка','Правая кнопка'][data.button]);
        if (data.delta) parts.push((data.delta > 0 ? 'Вниз · ' : 'Вверх · ') + Math.abs(data.delta));
        box.append(make('p',parts.join(' · ')));
      }
    }
    if (e.kind === 'video' && Number.isSafeInteger(data.durationMs)) box.append(make('p','Длительность ' + offset(data.durationMs)));
    if (e.kind === 'reply') {
      box.append(make('p',[data.tag,(e.ms || 0)+' мс','Строк ' + (e.rows || data.rows?.length || 0),
        'Изменено ' + (e.affected || data.affected || 0),e.tx || data.transaction ? 'Транзакция открыта' : 'Нет открытой транзакции',
        data.truncated && 'Выдача ограничена'].filter(Boolean).join(' · ')));
      if (data.columns?.length) box.append(table(data));
    }
  }

  // This canvas is reconstructed exclusively from audit records. It never
  // captures display pixels, DOM snapshots, other tabs, system audio or keys.
  function draw(frame,progress = 1) {
    const e = frame.event, web = current.meta.client === 'web';
    const style = getComputedStyle(canvas);
    const color = key => style.getPropertyValue('--' + key).trim();
    const ink = color('ink'), muted = color('muted'), accent = color('accent'), soft = color('soft');
    function rect(x,y,w,h,fill,r = 12) {
      ctx.fillStyle = fill;
      ctx.beginPath();
      ctx.roundRect(x,y,w,h,r);
      ctx.fill();
    }
    function write(text,x,y,width,fill = ink,size = 22,mono = false) {
      ctx.fillStyle = fill;
      ctx.font = (mono ? 'normal ' : '600 ') + size + 'px ' + (mono ? 'monospace' : 'system-ui');
      let s = String(text ?? '').slice(0,200).replace(/\s+/g,' ');
      if (ctx.measureText(s).width > width) {
        while (s && ctx.measureText(s+'…').width > width) s = s.slice(0,-1);
        s += '…';
      }
      ctx.fillText(s,x,y);
    }
    rect(0,0,1280,720,color('bg'),0);
    rect(0,0,1280,80,color('shell'),0);
    write('Маяк   /   '+client(current.meta),24,35,560,'#fff',26);
    write([current.meta.user,current.meta.database,current.session.slice(0,12)].filter(Boolean).join(' · '),24,64,570,'#bad0de',19);
    write(stamp(e),970,49,300,'#fff',21);
    rect(615,18,320,44,soft);
    write(desc(e),633,48,287,accent);
    const left = web ? 292 : 20;
    if (web) {
      rect(18,100,255,597,color('card'));
      write('Объекты',38,144,210,ink,25);
      rect(32,169,226,52,soft);
      write(frame.table ? (frame.tables?.[frame.table-1]?.name || 'Объект №'+frame.table) : 'Схемы и таблицы',46,203,202,accent,20);
      write('Транзакция',38,291,210,muted,21);
      write(frame.tx ? 'Открыта' : 'Нет открытой',38,328,210,ink);
      write('Страница '+(frame.page || 1),38,420,210,muted);
      if (frame.row) write('Строка '+frame.row,38,461,210,accent);
      write('Событие №'+e.seq,38,658,210,muted,18);
    }
    const w = 1260-left;
    rect(left,100,w,226,color('shell'));
    write(web ? 'SQL' : 'Обмен с клиентом',left+22,140,w-40,color('glow'),22);
    const sql = frame.sql || (e.kind === 'ui' ? 'Текст редактора не записывается' : 'Ожидание запроса');
    const lines = String(sql).slice(0,320).replace(/\s+/g,' ').match(/.{1,66}/gu) || [];
    lines.slice(0,3).forEach((line,i) => write(line,left+22,183+i*34,w-44,'#ecf2f5',23,true));
    if (frame.params) write(JSON.stringify(frame.params),left+22,297,w-44,'#bad0de',19,true);
    rect(left,345,w,352,color('card'));
    const result = frame.result;
    write([statuses[e.status],e.rule,e.message,result?.tag !== e.message && result?.tag,result && 'Строк '+(frame.rows || result.rows?.length || 0)].filter(Boolean).join(' · '),
      left+20,386,w-45,e.alert || e.kind === 'denied' ? '#d15c34' : accent);
    if (result?.columns?.length) {
      const columns = result.columns.slice(0,5), width = (w-72)/columns.length;
      rect(left+12,410,w-24,42,soft,6);
      columns.forEach((v,i) => write(v,left+60+i*width,439,width-12,accent,19,true));
      const first = ((frame.page || 1)-1)*25;
      const rows = (result.rows || []).slice(first,first+25);
      const offset = Math.min(Math.max(0,rows.length-6),frame.row ? Math.max(0,frame.row-first-3) :
        Math.round((frame.scroll || 0)*Math.max(0,rows.length-6)/1000));
      rows.slice(offset,offset+6).forEach((row,i) => {
        const rowNo = first+offset+i+1, y = 480+37*i;
        if (frame.row === rowNo) rect(left+12,y-26,w-24,35,soft,5);
        write(rowNo,left+18,y,35,muted,16);
        row.slice(0,columns.length).forEach((v,j) => write(v === null ? 'NULL' : v,left+60+j*width,y,width-14,v === null ? muted : ink,18,true));
      });
    } else write(result && result.affected !== undefined ? 'Изменено строк '+result.affected : 'Нет табличных данных',left+20,449,w-50,muted);
    if (web && frame.cursor) {
      const x = frame.cursor.x*1.28, y = frame.cursor.y*.72;
      ctx.save();
      ctx.translate(x,y);
      ctx.fillStyle = '#ffac324d';
      ctx.beginPath(); ctx.arc(0,0,22+16*progress,0,Math.PI*2); ctx.fill();
      ctx.fillStyle = '#fda52b'; ctx.strokeStyle = '#102335'; ctx.lineWidth = 3;
      ctx.beginPath(); ctx.moveTo(0,0); ctx.lineTo(3,35); ctx.lineTo(13,25); ctx.lineTo(24,43);
      ctx.lineTo(32,38); ctx.lineTo(22,21); ctx.lineTo(36,20); ctx.closePath(); ctx.fill(); ctx.stroke();
      ctx.restore();
    }
  }
  function seek(index,follow = true) {
    if (!frames[index]) return;
    timeline.querySelector('[aria-current]')?.removeAttribute('aria-current');
    position = index;
    let button = timeline.querySelector('[data-index="' + index + '"]');
    if (!button && follow) {
      const match = current.matches.indexOf(index);
      if (match !== -1) {
        renderPage(Math.floor(match/pageSize)*pageSize);
        button = timeline.children[match%pageSize];
      }
    }
    if (button) {
      button.setAttribute('aria-current','true');
      const top = button.getBoundingClientRect().top - timeline.getBoundingClientRect().top;
      if (follow && (top < 0 || top + button.offsetHeight > timeline.clientHeight)) timeline.scrollTop += top;
    }
    put('audit-position',(index+1) + ' / ' + frames.length);
    el('audit-seek').value = index;
    if (!current.remote) draw(frames[index]);
    detail(frames[index].event);
  }
  function pause() {
    clearTimeout(timer);
    timer = null;
    put('audit-play','Воспроизвести');
  }
  function play() {
    if (!frames.length || current?.remote) return;
    if (position === frames.length-1) seek(0);
    put('audit-play','Пауза');
    let start = performance.now();
    function tick() {
      const now = performance.now();
      const f = frames[position], next = frames[position+1];
      const gap = next ? Date.parse(next.event.at)-Date.parse(f.event.at) : 1500;
      const duration = Math.max(700,Math.min(4000,gap || 700))/Number(el('audit-speed').value);
      if (now-start >= duration) {
        if (!next) {
          pause();
          if (exportJob) {
            exportJob.complete = true;
            exportJob.recorder.stop();
          }
          return;
        }
        seek(position+1);
        start = now;
      } else if (f.cursor || exportJob) draw(f,(now-start)/duration);
      timer = setTimeout(tick,80);
    }
    tick();
  }
  function finishExport(job,save) {
    if (!job || job !== exportJob) return;
    exportJob = null;
    el('sql-sim-open').disabled=false;
    pause();
    if (job.recorder.state !== 'inactive') job.recorder.stop();
    job.stream.getTracks().forEach(track => track.stop());
    const ready = save && job.chunks.length && root.open && !disposed;
    if (ready) {
      const link = make('a','');
      link.download = 'mayak-db-' + current.session + '.webm';
      link.href = URL.createObjectURL(new Blob(job.chunks,{type:'video/webm'}));
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href),10000);
    }
    job.chunks.length = 0;
    for (const id of ['audit-play','audit-seek','audit-speed']) el(id).disabled = false;
    put('audit-export','Скачать WebM');
    put('audit-video-status',ready ? 'Экспорт завершён.' : save ? 'Браузер не записал видео. Повторите экспорт.' : 'Экспорт остановлен.');
  }
  function exportVideo() {
    if (!current || current.remote || !frames.length || exportJob || !canExport) return;
    pause();
    seek(0);
    let stream;
    try {
      stream = canvas.captureStream(15);
      const recorder = new MediaRecorder(stream,{mimeType:'video/webm',videoBitsPerSecond:1800000});
      el('sql-sim-open').disabled=true;
      const job = exportJob = {stream,recorder,chunks:[],complete:false};
      recorder.ondataavailable = event => {
        if (job === exportJob && event.data.size) job.chunks.push(event.data);
      };
      recorder.onstop = () => finishExport(job,job.complete);
      recorder.onerror = () => finishExport(job,false);
      for (const id of ['audit-play','audit-seek','audit-speed']) el(id).disabled = true;
      put('audit-video-status','Идёт запись видео. Оставьте вкладку открытой до завершения.');
      put('audit-export','Отменить экспорт');
      recorder.start(1000);
      play();
    } catch {
      finishExport(exportJob,false);
      stream?.getTracks().forEach(track => track.stop());
      put('audit-video-status','Браузер не смог записать видео WebM.');
    }
  }
  function ask(title,text,button,action) {
    pause();
    put('audit-confirm-title',title);
    put('audit-confirm-text',text);
    put('audit-apply',button);
    el('audit-apply').onclick = () => { confirm.close(); action(); };
    confirm.showModal();
  }
  async function stop(s) {
    if (!s || current !== s || !active.has(s.session)) return;
    el('audit-stop').disabled = true;
    try {
      await request(api + '/' + encodeURIComponent(s.session) + '/stop',true);
      if (current !== s) return;
      put('audit-status','Команда завершения отправлена.');
      await refresh();
    } catch {
      if (current === s) put('audit-status','Не удалось подтвердить завершение. Обновите список активных сеансов.');
    } finally { if (root.isConnected) el('audit-stop').disabled = false; }
  }
  function clearDetails() {
    finishExport(exportJob,false);
    pause();
    clearVideo();
    current = undefined;
    position = 0;
    frames = [];
    el('audit-content').hidden = true;
    el('audit-empty').hidden = false;
    el('audit-event-filter').value = '';
    el('audit-pages').hidden = true;
    put('audit-empty','Выберите сеанс или тревогу.');
    for (const id of ['audit-meta','audit-session','audit-timeline','audit-detail','audit-video-status']) el(id).replaceChildren();
    ctx.clearRect(0,0,canvas.width,canvas.height);
  }
  function close() {
    simulation.clear();
    confirm.close();
    el('audit-apply').onclick = null;
    clearDetails();
    summary = {};
    active.clear();
    el('audit-search').value = '';
    el('audit-list').replaceChildren();
    put('audit-status','');
    root.close();
  }
  function dispose() {
    if (disposed) return;
    disposed = true;
    clearInterval(poll);
    if (root.isConnected) {
      close();
      el('db-audit-open').hidden = true;
    }
  }

  for (const tab of root.querySelectorAll('[data-audit]')) tab.onclick = () => {
    group = tab.dataset.audit;
    el('audit-search').value = '';
    for (const other of tab.parentElement.children) other.setAttribute('aria-pressed',String(other === tab));
    list();
  };
  el('db-audit-open').hidden = false;
  el('db-audit-open').onclick = () => {
    root.showModal();
    refresh();
  };
  el('audit-search').oninput = list;
  el('audit-back').onclick = () => confirm.close();
  el('audit-close').onclick = close;
  root.oncancel = event => { event.preventDefault(); close(); };
  el('audit-refresh').onclick = () => {
    put('audit-status','');
    refresh();
    if (current) load(current);
  };
  el('audit-seek').oninput = event => {
    pause();
    seek(Number(event.target.value));
  };
  el('audit-play').onclick = () => timer ? pause() : play();
  el('audit-export').onclick = () => {
    if (exportJob) return finishExport(exportJob,false);
    ask('Сохранить видео сеанса?', 'Файл WebM может содержать SQL, параметры, результаты и персональные данные. Запись строится по событиям журнала.',
      'Скачать WebM',exportVideo);
  };
  el('audit-stop').onclick = () => {
    const s = current;
    ask('Завершить сеанс?', 'Соединение с базой закроется. Текущий запрос будет прерван, неподтверждённые изменения могут быть потеряны.',
      'Завершить',() => stop(s));
  };
  const poll = setInterval(refresh,10000);
  document.addEventListener('signedout',dispose);
  el('account')?.addEventListener('submit',close);
  document.addEventListener('visibilitychange',() => {
    if (disposed) return;
    if (document.hidden) {
      video.pause();
      pause();
      finishExport(exportJob,false);
    } else refresh();
  });
  window.addEventListener('pagehide',() => { if (!disposed) close(); });
  window.addEventListener('pageshow',refresh);
})();
