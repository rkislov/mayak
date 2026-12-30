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
  const ctx = canvas.getContext('2d');
  const kinds = {open:'Подключение',close:'Закрытие',query:'Запрос',reply:'Ответ',prepare:'Подготовка',denied:'Отказ',
    client:'Клиент',ui:'Действие',read:'Чтение',stop:'Завершение',login:'Вход'};
  const actions = {click:'Щелчок',select:'Выделение',table:'Выбор объекта',execute:'Запуск SQL',page:'Страница',
    begin:'Начало транзакции',commit:'Подтверждение',rollback:'Откат',cancel:'Отмена',scroll:'Прокрутка',edit:'Редактирование'};
  const statuses = {ok:'Успешно',denied:'Запрещено',error:'Ошибка',running:'Выполняется',unknown:'Исход неизвестен'};
  const desc = e => e.kind === 'ui' ? (actions[e.data?.action] || 'Действие') +
    (e.data?.index && ['table','page','select'].includes(e.data.action) ? ' №' + e.data.index : '') : kinds[e.kind] || e.kind;
  const stamp = e => new Date(e.at).toLocaleString('ru-RU');
  const client = e => e.kind === 'read' ? 'Просмотр записей' : e.client === 'web' ? 'SQL-редактор' : e.client === 'ssh' ? 'Меню SSH' : 'Внешний клиент';
  const engine = e => e.protocol ? protocolName(e.protocol) : 'СУБД';
  const api = '/api/db-audit';
  const canExport = typeof canvas.captureStream === 'function' && typeof MediaRecorder !== 'undefined' &&
    MediaRecorder.isTypeSupported('video/webm');
  let summary = {}, group = 'sessions', current, active = new Set(), checking = false, disposed = false;
  let frames = [], position = 0, timer, exportJob;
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
    current = {session:e.session,meta:e,events:[],jump:alert ? e.seq : null};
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
      if (!incoming.length && s.events.length) return;
      for (const e of incoming) s.events.push(e);
      if (!s.events.length) {
        put('audit-empty','Для этого сеанса нет событий.');
        return;
      }
      const first = !frames.length;
      appendFrames(incoming);
      filterEvents();
      el('audit-empty').hidden = true;
      el('audit-content').hidden = false;
      el('audit-stop').hidden = !active.has(s.session);
      put('audit-session',[s.meta.user,s.meta.database].filter(Boolean).join(' · '));
      put('audit-meta',[engine(s.meta),client(s.meta),s.meta.role,s.meta.connection].filter(Boolean).join(' · '));
      el('audit-seek').max = frames.length-1;
      el('audit-play').disabled = frames.length === 0;
      el('audit-export').disabled = !canExport;
      if (!canExport) put('audit-video-status','В этом браузере нет записи WebM.');
      const next = first ? Math.max(0,frames.findIndex(f => f.event.seq === s.jump)) : position;
      seek(next);
      if (first && matchMedia('(max-width:1023px)').matches) el('audit-inspector').scrollIntoView();
    } catch {
      if (current === s) put('audit-status','Не удалось получить хронологию. Выберите сеанс повторно.');
    } finally { s.loading = false; }
  }
  function filterEvents() {
    const needle = el('audit-event-filter').value.trim().toLowerCase();
    const nodes = el('audit-timeline').children;
    for (let i=0; i<frames.length; i++) {
      const e = frames[i].event;
      nodes[i].hidden = !!needle && ![e.sql,e.data?.sql,e.message,e.rule,desc(e),statuses[e.status],stamp(e)].join(' ').toLowerCase().includes(needle);
    }
  }
  el('audit-event-filter').oninput = filterEvents;
  function appendFrames(events) {
    const timeline = el('audit-timeline');
    for (const e of events) {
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
      const i = frames.length;
      frames.push(frame);
      const button = item(desc(e),[stamp(e),statuses[e.status],e.rule].filter(Boolean).join(' · '),e.alert || e.kind === 'denied');
      button.onclick = () => {
        if (exportJob) return;
        pause();
        seek(i);
        if (matchMedia('(max-width:1023px)').matches) el('audit-inspector').scrollIntoView();
      };
      timeline.append(button);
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
    const fields = [stamp(e),'№' + e.seq,desc(e),statuses[e.status],e.alert && 'Тревога',e.rule && 'Правило ' + e.rule];
    box.replaceChildren(make('p',fields.filter(Boolean).join(' · '),'font-medium text-accent'));
    if (e.message && e.message !== data.tag) box.append(make('p',e.message));
    if (e.sql) box.append(make('strong','Шаблон SQL'),make('pre',e.sql));
    if (data.sql && data.sql !== e.sql) box.append(make('strong','SQL'),make('pre',data.sql));
    if (data.params != null) box.append(make('strong','Параметры'),make('pre',JSON.stringify(data.params,null,2)));
    if (e.kind === 'ui') box.append(make('p','Координаты ' + data.x + ' × ' + data.y + ' из 1000'));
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
  function seek(index) {
    if (!frames[index]) return;
    const timeline = el('audit-timeline');
    timeline.children[position]?.removeAttribute('aria-current');
    position = index;
    const button = timeline.children[index];
    button.setAttribute('aria-current','true');
    const top = button.getBoundingClientRect().top - timeline.getBoundingClientRect().top;
    if (top < 0 || top + button.offsetHeight > timeline.clientHeight) timeline.scrollTop += top;
    put('audit-position',(index+1) + ' / ' + frames.length);
    el('audit-seek').value = index;
    draw(frames[index]);
    detail(frames[index].event);
  }
  function pause() {
    clearTimeout(timer);
    timer = null;
    put('audit-play','Воспроизвести');
  }
  function play() {
    if (!frames.length) return;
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
    if (!current || !frames.length || exportJob || !canExport) return;
    pause();
    seek(0);
    let stream;
    try {
      stream = canvas.captureStream(15);
      const recorder = new MediaRecorder(stream,{mimeType:'video/webm',videoBitsPerSecond:1800000});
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
    current = undefined;
    position = 0;
    frames = [];
    el('audit-content').hidden = true;
    el('audit-empty').hidden = false;
    el('audit-event-filter').value = '';
    put('audit-empty','Выберите сеанс или тревогу.');
    for (const id of ['audit-meta','audit-session','audit-timeline','audit-detail','audit-video-status']) el(id).replaceChildren();
    ctx.clearRect(0,0,canvas.width,canvas.height);
  }
  function close() {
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
  document.addEventListener('visibilitychange',() => {
    if (disposed) return;
    if (document.hidden) {
      pause();
      finishExport(exportJob,false);
    } else refresh();
  });
  window.addEventListener('pagehide',() => { if (!disposed) close(); });
  window.addEventListener('pageshow',refresh);
})();
