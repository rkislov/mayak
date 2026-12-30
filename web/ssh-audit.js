(() => {
  const el = key => document.getElementById('ssh-audit' + (key ? '-' + key : ''));
  const root = el(), open = el('open'), confirm = el('confirm'), screen = el('screen');
  const settings = document.getElementById('ssh-settings-open');
  const api = '/api/ssh-audit', pageSize = 100;
  const put = (id,text) => { el(id).textContent = text; };
  const labels = {open:'Подключение',resize:'Размер терминала',output:'Вывод',command:'Команда',denied:'Отказ',
    approval:'Согласование',observe:'Наблюдение',exit:'Выход',read:'Просмотр журнала',policy:'Изменение настроек',stop:'Завершение оператором',close:'Закрытие',login:'Вход',error:'Ошибка'};
  const clients = {web:'Веб-терминал',native:'SSH-клиент',ssh:'Меню SSH'};
  const states = {ok:'Успешно',running:'Выполняется',error:'Ошибка',denied:'Запрещено',guessed:'Предположительно',
    allowed:'Разрешено',completed:'Выполнено',interrupted:'Прервано',stopped:'Остановлено',connecting:'Подключение',
    verified:'TOTP подтверждён',waiting:'Ожидание аудитора',joined:'Аудитор в эфире',left:'Аудитор вышел',lost:'Прервано наблюдение',timeout:'Время истекло',
    approved:'Разрешено однократно',rejected:'Отклонено',cancelled:'Отменено',active:'Активен',pending:'Ожидание',unknown:'Неизвестно'};
  const dates = new Intl.DateTimeFormat('ru-RU',{dateStyle:'short',timeStyle:'medium'});
  const stamp = e => dates.format(new Date(e.at));
  const join = parts => parts.filter(Boolean).join(' · ');
  const action = e => e.kind==='policy' && e.rule==='simulation' ? 'Проверка политики на истории' :
    join([labels[e.kind] || e.kind,states[e.status],e.rule]);
  const target = e => [e.role,e.database].filter(Boolean).join('@');
  const warning = e => e.alert || e.kind === 'denied';
  const marker = e => e.kind !== 'input' && e.kind !== 'output';
  const administrative = e => e.kind === 'read' || e.kind === 'policy';
  const incomplete = e => e && e.kind !== 'close' && !administrative(e) && !active.has(e.session);
  const elapsed = ms => {
    const total = Math.floor(ms/1000);
    const two = n => String(n).padStart(2,'0');
    return (total>=3600 ? Math.floor(total/3600)+':' : '') + two(Math.floor(total/60)%60)+':'+two(total%60);
  };
  let group = 'sessions', summary, selection, checking, disposed = false, nextCheck = 0;
  let active = new Set(), requested;
  const notices = setupSSHNotices({attached:()=>selection?.token ? selection.id : '',openRequest});
  function openRequest(item) {
    if (disposed || document.hidden) return;
    if (item.kind==='approval' && selection?.token && selection.id===item.session) {
      load(selection);
      el('review').scrollIntoView({block:'nearest'});
      return;
    }
    // Never dismiss another modal or interrupt an observer to follow a link.
    if (selection?.token || document.querySelector('dialog[open]:not(#ssh-audit)')) return;
    if (!root.open) root.showModal();
    root.querySelector('[data-ssh-audit="sessions"]').click();
    requested = item;
    checking?.controller.abort();
    checking = null;
    refresh();
  }

  function node(tag,text,classes = '') {
    const n = document.createElement(tag);
    n.className = classes;
    n.textContent = text;
    return n;
  }
  function entry(title,caption,e) {
    const b = node('button','');
    b.dataset.kind = e.kind;
    b.dataset.warning = String(!!warning(e));
    b.append(node('bdi',title,'block text-sm font-medium'),node('span',caption,'block text-xs text-muted mt-1'));
    return b;
  }
  async function request(path,s,stop = false) {
    const timeout = AbortSignal.timeout(15000);
    const res = await fetch(api+path,{
      cache:'no-store',redirect:'error',
      signal:s ? AbortSignal.any([s.controller.signal,timeout]) : timeout,
      ...(s?.token ? {headers:{'X-Mayak-Observer':s.token}} : {}),
      ...(stop ? {method:'POST',headers:{'Content-Type':'application/json'},body:'{}'} : {})
    });
    if (res.status === 401) signedOut();
    if (res.status === 403 || (!path && res.status === 404)) dispose();
    if (res.status === 404 && s && s === selection) {
      reset();
      nextCheck = 0;
    }
    if (!res.ok) throw new Error();
    if (!stop) return res.json();
  }

  function list() {
    if (!summary) return;
    el('more').hidden = group === 'alerts' || !summary.next;
    el('more').disabled = !!summary.loading;
    put('more',summary.loading ? 'Загружаем…' : 'Показать ещё');
    const search = el('search').value.toLowerCase().trim();
    const box = el('list'), before = box.scrollTop;
    const fragment = document.createDocumentFragment();
    const items = group === 'alerts' ? summary.alerts : (summary.sessions || []).filter(e => administrative(e) === (group === 'reads'));
    for (const e of items || []) {
      const running = active.has(e.session);
      const title = join([group === 'alerts' && (e.rule || 'Тревога'),e.user,target(e)]);
      const state = administrative(e) ? action(e) : running ? ({'chat-waiting':'Ждёт решения в чате','chat-pending':'Операция на согласовании','chat-approved':'Вход согласован',waiting:'Ждёт аудитора',observing:'Под наблюдением',pending:'Ждёт согласования'})[summary.reviews?.[e.session]] || 'Активен' :
        group === 'sessions' && incomplete(e) ? 'Запись прервана' : 'Завершён';
      const metadata = !administrative(e) && !summary.content[e.session];
      const caption = join([state,metadata && 'Только события',clients[e.client],e.source,stamp(e)]);
      if (search && !join([title,caption,e.session,e.connection,e.message,e.rule,e.policy]).toLowerCase().includes(search)) continue;
      const button = entry(title || action(e),caption,e);
      button.dataset.review = summary.reviews?.[e.session] || '';
      button.dataset.active = String(running);
      button.setAttribute('aria-current',String(selection?.id === e.session && (group !== 'alerts' || selection?.jump === e.seq)));
      button.onclick = () => select(e);
      fragment.append(button);
    }
    if (!fragment.childNodes.length) fragment.append(node('p',search ? 'Ничего не найдено' :
      ({sessions:'Нет сеансов',alerts:'Тревог нет',reads:'Нет действий с журналом'})[group],'text-sm p-3 text-muted'));
    box.replaceChildren(fragment);
    box.scrollTop = before;
  }
  // The head moves while the dialog is open. Keep the oldest page's
  // cursor and prefer newer summaries when a session appears twice.
  function merge(newer,older) {
    const seen = new Set();
    return [...(newer || []),...(older || [])].filter(e => {
      if (seen.has(e.session)) return false;
      seen.add(e.session);
      return true;
    });
  }
  async function more() {
    const current = summary;
    if (!current?.next || current.loading || group === 'alerts') return;
    current.loading = true;
    el('more').disabled = true;
    put('more','Загружаем…');
    put('status','');
    try {
      const page = await request('?before='+encodeURIComponent(current.next),current);
      if (current !== summary) return;
      if (page.access !== current.access) {
        reset();
        nextCheck = 0;
        refresh();
        return;
      }
      Object.assign(current.content,page.content);
      if (page.next && page.next === current.next) throw new Error();
      current.sessions = merge(current.sessions,page.sessions);
      current.next = page.next;
      current.paged = true;
    } catch {
      if (current === summary) put('status','Не удалось загрузить предыдущие записи. Повторите попытку.');
    } finally {
      current.loading = false;
      if (current === summary) list();
    }
  }
  async function refresh() {
    if (checking || disposed || document.hidden) return;
    const check = checking = {controller:new AbortController()};
    try {
      const data = await request('',check);
      if (checking !== check || disposed || !root.isConnected) return;
      notices.enable(data.full===true);
      const count = data.alerts?.length || 0;
      open.hidden = false;
      open.dataset.warning = String(count > 0);
      put('count','Тревоги · '+count);
      if (!root.open) return;
      settings.hidden = data.manage !== true;
      if (settings.hidden) settings.dispatchEvent(new Event('accesslost'));
      put('alerts',count || '');
      root.querySelector('[data-ssh-audit="reads"]').hidden = !data.canStop;
      put('mode',data.full ? 'Записи назначенных серверов' : 'Только сведения о событиях');
      // A partial revocation leaves full=true. Purge old pages, active
      // terminal output and in-flight reads when the authorized set changes.
      if (summary && summary.access !== data.access) {
        settings.dispatchEvent(new Event('accesslost'));
        summary.controller.abort();
        summary = null;
        clear();
      }
      const s = selection;
      const wasActive = s && active.has(s.id);
      active = new Set(data.active || []);
      summary ??= {controller:new AbortController(),access:data.access,content:{},next:data.next};
      Object.assign(summary.content,data.content);
      summary.canStop = data.canStop !== false;
      summary.reviews = data.reviews || {};
      summary.requests = data.chatRequests || {};
      if (!summary.canStop && !selection?.token) confirm.close();
      if (!summary.paged && !summary.next) summary.next = data.next;
      summary.sessions = merge(data.sessions,summary.sessions);
      summary.alerts = data.alerts;
      list();
      if (requested) {
        const {session:id,kind} = requested;
        requested = null;
        const entry = data.sessions?.find(e=>e.session===id);
        if (entry && data.content[id] && (kind==='approval' || ['waiting','chat-waiting'].includes(data.reviews[id])) && active.has(id)) {
          select(entry);
          return;
        }
        put('status','Запрос уже принят, завершён или недоступен.');
      }
      if (s) {
        controls(s);
        if (wasActive && !active.has(s.id)) {
          s.final = true;
          load(s);
        }
      }
    } catch {
      if (!disposed && checking === check) {
        put('count','Нет связи');
        if (root.open) put('status','Не удалось обновить журнал. Повторяем запрос…');
      }
    } finally {
      if (checking === check) {
        checking = null;
        nextCheck = Date.now() + (root.open ? 2500 : 8000);
      }
    }
  }

  function clear() {
    expand(false);
    if (selection) {
      pause(selection);
      selection.controller.abort();
      selection.observer?.disconnect();
      selection.term?.dispose();
      selection = null;
    }
    confirm.close();
    el('apply').onclick = null;
    el('filter').value = '';
    el('stop').hidden = true;
    el('stop').disabled = false;
    el('content').hidden = el('pages').hidden = el('player').hidden = true;
    el('empty').hidden = false;
    for (const id of ['screen','timeline','detail','info','status','session','meta','position','size','state']) el(id).replaceChildren();
    put('prompt','Выберите сеанс или тревогу.');
  }
  function select(e,history = false) {
    if (selection?.token && selection.id === e.session) return;
    clear();
    const s = selection = {id:e.session,meta:e,controller:new AbortController(),full:history || !!summary.content[e.session],history,
      events:[],markers:[],start:0,time:0,duration:0,drawn:-1,want:-1,selected:-1,
      jump:history || group === 'alerts' ? e.seq : null,live:!history && group !== 'alerts' && active.has(e.session)};
    list();
    put('prompt','Загружаем события…');
    load(s);
  }

  async function load(s) {
    if (s !== selection || s.loading || !root.open || document.hidden) return;
    s.loading = true;
    const first = s.events.length === 0;
    const final = s.final;
    try {
      const catchup = !!s.catchup;
      let after = catchup ? 0 : s.after || 0, proof;
      const added = [];
      if (!s.id || s.id === '.' || s.id === '..') added.push(s.meta);
      else {
        for (;;) {
          const page = await request('/'+encodeURIComponent(s.id)+'?after='+after,s);
          if (selection !== s) return;
          for (const event of page.events || []) {
            if (event.session !== s.id || !Number.isSafeInteger(event.seq) || event.seq <= after || !Number.isFinite(Date.parse(event.at))) throw new Error();
            if (!s.full) delete event.data;
            after = event.seq;
            if (catchup && event.seq <= (s.after || 0)) continue;
            // Input packets contain byte counts only. Keep the sequence
            // cursor, but never turn individual keystrokes into markers.
            if (event.kind !== 'input' && (s.full || event.kind !== 'output')) added.push(event);
          }
          if (!page.more) { proof = page.proof; break; }
          if (!page.events?.length) throw new Error();
        }
      }
      if (catchup) s.catchup = false;
      s.after = after;
      if (final) s.final = false;
      if (!added.length && !first) {
        if (final && s.live) pause(s);
        await heartbeat(s,proof);
        return;
      }
      for (const e of added) {
        s.origin ??= Date.parse(e.at);
        s.duration = Math.max(s.duration,Date.parse(e.at)-s.origin);
        e.offset = s.duration;
        e.index = s.events.length;
        if (marker(e)) {
          e.ordinal = s.markers.length;
          s.markers.push(e);
        }
        e.marker = s.markers.at(-1);
        s.events.push(e);
        if (e.kind === 'open') s.mode = e.data?.mode;
        if (e.kind === 'output' && e.data?.bytes) s.output ??= e;
      }
      if (!s.events.length) return put('prompt','Для этого сеанса нет событий.');
      put('status','');
      if (first && s.history) {
        s.meta = s.events[0];
        if (!s.events.find(e => e.seq === s.jump)?.data) throw new Error();
      }
      put('session',join([s.meta.user,target(s.meta)]) || action(s.meta));
      put('meta',join([clients[s.meta.client],s.meta.source,s.meta.policy && 'Политика '+s.meta.policy,
        s.mode === 'controlled' ? 'Строгий режим' : s.mode === 'interactive' && 'Интерактивный режим',stamp(s.events[0])]));
      el('content').hidden = false;
      el('empty').hidden = true;
      el('seek').max = s.duration;
      el('seek').disabled = !s.duration;
      if (first || added.some(marker)) timeline(s);
      if (s.full && !administrative(s.meta) && (s.output || active.has(s.id)) && !s.term && !s.failed) {
        try {
          const library = await import('/xterm.min.js');
          if (selection !== s) return;
          s.Terminal = library.Terminal;
          el('player').hidden = false;
          setup(s);
          s.observer = new ResizeObserver(() => fit(s));
          s.observer.observe(el('viewport'));
        } catch { if (selection === s) failPlayer(s); }
      }
      if (!s.failed) put('info',s.meta.kind === 'policy' ? 'История изменений настроек аудита SSH.' :
        s.meta.kind === 'read' ? 'События доступа к журналу.' : !s.full ?
        'Запись терминала и текст команд доступны только с правом просмотра содержимого.' :
        !s.output ? 'Нет записанного вывода терминала.' : s.mode === 'controlled' ? 'Ввод в терминал недоступен. Оператор может запускать команды из утверждённого списка.' :
        'Только просмотр. Команды, определённые по выводу терминала, помечены как предположительные.');
      if (first) {
        const e = s.events.find(item => item.seq === s.jump) || (s.live ? s.events.at(-1) : s.output || s.events[0]);
        seek(s,e.offset,e.index);
        if (matchMedia('(max-width:1023px)').matches) el('inspector').scrollIntoView();
      } else if (s.live) seek(s,s.duration,s.events.length-1);
      if (final && s.live) pause(s);
      controls(s);
      await heartbeat(s,proof);
    } catch {
      if (selection === s) {
        pause(s);
        put('status','Не удалось получить события SSH. Обновите журнал.');
      }
    } finally { s.loading = false; }
  }

  function details(s,e) {
    if (!e || s.selected === e.index) return;
    s.selected = e.index;
    const box = el('detail');
    box.replaceChildren(node('p',join([stamp(e),'№'+e.seq,action(e),e.alert && 'Тревога']),'text-accent font-medium'));
    if (s.full && e.data?.command) box.append(node('pre',e.data.command));
    if (e.message) box.append(node(e.kind === 'policy' ? 'pre' : 'p',e.message));
    const extra = join([e.source,e.policy && 'Политика '+e.policy,e.data?.target,e.data?.auth,
      e.data?.cols && e.data?.rows && e.data.cols+' × '+e.data.rows,
      !e.message && Number.isInteger(e.data?.code) && 'Код выхода '+e.data.code]);
    if (extra) box.append(node('p',extra,'text-muted text-xs'));
    if (!el('filter').value && (e.ordinal < s.start || e.ordinal >= s.start+pageSize)) {
      s.start = Math.floor(e.ordinal/pageSize)*pageSize;
      timeline(s);
    }
    const selected = el('timeline').querySelector('[aria-current]');
    selected?.removeAttribute('aria-current');
    const next = el('timeline').querySelector('[data-index="'+e.index+'"]');
    next?.setAttribute('aria-current','true');
    if (next) {
      const box = el('timeline');
      const top = next.getBoundingClientRect().top - box.getBoundingClientRect().top;
      if (top < 0 || top + next.offsetHeight > box.clientHeight) box.scrollTop += top;
    }
  }

  function timeline(s,reset = false) {
    const search = el('filter').value.toLowerCase().trim();
    const entries = s.markers.filter(e => !search ||
      join([action(e),e.message,e.data?.command,e.policy,e.source,stamp(e)]).toLowerCase().includes(search));
    if (reset) s.start = 0;
    const box = el('timeline'), before = reset ? 0 : box.scrollTop;
    const end = Math.min(entries.length,s.start+pageSize);
    el('pages').hidden = entries.length <= pageSize;
    el('prev').disabled = s.start === 0;
    el('next').disabled = end === entries.length;
    put('range',(s.start+1)+'–'+end+' из '+entries.length);
    const fragment = document.createDocumentFragment();
    for (const e of entries.slice(s.start,end)) {
      const title = e.kind === 'exit' ? 'Результат' + (Number.isInteger(e.data?.code) ? ' · '+e.data.code : '') :
        s.full && e.kind !== 'close' && e.data?.command || labels[e.kind] || e.kind;
      const button = entry(title,join([elapsed(e.offset),states[e.status],e.rule]),e);
      button.dataset.index = e.index;
      if (s.selected === e.index) button.setAttribute('aria-current','true');
      button.onclick = () => {
        if (s.token) return;
        pause(s);
        seek(s,e.offset,e.index);
        if (matchMedia('(max-width:1023px)').matches) el('inspector').scrollIntoView();
      };
      fragment.append(button);
    }
    if (!fragment.childNodes.length) fragment.append(node('p','Ничего не найдено','text-muted text-sm p-3'));
    box.replaceChildren(fragment);
    box.scrollTop = before;
  }

  // A replay never connects to the SSH service and has no data or binary
  // handlers. Keep the recorded grid size independent of the viewer's width.
  function setup(s) {
    s.term?.dispose();
    screen.replaceChildren();
    const style = getComputedStyle(screen);
    const term = s.term = new s.Terminal({
      cols:80,rows:24,disableStdin:true,logLevel:'off',cursorBlink:false,scrollback:0,
      fontFamily:'Menlo, Consolas, monospace',fontSize:12,linkHandler:{activate(){}},
      theme:{background:style.getPropertyValue('--shell').trim(),foreground:'#ecf2f5',cursor:style.getPropertyValue('--glow').trim()}
    });
    for (const id of [0,1,2,8,52]) term.parser.registerOscHandler(id,() => true);
    term.parser.registerCsiHandler({final:'t'},() => true);
    term.open(screen);
    s.drawn = -1;
    fit(s);
  }
  function fit(s) {
    if (selection !== s || !s.term) return;
    const {cols,rows,options} = s.term;
    const available = el('viewport').clientWidth - 24;
    const size = s.zoom || Math.max(s.fitWidth ? 9 : 12,Math.min(16,Math.floor(available / (.63*cols))));
    if (options.fontSize !== size) options.fontSize = size;
    put('size',cols+' × '+rows);
    put('fit',size+' px');
    el('smaller').disabled = size <= 9;
    el('larger').disabled = size >= 24;
  }
  function zoom(delta) {
    const s = selection;
    if (!s?.term) return;
    s.zoom = delta ? Math.max(9,Math.min(24,s.term.options.fontSize + delta)) : 0;
    s.fitWidth = !delta;
    fit(s);
  }
  function expand(on) {
    el('layout').classList.toggle('expanded',on);
    for (const aside of el('layout').querySelectorAll('aside')) aside.hidden = on;
    const button = el('expand');
    button.setAttribute('aria-pressed',String(on));
    button.title = on ? 'Свернуть запись' : 'Развернуть запись';
    button.setAttribute('aria-label',button.title);
  }
  function failPlayer(s) {
    expand(false);
    s.failed = true;
    pause(s);
    s.observer?.disconnect();
    s.term?.dispose();
    s.term = null;
    screen.replaceChildren();
    el('player').hidden = true;
    put('info','Не удалось воспроизвести терминал. Хронология доступна ниже.');
  }
  // Serialize writes and resizes, including when a newer seek supersedes a
  // pending frame. A backwards seek needs a fresh UTF-8 and ANSI parser.
  function draw(s) {
    if (selection !== s || !s.term || s.busy) return;
    try {
      if (s.want < s.drawn) setup(s);
      while (s.drawn < s.want) {
        const e = s.events[++s.drawn];
        if ((e.kind === 'open' || e.kind === 'resize') && e.data?.cols && e.data?.rows) {
          const {cols,rows} = e.data;
          if (![cols,rows].every(n => Number.isInteger(n) && n > 0 && n <= 1000)) throw new Error();
          s.term.resize(cols,rows);
          fit(s);
        }
        if (e.kind !== 'output' || !e.data?.bytes) continue;
        let bytes = atob(e.data.bytes);
        while (s.drawn < s.want && bytes.length < 131072) {
          const next = s.events[s.drawn+1];
          if (next.kind !== 'output' || !next.data?.bytes) break;
          bytes += atob(next.data.bytes);
          s.drawn++;
        }
        s.busy = true;
        s.term.write(Uint8Array.from(bytes,c => c.charCodeAt(0)),() => {
          s.busy = false;
          draw(s);
        });
        return;
      }
    } catch { failPlayer(s); }
  }
  function controls(s) {
    reviewControls(s);
    const running = active.has(s.id);
    el('interrupted').hidden = !incomplete(s.events.at(-1));
    el('stop').hidden = !!s.token || !running || administrative(s.meta) || !summary?.canStop;
    el('live').hidden = !running;
    el('live').setAttribute('aria-pressed',String(!!s.live));
    put('live',s.live ? 'В эфире' : 'К эфиру');
    put('play',s.playing || s.live ? 'Пауза' : 'Воспроизвести');
    put('state',s.live ? 'Наблюдение в реальном времени' : s.playing ? 'Воспроизведение' : 'Запись на паузе');
    put('position',elapsed(s.time)+' / '+elapsed(s.duration));
  }
  function seek(s,time,index) {
    if (!s?.events.length || s !== selection) return;
    s.time = Math.min(s.duration,Math.max(0,time));
    if (index === undefined) {
      let lo = 0, hi = s.events.length;
      while (lo < hi) {
        const mid = Math.floor((lo+hi)/2);
        if (s.events[mid].offset <= s.time) lo = mid+1;
        else hi = mid;
      }
      index = Math.max(0,lo-1);
    }
    s.want = index;
    el('seek').value = Math.floor(s.time);
    put('position',elapsed(s.time)+' / '+elapsed(s.duration));
    details(s,s.events[index].marker);
    draw(s);
  }
  function pause(s) {
    clearTimeout(s.timer);
    release(s);
    s.playing = s.live = false;
    controls(s);
  }
  function play(s) {
    if (s.token) return;
    if (s.playing || s.live) return pause(s);
    if (s.time >= s.duration) seek(s,0);
    s.playing = true;
    controls(s);
    let last = performance.now();
    function tick() {
      if (selection !== s || !s.playing) return;
      const now = performance.now();
      seek(s,s.time+(now-last)*Number(el('speed').value));
      last = now;
      if (s.time >= s.duration) return pause(s);
      s.timer = setTimeout(tick,40);
    }
    tick();
  }

  function resetFactor() {
    el('enroll').hidden = el('mfa').hidden = true;
    put('secret','');
    el('code').value = '';
    el('qr').getContext('2d').clearRect(0,0,240,240);
  }
  async function review(s,action,fields = {}) {
    const leaving = action === 'leave';
    const res = await fetch(api+'/'+encodeURIComponent(s.id)+'/review',{
      method:'POST',cache:'no-store',redirect:'error',keepalive:leaving,
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({action,token:s.token || '',...fields}),
      signal:leaving ? undefined : AbortSignal.any([s.controller.signal,AbortSignal.timeout(6000)])
    });
    if (res.status === 401) signedOut();
    if (!res.ok) throw new Error(res.status === 422 ? 'Проверьте код. Для следующего входа дождитесь нового кода.' :
      res.status === 429 ? 'Слишком много попыток. Повторите через минуту.' :
      res.status === 409 ? 'Запрос завершён или уже обработан.' : 'Не удалось подтвердить действие аудитора.');
    return res.json();
  }
  function release(s) {
    if (s.token) review(s,'leave').catch(() => {});
    s.token = s.pending = null;
    resetFactor();
    el('decision').hidden = el('review').hidden = true;
    put('command','');
    put('review-error','');
  }
  function reviewControls(s) {
    if (s !== selection) return;
    const state = active.has(s.id) && summary?.reviews?.[s.id];
    const attached = !!s.token;
    el('review').hidden = !state;
    for (const id of ['seek','play','live']) el(id).disabled = attached || (id==='seek' && !s.duration);
    if (!state) {
      if (attached || !el('mfa').hidden) release(s);
      return;
    }
    const waiting = state === 'waiting' && !attached;
    const chat = state.startsWith('chat-');
    if (!waiting && !el('mfa').hidden) resetFactor();
    put('review-title',chat ? (state==='chat-approved'?'Подключение согласовано':'Согласование в мессенджере') : attached ? 'Вы наблюдаете за сеансом' : waiting ? 'Требуется независимый аудитор' :
      state === 'self' ? 'Это ваш сеанс' : 'Аудитор уже присоединился');
    put('review-note',chat ? (summary.requests?.[s.id] || (state==='chat-waiting' ?
      'Подтвердите или отклоните вход в личном чате с ботом. Просмотр запроса не продлевает срок.' :
      'Без обязательного эфира. Операции согласовывает ведущий аудитор в личном чате.')) : attached ? 'Оставайтесь в эфире. При уходе со страницы или потере связи сеанс завершится.' :
      state === 'self' ? 'Нельзя наблюдать за собственным сеансом в роли аудитора.' :
      waiting ? 'Подключение к серверу ждёт подтверждения. Для начала откройте эфир и введите код TOTP.' :
      'Согласовать запуск может только принявший сеанс аудитор.');
    el('prepare').hidden = !waiting || !el('mfa').hidden || !s.live || !s.term || s.failed;
    el('leave').hidden = !attached;
    const pending = attached && s.pending;
    el('decision').hidden = !pending;
    if (pending) {
      put('command',pending.command);
      put('deadline','Решение до '+new Date(pending.expires).toLocaleTimeString('ru-RU'));
    }
    el('approve').disabled = el('reject').disabled = !!s.deciding || !pending;
  }
  el('prepare').onclick = async () => {
    const s = selection;
    if (!s?.live || !s.term || s.token) return;
    el('prepare').disabled = true;
    put('review-error','');
    try {
      const data = await review(s,'prepare');
      if (s!==selection || !s.live) return;
      if (data.secret) {
        const png = Uint8Array.from(atob(data.qr),c=>c.charCodeAt(0));
        const bitmap = await createImageBitmap(new Blob([png],{type:'image/png'}));
        if (s!==selection || !s.live) { bitmap.close(); return; }
        el('qr').getContext('2d').drawImage(bitmap,0,0);
        bitmap.close();
        put('secret',data.secret);
        el('enroll').hidden = false;
      }
      el('mfa').hidden = false;
      reviewControls(s);
      el('code').focus();
    } catch (e) {
      if (s===selection) put('review-error',e.message);
    } finally { el('prepare').disabled = false; }
  };
  el('mfa').onsubmit = async event => {
    event.preventDefault();
    const s = selection;
    if (!s?.live || s.token || document.hidden || !s.term || s.failed || el('join').disabled) return;
    el('join').disabled = true;
    put('review-error','');
    const code = el('code').value;
    el('code').value = '';
    try {
      const data = await review(s,'join',{code});
      s.token = data.token;
      s.catchup = true;
      if (s!==selection || !s.live || document.hidden || !s.term || s.failed) {
        review(s,'leave').catch(()=>{});
        return;
      }
      resetFactor();
      controls(s);
      load(s);
    } catch (e) {
      if (s===selection) put('review-error',e.message);
    } finally { el('join').disabled = false; }
  };
  async function heartbeat(s,proof) {
    if (!proof) return;
    const until = performance.now()+1250;
    while (s===selection && s.token && s.busy && performance.now()<until)
      await new Promise(resolve => setTimeout(resolve,25));
    if (!s.token || s!==selection || !s.live || !s.term || s.failed || document.hidden || s.busy || s.drawn < s.want) return;
    const data = await review(s,'pulse',{proof});
    if (s!==selection || !s.token || s.deciding) return;
    s.pending = data.pending?.id !== s.decided ? data.pending : null;
    if (summary?.reviews) {
      const current = s.pending ? 'pending' : 'observing';
      if (summary.reviews[s.id] !== current) { summary.reviews[s.id] = current; list(); }
    }
    reviewControls(s);
  }
  async function decide(approve) {
    const s = selection;
    if (!s?.token || !s.pending || s.deciding || !s.live || document.hidden) return;
    const request = s.pending.id;
    s.deciding = true;
    reviewControls(s);
    try {
      await review(s,approve?'approve':'reject',{request});
      s.decided = request;
      if (selection===s) put('review-error',approve?'Разрешён один запуск.':'Запрос отклонён.');
    } catch (e) {
      if (selection===s) put('review-error',e.message);
    } finally {
      s.pending = null;
      s.deciding = false;
      reviewControls(s);
    }
  }
  el('approve').onclick = () => decide(true);
  el('reject').onclick = () => decide(false);
  el('leave').onclick = () => {
    const s = selection;
    if (!s?.token) return;
    put('confirm-text','Ваш уход завершит сеанс оператора. Уже запущенная программа может продолжить работу на сервере.');
    el('apply').onclick = () => { confirm.close(); if (s===selection) pause(s); };
    confirm.showModal();
  };

  async function stop(s) {
    if (s !== selection || !summary?.canStop || !active.has(s.id)) return;
    el('stop').disabled = true;
    try {
      await request('/'+encodeURIComponent(s.id)+'/stop',s,true);
      if (s !== selection) return;
      put('status','Команда завершения отправлена.');
      refresh();
    } catch {
      if (s === selection) put('status','Не удалось подтвердить завершение. Обновите журнал и проверьте сеанс.');
    } finally { if (s === selection) el('stop').disabled = false; }
  }
  function reset() {
    requested = null;
    checking?.controller.abort();
    checking = null;
    clear();
    el('search').value = '';
    el('list').replaceChildren();
    active.clear();
    el('more').hidden = true;
    summary?.controller.abort();
    summary = null;
    settings.hidden = true;
  }
  function close() {
    settings.dispatchEvent(new Event('accesslost'));
    reset();
    root.close();
  }
  function dispose() {
    if (disposed) return;
    disposed = true;
    notices.stop();
    clearInterval(poll);
    if (root.isConnected) close();
    open.hidden = true;
  }
  function update() {
    if (disposed || document.hidden) return;
    if (Date.now() >= nextCheck) refresh();
    if (root.open && selection && (selection.final || active.has(selection.id))) load(selection);
  }
  for (const tab of root.querySelectorAll('[data-ssh-audit]')) tab.onclick = () => {
    group = tab.dataset.sshAudit;
    for (const t of tab.parentElement.children) t.setAttribute('aria-pressed',String(t === tab));
    el('search').value = '';
    list();
  };
  open.onclick = () => { root.showModal(); refresh(); };
  settings.addEventListener('click',() => { if (selection) pause(selection); });
  const backToReport = document.getElementById('ssh-sim-return');
  settings.addEventListener('playexample',event => {
    const {session,seq,access} = event.detail;
    if (disposed || !root.open || settings.hidden || selection?.token ||
        summary?.access !== access || !/^[0-9a-f]{32}$/.test(session) || !Number.isSafeInteger(seq)) return;
    event.preventDefault();
    root.querySelector('[data-ssh-audit="sessions"]').click();
    select({session,seq},true);
  });
  document.addEventListener('sshsettingssaved',() => {
    if (disposed || !root.isConnected) return;
    // Saving can remove the current reviewer's own access. Drop the
    // recording and all in-flight requests before rechecking privileges.
    reset();
    nextCheck = 0;
    refresh();
  });
  el('more').onclick = more;
  el('smaller').onclick = () => zoom(-1);
  el('larger').onclick = () => zoom(1);
  el('fit').onclick = () => zoom(0);
  el('expand').onclick = () => expand(!el('layout').classList.contains('expanded'));
  el('search').oninput = list;
  el('filter').oninput = () => { if (selection) timeline(selection,true); };
  el('prev').onclick = () => { selection.start -= pageSize; timeline(selection); };
  el('next').onclick = () => { selection.start += pageSize; timeline(selection); };
  el('play').onclick = () => play(selection);
  el('seek').oninput = e => { pause(selection); seek(selection,Number(e.target.value)); };
  el('live').onclick = () => {
    const s = selection;
    if (!s || !active.has(s.id)) return;
    pause(s);
    s.live = true;
    seek(s,s.duration,s.events.length-1);
    controls(s);
    load(s);
  };
  el('stop').onclick = () => {
    const s = selection;
    if (!s || !summary?.canStop || !active.has(s.id)) return;
    put('confirm-text',join([s.meta.user,target(s.meta)]) + '. Подключение будет закрыто. Текущая операция может прерваться.');
    el('apply').onclick = () => { confirm.close(); stop(s); };
    confirm.showModal();
  };
  el('back').onclick = () => confirm.close();
  function leave() {
    if (!backToReport.hidden) backToReport.click();
    else close();
  }
  el('close').onclick = leave;
  root.oncancel = e => { e.preventDefault(); leave(); };
  el('refresh').onclick = () => { refresh(); if (selection) load(selection); };
  const poll = setInterval(update,1000);
  document.addEventListener('signedout',dispose);
  document.getElementById('account')?.addEventListener('submit',close);
  document.addEventListener('visibilitychange',() => {
    if (disposed) return;
    if (document.hidden && selection) pause(selection);
    if (!document.hidden) refresh();
  });
  window.addEventListener('pagehide',() => { if (!disposed) close(); });
  window.addEventListener('pageshow',refresh);
})();
