// The inbox is a projection of live requests, never a source of approvals.
// All actions still go through the authenticated audit view.
function setupSSHNotices({attached, openRequest}) {
  const el = key => document.getElementById('ssh-alerts'+(key ? '-'+key : ''));
  const box = el(), toggle = el('desktop'), buttons = [el('open'),el('audit')];
  const profile = document.getElementById('principal').dataset.account;
  const endpoint = '/api/ssh-audit/notices', key = 'mayak.ssh.notifications.'+profile;
  const title = document.title, system = new Map(), announced = new Map();
  let active = false, source, retry, watchdog, fallback, expiry, generation = 0;
  let items = [], online = false, desktop = false, offset = 0;
  const supported = window.isSecureContext && 'Notification' in window;
  const allowed = () => supported && Notification.permission === 'granted';
  const now = () => Date.now()+offset;
  const deadline = item => Date.parse(item.expires);
  const label = item => item.kind === 'approval' ? 'Согласование операции SSH' : 'Запрос на подключение по SSH';
  const current = item => active && items.some(n => n.id === item.id && deadline(n)>now());
  const hint = text => { el('hint').textContent = text; };

  function preferences() {
    try { desktop = localStorage.getItem(key)==='on' && allowed(); } catch { desktop = false; }
    toggle.checked = desktop;
    toggle.disabled = !supported || Notification.permission==='denied';
    hint(!supported ? 'Системные уведомления здесь недоступны. Запросы появятся в портале.' :
      toggle.disabled ? 'Браузер блокирует уведомления. Разрешение можно изменить в настройках сайта.' : '');
    if (!desktop) clearSystem();
  }
  toggle.onchange = async () => {
    const enable = toggle.checked;
    toggle.disabled = true;
    try {
      if (enable && Notification.permission==='default') await Notification.requestPermission();
      if (!active) return;
      if (enable && allowed()) localStorage.setItem(key,'on');
      else localStorage.removeItem(key);
      preferences();
      if (enable && !desktop && !toggle.disabled) hint('Разрешение не получено. Запросы по-прежнему видны в портале.');
    } catch {
      preferences();
      hint('Не удалось сохранить настройку. Оповещения в портале продолжают работать.');
    }
  };
  window.addEventListener('storage',e => { if (active && e.key===key) preferences(); });

  function clearSystem() {
    for (const n of system.values()) n.close();
    system.clear();
  }
  function visit(item) {
    if (!current(item)) return;
    if (box.open) box.close();
    if (attached() && attached()!==item.session) return;
    openRequest(item);
  }
  function announce(item) {
    if (announced.has(item.id)) return;
    announced.set(item.id,deadline(item));
    if (!desktop || !allowed()) return;
    // Keep only opaque event IDs and short expirations to suppress duplicates
    // across tabs, reloads and EventSource reconnects.
    const show = () => {
      if (!current(item) || !desktop || !allowed()) return;
      const seenKey = key+'.seen';
      let seen = {};
      try {
        const saved = JSON.parse(localStorage.getItem(seenKey) || '{}');
        for (const [id,until] of Object.entries(saved)) if (until>now()) seen[id]=until;
      } catch {}
      if (seen[item.id]) return;
      try {
        const n = new Notification('Маяк', {body:label(item),tag:'mayak-ssh-'+item.id});
        system.set(item.id,n);
        n.onclick = () => {
          n.close();
          window.focus();
          if (!document.hidden) return visit(item);
          // Focusing a background tab can finish after the click event.
          document.addEventListener('visibilitychange',()=>visit(item),
            {once:true,signal:AbortSignal.timeout(3000)});
        };
        n.onclose = () => system.delete(item.id);
        n.onerror = () => hint('Браузер не смог показать системное уведомление.');
        seen[item.id]=deadline(item);
        try { localStorage.setItem(seenKey,JSON.stringify(seen)); } catch {}
      } catch { hint('На этом устройстве доступны только оповещения в портале.'); }
    };
    if (navigator.locks) navigator.locks.request(key,show).catch(show);
    else show();
  }

  function row(item) {
    const line = document.createElement('div'), info = document.createElement('div');
    line.className = 'ssh-alert-row';
    line.dataset.kind = item.kind;
    info.className = 'flex-1 min-w-40 break-words';
    const name = document.createElement('bdi'), detail = document.createElement('p'), time = document.createElement('time');
    name.className = 'font-semibold';
    name.textContent = item.user+' · '+item.server;
    detail.className = 'mt-1 text-xs text-muted';
    time.dateTime = item.expires;
    time.textContent = new Date(item.expires).toLocaleTimeString('ru-RU');
    detail.append(item.kind==='approval' ? 'Нужно решение до ' : 'Подключение ждёт до ',time);
    info.append(name,detail);
    const button = document.createElement('button');
    button.className = 'choice ad-primary';
    button.disabled = !!attached() && attached()!==item.session;
    button.textContent = button.disabled ? 'Идёт наблюдение' : item.chat ? 'Уточнить' : item.kind==='approval' ? 'К решению' : 'Открыть эфир';
    button.onclick = () => visit(item);
    line.append(info,button);
    return line;
  }
  function render() {
    const count = items.length;
    const message = !online ? 'Восстанавливаем связь с сервером…' : count ? 'Ожидают ответа · '+count : 'Сейчас нет запросов, требующих ответа.';
    el('state').textContent = el('summary').textContent = message;
    el('banner').hidden = !count;
    el('preview').replaceChildren(...items.slice(0,2).map(row));
    el('list').replaceChildren(...items.map(row));
    for (const btn of buttons) {
      btn.hidden = !active;
      btn.querySelector('span').textContent = count || '';
      btn.setAttribute('aria-label','Уведомления SSH. '+message);
    }
    if (document.getElementById('portal')?.isConnected) document.title = (count ? '('+count+') ' : '')+title;
  }
  function replace(next,connected) {
    clearTimeout(expiry);
    const visible = next.filter(n=>deadline(n)>now() && (n.kind==='connection' || n.kind==='approval' && (n.chat || attached()===n.session)));
    const changed = online!==connected || items.length!==visible.length || items.some((n,i)=>n.id!==visible[i].id);
    items = visible;
    online = connected;
    for (const [id,n] of system) if (!items.some(item=>item.id===id)) {
      n.close();
      system.delete(id);
    }
    for (const [id,until] of announced) if (until<=now()) announced.delete(id);
    if (changed) render();
    for (const item of items) announce(item);
    if (items.length) expiry=setTimeout(()=>replace(items,online),Math.max(1,deadline(items[0])-now()+1));
  }
  function accept(page) {
    if (page.profile!==profile) { stop(); return; }
    offset = Date.parse(page.now)-Date.now();
    replace(page.notices,true);
  }

  const delivery = document.getElementById('ssh-delivery');
  const routes = document.getElementById('ssh-delivery-routes');
  const warning = document.getElementById('ssh-delivery-error');
  let formController;
  const deliveryURL = '/api/ssh-audit/delivery';
  async function sendEdit(data,signal) {
    const response = await fetch(deliveryURL,{
      method:'POST',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json'},
      signal:AbortSignal.any([signal,AbortSignal.timeout(12000)]),body:JSON.stringify(data)
    });
    if (response.status===401) signedOut();
    if (response.ok) return;
    throw new Error(response.status===422 ? (data.action==='confirm' ? 'Проверьте код или запросите новый.' : 'Проверьте адрес или номер чата.') :
      response.status===409 ? 'Настройки изменились. Откройте уведомления заново.' :
      response.status===429 ? 'Новый код можно запросить через минуту.' :
      'Не удалось сохранить контакт или доставить код. Проверьте настройки и повторите попытку.');
  }

  function contact(item,bot,signal) {
    const form = document.getElementById('ssh-delivery-row').content.firstElementChild.cloneNode(true);
    const email = item.channel==='email';
    const mm = item.channel==='mattermost';
    const name = email ? 'Электронная почта' : mm ? 'Mattermost' : 'Telegram';
    const edit = form.querySelector('[data-edit]'), field = form.querySelector('input');
    const status = form.querySelector('[role=status]'), action = form.querySelector('[type=button]');
    const submit = form.querySelector('[type=submit]'), help = edit.querySelector('p');
    form.dataset.channel = item.channel;
    form.querySelector('strong').textContent = name;
    let step = '', busy = false;
    function show(next) {
      step = next;
      status.textContent = '';
      form.querySelector('span').textContent = item.destination || '';
      action.textContent = step==='remove' ? 'Подтвердить отключение' : step ? 'Отмена' : item.revision ? 'Отключить' : 'Подключить';
      edit.hidden = !step || step==='remove';
      field.disabled = edit.hidden;
      field.value = '';
      if (step==='remove') status.textContent = 'Удалить подтверждённый контакт и прекратить отправку?';
      if (edit.hidden) return;
      const code = step==='confirm';
      field.type = !code && email ? 'email' : 'text';
      field.inputMode = code ? 'numeric' : email ? 'email' : mm ? 'text' : 'numeric';
      field.maxLength = code ? 8 : email ? 254 : mm ? 64 : 16;
      field.placeholder = code ? 'Код из 8 цифр' : email ? 'name@example.org' : mm ? 'Имя в Mattermost' : 'Числовой ID личного чата';
      field.setAttribute('aria-label',code ? 'Код подтверждения · '+name : name);
      help.textContent = code ? 'Код отправлен. Подтвердите контакт в течение пяти минут.' :
        email ? 'На этот адрес придёт одноразовый код.' :
          mm ? 'Введите имя пользователя без @. Бот пришлёт код в личные сообщения Mattermost.' :
          'Начните диалог с @'+bot+' в Telegram. Введите числовой ID личного чата с ботом. Группы не поддерживаются.';
      submit.textContent = code ? 'Подтвердить' : 'Получить код';
      field.focus();
    }
    async function apply() {
      if (busy) return;
      const data = {action:step,channel:item.channel,revision:item.revision};
      if (step==='start') data.address = mm ? field.value.trim().replace(/^@/,'').toLowerCase() : field.value.trim();
      if (step==='confirm') data.code = field.value.trim();
      busy = action.disabled = submit.disabled = true;
      status.textContent = step==='start' ? 'Отправляем код…' : 'Сохраняем…';
      try {
        await sendEdit(data,signal);
        if (signal.aborted) return;
        if (step==='start') show('confirm');
        else await loadChannels();
      } catch (e) {
        if (!signal.aborted) status.textContent = e instanceof TypeError || e instanceof DOMException ? 'Нет связи с сервером.' : e.message;
      } finally { busy = action.disabled = submit.disabled = false; }
    }
    action.onclick = () => step==='remove' ? apply() : show(step ? '' : item.revision ? 'remove' : 'start');
    form.onsubmit = e => { e.preventDefault(); if (!edit.hidden) apply(); };
    show('');
    return form;
  }
  function clearChannels() {
    formController?.abort();
    delivery.hidden = true;
    routes.replaceChildren();
    warning.textContent = '';
  }
  async function loadChannels() {
    clearChannels();
    const {signal} = formController = new AbortController();
    try {
      const r = await fetch(deliveryURL,{cache:'no-store',redirect:'error',signal:AbortSignal.any([signal,AbortSignal.timeout(6000)])});
      if (r.status===401) return signedOut();
      if (!r.ok) throw new Error();
      const data = await r.json();
      if (!signal.aborted && data.channels?.length) {
        routes.replaceChildren(...data.channels.map(item=>contact(item,data.bot,signal)));
        delivery.hidden = false;
      }
    } catch {
      if (signal.aborted) return;
      delivery.hidden = false;
      warning.textContent = 'Не удалось получить настройки доставки.';
    }
  }
  async function follow() {
    const match = /^#ssh-request=([a-f0-9]{32})$/.exec(location.hash);
    if (!active || !match || document.hidden) return;
    history.replaceState(null,'',location.pathname+location.search);
    if (attached()) return;
    try {
      const r = await fetch(deliveryURL+'/'+match[1],{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(6000)});
      if (!r.ok) throw new Error();
      const n = await r.json();
      if (active && n.id===match[1]) openRequest(n);
    } catch {
      if (active) {
        el('open').click();
        hint('Запрос завершён или больше недоступен. Проверьте текущий список.');
      }
    }
  }
  window.addEventListener('hashchange',follow);
  document.addEventListener('visibilitychange',follow);
  box.addEventListener('close',clearChannels);

  function stop() {
    if (!active) return;
    active = false;
    generation++;
    source?.close();
    fallback?.abort();
    clearTimeout(retry);
    clearTimeout(watchdog);
    clearSystem();
    replace([],false);
    render();
    box.close();
  }
  // Fall back to an authenticated snapshot if streaming is unavailable or
  // buffered. A new stream is periodically attempted, with no replay log.
  async function poll(epoch,attempt) {
    if (!active || generation!==epoch) return;
    fallback = new AbortController();
    try {
      const r = await fetch(endpoint,{cache:'no-store',redirect:'error',
        signal:AbortSignal.any([fallback.signal,AbortSignal.timeout(6000)])});
      if (epoch!==generation) return;
      if (r.status===401) return signedOut();
      if (r.status===403) return stop();
      if (!r.ok) throw new Error();
      const page = await r.json();
      if (epoch===generation) accept(page);
    } catch {
      if (epoch===generation) replace([],false);
    }
    if (epoch===generation) retry=setTimeout(()=>attempt>=9 ? connect() : poll(epoch,attempt+1),2500);
  }
  function connect() {
    const epoch = ++generation;
    if (!window.EventSource) return poll(epoch,0);
    const stream = source = new EventSource(endpoint);
    function recover() {
      if (epoch!==generation || stream!==source) return;
      stream.close();
      source = null;
      clearTimeout(watchdog);
      poll(epoch,0);
    }
    watchdog = setTimeout(recover,4500);
    stream.onerror = recover;
    stream.addEventListener('revoked',()=>{ if (source===stream) stop(); });
    stream.onmessage = event => {
      if (generation!==epoch || source!==stream) return;
      clearTimeout(watchdog);
      watchdog = setTimeout(recover,16000);
      try { accept(JSON.parse(event.data)); } catch { recover(); }
    };
  }
  for (const button of [...buttons,el('all')]) button.onclick = () => {
    preferences();
    render();
    box.showModal();
    loadChannels();
  };
  el('close').onclick = () => box.close();
  window.addEventListener('pagehide',stop);
  document.getElementById('account')?.addEventListener('submit',stop);
  return {
    enable(enabled) {
      if (active===enabled) return;
      if (!enabled) return stop();
      active=true;
      preferences();
      render();
      connect();
      follow();
    },
    stop
  };
}
