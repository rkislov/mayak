(() => {
  const el = key => document.getElementById('ssh-routes' + (key ? '-' + key : ''));
  const root = el(), form = el('form'), tabs = el('tabs'), path = '/api/ssh-notifications';
  const field = name => form.elements.namedItem(name);
  const channels = {
    email:['SMTP','Адрес электронной почты','Укажите адрес одного получателя. Для отправки без авторизации оставьте логин и пароль пустыми.'],
    telegram:['Telegram','Числовой ID личного чата','Откройте личный чат с ботом и нажмите «Запустить». Группы не поддерживаются.'],
    mattermost:['Mattermost','Имя пользователя','Укажите имя пользователя Mattermost без @. Бот отправит личное сообщение.']
  };
  let view, channel, busy, dirty, confirmRemove, controller;

  function status(text,error=false) {
    el('status').textContent = text;
    el('status').dataset.error = String(error);
  }
  function loading(active) {
    busy = active;
    el('fields').disabled = active;
    for (const button of tabs.children) button.disabled = active;
  }
  function removePrompt(confirm) {
    confirmRemove = confirm;
    el('remove').textContent = confirm ? 'Подтвердить отключение' : 'Отключить канал';
  }
  function render(next) {
    channel = next;
    form.reset();
    tabs.replaceChildren();
    for (const [id,[name]] of Object.entries(channels)) {
      const button = document.createElement('button'), state = document.createElement('small');
      button.type = 'button';
      button.className = 'tile';
      button.dataset.channel = id;
      button.dataset.active = String(!!view.channels[id]);
      button.setAttribute('aria-pressed',String(id===channel));
      state.textContent = view.channels[id] ? 'Включён' : 'Отключён';
      button.append(name,state);
      button.onclick = () => {
        if (busy || channel===id) return;
        if (dirty) return status('Сохраните изменения или нажмите «Сбросить» перед сменой канала.',true);
        render(id);
      };
      tabs.append(button);
    }
    const current = view.channels[channel];
    for (const label of form.querySelectorAll('[data-fields]')) {
      label.hidden = label.dataset.fields!==channel;
      label.querySelector('input,select').disabled = label.hidden;
    }
    field('portal').value = view.portal || location.origin;
    field('smtp').value = field('mattermost').value = current?.address || '';
    field('mode').value = current?.mode || 'starttls';
    for (const key of ['username','from','bot']) field(key).value = current?.[key] || '';
    el('credential').textContent = channel==='email' ? 'Пароль SMTP' : 'Токен бота';
    field('secret').placeholder = current?.hasSecret ? 'Сохранён · оставить пустым' : 'Введите новый секрет';
    el('hint').textContent = (channel==='email' ? 'SMTP требует TLS. ' : channel==='telegram' ?
      'Укажите имя бота без @ и токен от BotFather. ' : 'Нужны HTTPS-адрес сервера и токен учётной записи бота. ') +
      (current?.hasSecret ? 'При смене сервера или учётной записи введите секрет заново.' : 'Секрет будет храниться в зашифрованном виде.');
    field('recipient').placeholder = channels[channel][1];
    el('recipient').textContent = channels[channel][2]+' Тест не сохраняет изменения.';
    el('voting').hidden = channel==='email';
    field('buttons').checked = current?.buttons===true;
    el('voting-help').textContent = 'Для серверов с согласованием без эфира. В чат уйдут оператор, сервер и учётная запись, ведущему также команда с параметрами. ' +
      (channel==='telegram' ? 'Нужен отдельный бот без вебхука. «Маяк» будет получать события через getUpdates.' :
      'Для Mattermost разрешите HTTPS-запросы на /hooks/ssh/mattermost по адресу портала. Для «Тайги» зарегистрируйте у бота команду /mayak. В этом режиме «Маяк» получает ответы из личного чата по исходящему HTTPS.');
    el('remove').hidden = !current;
    removePrompt(false);
    form.hidden = dirty = false;
    status('');
  }
  const errors = {
    401:'Войдите на портал заново.',403:'Нет прав администратора.',
    404:'Служба доставки недоступна.',409:'Настройки уже изменились. Закройте окно и откройте его заново.',
    422:'Проверьте параметры канала, получателя и HTTPS-адрес портала без пути.',
    428:'Введите пароль или токен для новых параметров подключения.',
    429:'Подождите пять секунд перед повторным тестом.'
  };
  async function send(action) {
    if (busy) return;
    const test = action==='test', save = action==='save', remove = action==='remove';
    let body;
    if (test || save || remove) {
      const value = name => field(name).value.trim();
      if (remove) {
        if (!confirmRemove) {
          removePrompt(true);
          status('Канал отключится для всех аудиторов. Настройки канала и сохранённый в портале секрет будут удалены.',true);
          return;
        }
      } else {
        if (!form.reportValidity()) return;
        if (test && !value('recipient')) {
          field('recipient').focus();
          return status('Введите получателя тестового уведомления.',true);
        }
      }
      body = {channel,revision:view.revision,portal:remove ? view.portal : value('portal'),enabled:!remove};
      if (!remove) {
        body.secret = field('secret').value;
        body.buttons = channel!=='email' && field('buttons').checked;
        if (channel==='email') Object.assign(body,{address:value('smtp'),mode:value('mode'),from:value('from'),username:value('username')});
        if (channel==='telegram') body.bot = value('bot').replace(/^@/,'');
        if (channel==='mattermost') body.address = value('mattermost');
        if (test) body.recipient = channel==='mattermost' ? value('recipient').replace(/^@/,'').toLowerCase() : value('recipient');
      }
    }
    removePrompt(false);
    loading(true);
    status(test ? 'Ожидаем ответ службы доставки…' : body ? 'Сохраняем изменения…' : 'Загружаем настройки…');
    const signal = controller.signal;
    try {
      const res = await fetch(path+(test ? '/test' : ''),{
        method:test?'POST':body?'PUT':'GET',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(body),cache:'no-store',redirect:'error',
        signal:AbortSignal.any([signal,AbortSignal.timeout(13000)])
      });
      if (signal.aborted) return;
      if (!res.ok) {
        status(errors[res.status] || (test ? 'Отправка не подтверждена. Проверьте TLS, данные доступа и получателя.' : 'Не удалось прочитать или сохранить настройки.'),true);
        return;
      }
      const result = await res.json();
      if (signal.aborted) return;
      if (test) return status('Служба приняла тестовое сообщение. Проверьте его у получателя.');
      view = result;
      render(body ? channel : 'email');
      if (body) status(remove ? 'Канал отключён.' : 'Настройки сохранены и уже действуют.');
    } catch {
      if (!signal.aborted) status('Нет ответа сервера. Проверьте соединение и откройте настройки заново.',true);
    } finally { if (!signal.aborted) loading(false); }
  }
  el('open').hidden = false;
  el('open').onclick = () => {
    controller = new AbortController();
    root.showModal();
    send('load');
  };
  form.addEventListener('input',e => {
    if (e.target!==field('recipient')) dirty = true;
    removePrompt(false);
    status('');
  });
  form.onsubmit = e => { e.preventDefault(); send('save'); };
  el('test').onclick = () => send('test');
  el('reset').onclick = () => render(channel);
  el('remove').onclick = () => send('remove');
  el('close').onclick = () => root.close();
  document.getElementById('ssh-settings').addEventListener('close',() => root.close());
  root.addEventListener('close',() => {
    controller.abort();
    form.reset();
    form.hidden = true;
    tabs.replaceChildren();
    view = null;
    loading(false);
    status('');
  });
})();
