(() => {
  const el = id => document.getElementById(id);
  const dialog = el('dialog'), confirm = el('confirm'), password = el('password');
  let data, selected, busy = false;

  function notice(message, field = 'notice') {
    el(field).textContent = message;
    el(field).hidden = !message;
  }
  async function request(edit) {
    const res = await fetch('/api/users',{
      method:edit ? 'PUT' : 'GET',cache:'no-store',redirect:'error',
      headers:{'Content-Type':'application/json'},
      body:edit && JSON.stringify({...edit,revision:data.revision}),signal:AbortSignal.timeout(30000)
    });
    if (res.status === 401 || (res.ok && edit && selected?.id === data.self)) {
      signedOut();
      location.replace('/login');
      throw new Error();
    }
    if (!res.ok) throw new Error((await res.text()).trim() || 'Не удалось обновить список пользователей.');
    return res.json();
  }
  function targetLabel(target) {
    const protocol = target.protocol || 'ssh';
    const access = isDatabase(protocol) ? ' · ' + databaseAccess(target.control) : '';
    return protocolName(protocol) + ' · ' + target.name + access;
  }
  function show(next) {
    data = next;
    el('add').disabled = false;
    el('list').replaceChildren();
    for (const user of data.users) {
      const row = el('user-card').content.cloneNode(true);
      row.querySelector('h2').textContent = user.username + (user.id === data.self ? ' · Вы' : '');
      row.querySelector('p').textContent = (user.admin ? 'Администратор' : 'Пользователь') +
        (user.disabled ? ' · Вход заблокирован' : ' · Вход разрешён');
      const targets = (data.targets || []).filter(t => user.grants?.includes(t.id));
      row.querySelector('small').textContent = targets.length ? targets.map(targetLabel).join(', ') : 'Нет доступных подключений';
      row.querySelector('.edit').onclick = () => editor(user);
      row.querySelector('.remove').onclick = () => { selected = user; ask(true); };
      el('list').append(row);
    }
  }
  function editor(user) {
    selected = user;
    el('form').reset();
    notice('', 'form-error');
    el('heading').textContent = user ? 'Изменить пользователя' : 'Новый пользователь';
    el('username').value = user?.username || '';
    el('username').readOnly = !!user;
    el('username-hint').hidden = !!user;
    el('public-key').value = user?.publicKey || '';
    password.required = !user;
    password.placeholder = user ? 'Оставьте пустым, чтобы сохранить прежний' : 'Обязательно';
    password.setCustomValidity('');
    el('admin').checked = !!user?.admin;
    el('disabled').checked = !!user?.disabled;
    el('self-warning').hidden = user?.id !== data.self;
    const grants = el('grants');
    grants.replaceChildren();
    if (!data.targets?.length) grants.textContent = 'Сначала добавьте терминал или базу данных в разделе «Подключения».';
    for (const target of data.targets || []) {
      const label = document.createElement('label');
      label.className = 'flex items-center gap-3 cursor-pointer rounded-xl p-3 text-sm bg-soft text-accent break-all';
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.className = 'size-4 shrink-0 accent-accent';
      box.value = target.id;
      box.checked = !!user?.grants?.includes(target.id);
      label.append(box,targetLabel(target));
      grants.append(label);
    }
    dialog.showModal();
  }
  function ask(remove) {
    el('confirm-title').textContent = remove ? 'Удалить «' + selected.username + '»?' : 'Изменить свою учётную запись?';
    el('confirm-hint').textContent = remove ?
      (selected.id === data.self ? 'Вы удаляете свою учётную запись и потеряете доступ к «Маяку».' : 'Сеансы пользователя завершатся. Вернуть учётную запись и её права после удаления нельзя.') :
      el('disabled').checked ? 'Вы блокируете себе вход в «Маяк».' :
      !el('admin').checked ? 'Вы потеряете права администратора. Для продолжения потребуется войти снова.' :
      'После сохранения потребуется войти снова.';
    el('delete').hidden = !remove;
    el('apply').hidden = remove;
    confirm.showModal();
  }
  async function save(remove) {
    if (busy) return;
    if (!remove && /PRIVATE KEY/.test(el('public-key').value)) {
      el('public-key').value = '';
      notice('Используйте только открытый ключ из файла .pub.', 'form-error');
      return;
    }
    busy = true;
    const edit = remove ? {id:selected.id,username:selected.username,remove} :
      {id:selected?.id || '', username:el('username').value, remove,
      admin:el('admin').checked, disabled:el('disabled').checked,
      grants:[...el('grants').querySelectorAll('input:checked')].map(box => box.value),
      publicKey:el('public-key').value.trim(),password:password.value};
    el('fields').disabled = true;
    for (const btn of document.querySelectorAll('#users dialog button')) btn.disabled = true;
    try {
      const next = await request(edit);
      clearPassword();
      confirm.close();
      dialog.close();
      show(next);
      notice(remove ? 'Пользователь удалён.' : 'Учётная запись сохранена.');
    } catch (e) {
      if (!el('users')) return;
      confirm.close();
      notice(e.message,remove ? 'notice' : 'form-error');
    } finally {
      busy = false;
      if (el('users')) {
        el('fields').disabled = false;
        for (const btn of document.querySelectorAll('#users dialog button')) btn.disabled = false;
      }
    }
  }
  password.oninput = () => {
    const size = new TextEncoder().encode(password.value).length;
    password.setCustomValidity(size && (size < 12 || size > 72) ? 'Пароль должен содержать от 12 до 72 байт.' : '');
  };
  el('form').onsubmit = event => {
    event.preventDefault();
    if (selected?.id === data.self) ask(false);
    else save(false);
  };
  el('add').onclick = () => editor();
  el('cancel').onclick = () => dialog.close();
  el('back').onclick = () => confirm.close();
  el('apply').onclick = () => save(false);
  el('delete').onclick = () => save(true);
  dialog.oncancel = confirm.oncancel = event => { if (busy) event.preventDefault(); };
  function clearPassword() { password.value = ''; }
  dialog.onclose = () => { if (!dialog.open) clearPassword(); };
  window.addEventListener('pagehide',clearPassword);
  document.addEventListener('signedout',clearPassword);
  request().then(show).catch(e => { if (el('users')) notice(e.message); });
})();
