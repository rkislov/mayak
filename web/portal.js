(() => {
  const el = id => document.getElementById(id);
  let entries = [], protocol = '', opening = false, previous;
  function show() {
    const query = el('find-desktop').value.trim().toLowerCase();
    const filtered = entries.filter(d => (!protocol || d.protocol === protocol) && d.name.toLowerCase().includes(query));
    el('desktops').replaceChildren();
    el('empty').hidden = !!filtered.length;
    el('filters').hidden = !entries.length;
    el('empty-title').textContent = entries.length ? 'Ничего не найдено' : 'Пока нет доступных столов';
    el('empty-text').textContent = entries.length ? 'Измените запрос или выберите другой протокол.' :
      'Здесь появятся рабочие столы, доступные вашим группам Active Directory.';
    for (const d of filtered) {
      const row = el('card').content.cloneNode(true);
      for (const art of row.querySelectorAll('[data-art]')) {
        if (art.dataset.art !== d.protocol) art.remove();
      }
      row.querySelector('use').setAttribute('href',d.protocol === 'rdp' ? '#screen' : '#box');
      row.querySelector('p').textContent = d.protocol.toUpperCase();
      row.querySelector('h2').textContent = d.name;
      row.querySelector('span').textContent = d.control ? 'Просмотр и управление' : 'Только просмотр';
      const open = row.querySelector('button');
      open.disabled = !d.available || opening;
      if (!d.available) open.textContent = 'Порт не настроен';
      open.onclick = async () => {
        if (opening) return;
        opening = true;
        el('launch-error').textContent = '';
        for (const item of el('desktops').querySelectorAll('button')) item.disabled = true;
        open.textContent = 'Подключаемся…';
        try {
          const res = await fetch('/api/desktops/' + d.id + '/open', {method:'POST',signal:AbortSignal.timeout(48000)});
          if (res.status === 401) return signedOut();
          if (!res.ok) throw new Error(res.status === 404 ? 'Доступ к столу отозван.' : 'Подключиться не удалось. Проверьте доступность стола у администратора.');
          const data = await res.json();
          const link = new URL('/',location.origin);
          link.port = data.port;
          location.assign(link);
        } catch (e) {
          if (!el('portal')) return;
          el('launch-error').textContent = e.message;
          opening = false;
          show();
          refresh();
        }
      };
      el('desktops').append(row);
    }
  }
  async function refresh() {
    if (!el('portal') || opening) return;
    try {
      const res = await fetch('/api/desktops',{signal:AbortSignal.timeout(5000)});
      if (res.status === 401) return signedOut();
      if (!res.ok) throw new Error();
      const list = await res.json();
      if (opening || !el('portal')) return;
      el('summary').textContent = 'Доступно по группам Active Directory · ' + list.length;
      const key = JSON.stringify(list);
      if (previous !== key) {
        previous = key;
        entries = list;
        show();
      }
    } catch {
      if (!el('portal')) return;
      previous = undefined;
      entries = [];
      show();
      el('summary').textContent = 'Не удалось проверить доступ. Повторяем запрос…';
    }
  }
  el('find-desktop').oninput = show;
  for (const item of document.querySelectorAll('[data-filter]')) item.onclick = () => {
    protocol = item.dataset.filter;
    for (const sibling of item.parentElement.children) sibling.setAttribute('aria-pressed',String(item === sibling));
    show();
  };
  window.addEventListener('pageshow',() => {
    opening = false;
    previous = undefined;
    refresh();
  });
  window.addEventListener('pagehide',() => el('desktops')?.replaceChildren());
  setInterval(refresh,5000);
})();
