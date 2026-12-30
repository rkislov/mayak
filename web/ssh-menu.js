(() => {
  const el = id => document.getElementById(id);
  fetch('/api/desktops/ssh-menu',{cache:'no-store'}).then(r => r.ok ? r.json() : null).then(m => {
    if (!m?.port) return;
    if (m.recording) {
      el('menu-recording').hidden = false;
      el('menu-recording').textContent = 'Маяк записывает сеансы SSH. Режим указан в меню для каждого сервера. Не выводите на экран пароли и токены.';
    }
    const cmd = ' -p ' + m.port + ' -l ' + m.user + ' ' + m.host;
    el('menu-command').textContent = 'ssh' + cmd;
    el('menu-key').textContent = m.fingerprint;
    el('agent-help').hidden = !m.agent;
    el('agent-command').textContent = 'ssh -A' + cmd;
    el('ssh-menu-open').dataset.agent = String(m.agent);
    el('ssh-menu-open').onclick = () => el('ssh-menu').showModal();
    el('ssh-menu-open').hidden = false;
  }).catch(() => {});
})();
