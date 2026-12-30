(() => {
  const el = id => document.getElementById(id);
  fetch('/api/desktops/ssh-menu',{cache:'no-store'}).then(r => r.ok ? r.json() : null).then(m => {
    if (!m?.port) return;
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
