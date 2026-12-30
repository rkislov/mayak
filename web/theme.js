const localTheme = location.protocol === 'file:' || document.body.hasAttribute('data-local-theme');
const principal = document.querySelector('#principal');
const themeKey = principal ? 'mayak.theme.' + principal.dataset.account : 'mayak.theme';
const themes = document.querySelectorAll('input[name="theme"]');
const statusLine = document.querySelector('#theme-status');
let pending = Promise.resolve();
for (const input of themes) {
  input.addEventListener('change', () => {
    pending = pending.then(async () => {
      try {
        if (localTheme) {
          localStorage.setItem(themeKey, input.id);
        } else {
          const result = await fetch('/theme', {method: 'PUT', body: input.id, keepalive: true});
          if (!result.ok) throw new Error();
        }
        statusLine.textContent = '';
      } catch {
        statusLine.textContent = 'Не удалось сохранить тему. Выбор действует до обновления страницы.';
      }
    });
  });
  if (localTheme) {
    try {
      if (localStorage.getItem(themeKey) === input.id) input.checked = true;
    } catch { /* The browser may disable storage for local files. */ }
  }
}

// Shared by the portal, connection editor and access settings.
function isDatabase(protocol) {
  return protocol === 'postgres' || protocol === 'mysql';
}
function protocolName(protocol) {
  return protocol === 'postgres' ? 'PostgreSQL' : protocol === 'mysql' ? 'MySQL' : protocol.toUpperCase();
}
function protocolIcon(protocol) {
  return isDatabase(protocol) ? '#database-icon' : protocol === 'ssh' ? '#terminal' : protocol === 'rdp' ? '#screen' : '#box';
}
function databaseAccess(control) {
  return control ? 'Чтение и запись' : 'Только чтение';
}

function signedOut() {
  const panel = document.querySelector('#signed-out');
  if (!panel) return;
  document.dispatchEvent(new Event('signedout'));
  document.title = 'Маяк · Выход';
  document.body.replaceChildren(panel.content.cloneNode(true));
}

// An MJPEG stream may leave its last frame visible after the server closes it.
const adSync = document.querySelector('#ad-sync');
async function checkSession() {
  if (!adSync.isConnected) return;
  try {
    const response = await fetch('/session', {signal: AbortSignal.timeout(5000)});
    if (!response.ok) return signedOut();
    const stamp = await response.text();
    adSync.dateTime = stamp;
    adSync.textContent = new Date(stamp).toLocaleTimeString('ru-RU');
    adSync.title = new Date(stamp).toLocaleString('ru-RU');
  } catch {
    adSync.textContent = 'нет связи';
  }
  setTimeout(checkSession, 5000);
}
if (adSync) checkSession();

document.querySelector('#account')?.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const response = await fetch('/logout', {method: 'POST'});
    if (!response.ok) throw new Error();
    signedOut();
  } catch {
    statusLine.textContent = 'Не удалось завершить сеанс. Повторите попытку.';
  }
});
