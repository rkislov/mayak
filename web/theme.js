const localTheme = location.protocol === 'file:' || document.body.hasAttribute('data-local-theme');
const principal = document.querySelector('#principal');
const themeKey = principal ? 'mayak.theme.' + principal.textContent : 'mayak.theme';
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

document.querySelector('#account')?.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const response = await fetch('/logout', {method: 'POST'});
    if (!response.ok) throw new Error();
    document.title = 'Маяк · Выход';
    document.body.replaceChildren(document.querySelector('#signed-out').content.cloneNode(true));
  } catch {
    statusLine.textContent = 'Не удалось завершить сеанс. Повторите попытку.';
  }
});
