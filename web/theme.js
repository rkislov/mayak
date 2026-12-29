const localTheme = location.protocol === 'file:' || document.body.hasAttribute('data-local-theme');
const themes = document.querySelectorAll('input[name="theme"]');
const statusLine = document.querySelector('#theme-status');
let pending = Promise.resolve();
for (const input of themes) {
  input.addEventListener('change', () => {
    pending = pending.then(async () => {
      try {
        if (localTheme) {
          localStorage.setItem('mayak.theme', input.id);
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
      if (localStorage.getItem('mayak.theme') === input.id) input.checked = true;
    } catch { /* The browser may disable storage for local files. */ }
  }
}
