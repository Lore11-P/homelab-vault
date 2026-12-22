(() => {
  const form = document.getElementById('login-form');
  const error = document.getElementById('error');
  const button = form.querySelector('button');

  const show = (msg) => {
    error.textContent = msg;
    error.hidden = false;
  };

  fetch('/api/session')
    .then((r) => r.json())
    .then((s) => {
      if (s.authenticated) {
        location.replace('/');
        return;
      }
      if (!s.configured) {
        show('Vault non ancora configurato. Apri il link di setup fornito dal server.');
        button.disabled = true;
      }
    })
    .catch(() => {});

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    error.hidden = true;
    const password = document.getElementById('password').value;
    const code = document.getElementById('code').value.trim();
    if (!password || !/^\d{6}$/.test(code)) {
      show('Inserisci password e codice a 6 cifre.');
      return;
    }
    button.disabled = true;
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, code }),
      });
      if (res.ok) {
        location.replace('/');
        return;
      }
      if (res.status === 429) show('Troppi tentativi falliti. Riprova tra qualche minuto.');
      else if (res.status === 403) show('Vault non configurato.');
      else show('Password o codice non validi.');
    } catch {
      show('Server non raggiungibile.');
    }
    button.disabled = false;
  });
})();
