(() => {
  const token = new URLSearchParams(location.search).get('token') || '';
  const error = document.getElementById('error');
  const done = document.getElementById('done');
  const step1 = document.getElementById('step1');
  const step2 = document.getElementById('step2');

  const show = (msg) => {
    error.textContent = msg;
    error.hidden = false;
  };
  const hide = () => { error.hidden = true; };

  const copyText = async (text) => {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch {}
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'clipboard-helper';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  };

  const step1Button = step1.querySelector('button[type="submit"]');
  const confirmForm = document.getElementById('confirm-form');
  const confirmButton = confirmForm.querySelector('button[type="submit"]');

  if (!token) {
    show('Link senza token. Usa il link di setup fornito dal server.');
    step1Button.disabled = true;
    confirmButton.disabled = true;
  }

  step1.addEventListener('submit', async (e) => {
    e.preventDefault();
    hide();
    const pw = document.getElementById('pw').value;
    const pw2 = document.getElementById('pw2').value;
    if (pw.length < 12) {
      show('La password deve avere almeno 12 caratteri.');
      return;
    }
    if (pw.length > 200) {
      show('La password non può superare 200 caratteri.');
      return;
    }
    if (pw !== pw2) {
      show('Le password non coincidono.');
      return;
    }
    step1Button.disabled = true;
    try {
      const res = await fetch('/api/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, password: pw }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        if (res.status === 429) show('Troppi tentativi. Riprova tra qualche minuto.');
        else if (res.status === 409) show('Vault già configurato o configurazione in corso.');
        else if (err.error === 'password_long') show('La password non può superare 200 caratteri.');
        else if (res.status === 400) show('Password non valida (tra 12 e 200 caratteri).');
        else show('Link di setup non valido.');
        return;
      }
      const data = await res.json();
      document.getElementById('secret').textContent = data.secret;
      step1.hidden = true;
      step2.hidden = false;
      document.getElementById('code').focus();
    } catch {
      show('Server non raggiungibile.');
    } finally {
      step1Button.disabled = false;
    }
  });

  document.getElementById('copy-secret').addEventListener('click', async () => {
    const btn = document.getElementById('copy-secret');
    const ok = await copyText(document.getElementById('secret').textContent);
    btn.textContent = ok ? 'Copiata' : 'Seleziona la chiave e copiala';
    setTimeout(() => { btn.textContent = 'Copia chiave'; }, 1500);
  });

  confirmForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    hide();
    const code = document.getElementById('code').value.trim();
    if (!/^\d{6}$/.test(code)) {
      show('Inserisci il codice di 6 cifre.');
      return;
    }
    confirmButton.disabled = true;
    try {
      const res = await fetch('/api/setup/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, code }),
      });
      if (!res.ok) {
        if (res.status === 429) show('Troppi tentativi. Riprova tra qualche minuto.');
        else if (res.status === 409) show('Vault già configurato.');
        else if (res.status === 403) show('Link di setup non valido.');
        else show('Codice non valido. Controlla l’ora del telefono e riprova.');
        return;
      }
      step2.hidden = true;
      done.textContent = 'Vault configurato. Ora accedi con password e codice.';
      done.hidden = false;
      const link = document.createElement('a');
      link.href = '/';
      link.textContent = 'Vai al login';
      link.className = 'btn';
      done.after(link);
    } catch {
      show('Server non raggiungibile.');
    } finally {
      confirmButton.disabled = false;
    }
  });
})();
