(() => {
  const groupsEl = document.getElementById('groups');
  const error = document.getElementById('error');
  const order = ['Sistema', 'Media', 'File', 'Download', 'Chiavi API'];
  const mask = '••••••••••••';

  const show = (msg) => {
    error.textContent = msg;
    error.hidden = false;
  };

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

  function row(label, value) {
    const r = document.createElement('div');
    r.className = 'cred';
    const l = document.createElement('span');
    l.className = 'cred-label';
    l.textContent = label;
    const v = document.createElement('code');
    v.className = 'cred-value';
    v.textContent = value;
    r.append(l, v);
    return r;
  }

  function makeEntry(it) {
    const art = document.createElement('article');
    art.className = 'entry';

    const head = document.createElement('div');
    head.className = 'entry-head';
    const name = document.createElement('h3');
    name.className = 'entry-name';
    name.textContent = it.name;
    head.appendChild(name);
    if (it.url) {
      if (/^https?:\/\//.test(it.url)) {
        const a = document.createElement('a');
        a.className = 'entry-url';
        a.href = it.url;
        a.target = '_blank';
        a.rel = 'noopener';
        a.textContent = it.url;
        head.appendChild(a);
      } else {
        const span = document.createElement('span');
        span.className = 'muted';
        span.textContent = it.url;
        head.appendChild(span);
      }
    }
    art.appendChild(head);

    const creds = document.createElement('div');
    creds.className = 'creds';
    if (it.username) creds.appendChild(row('Utente', it.username));

    if (it.password) {
      const labelText = it.secretLabel || 'Password';
      const r = document.createElement('div');
      r.className = 'cred';
      const l = document.createElement('span');
      l.className = 'cred-label';
      l.textContent = labelText;
      const wrap = document.createElement('div');
      wrap.className = 'pw';
      const val = document.createElement('code');
      val.className = 'cred-value';
      val.textContent = mask;
      val.dataset.revealed = '0';

      const showBtn = document.createElement('button');
      showBtn.type = 'button';
      showBtn.className = 'btn-ghost';
      showBtn.textContent = 'Mostra';
      showBtn.setAttribute('aria-label', 'Mostra ' + labelText.toLowerCase() + ' di ' + it.name);
      showBtn.addEventListener('click', () => {
        const on = val.dataset.revealed !== '1';
        val.textContent = on ? it.password : mask;
        val.dataset.revealed = on ? '1' : '0';
        showBtn.textContent = on ? 'Nascondi' : 'Mostra';
        showBtn.setAttribute('aria-label', (on ? 'Nascondi ' : 'Mostra ') + labelText.toLowerCase() + ' di ' + it.name);
      });

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn-ghost';
      copyBtn.textContent = 'Copia';
      copyBtn.setAttribute('aria-label', 'Copia ' + labelText.toLowerCase() + ' di ' + it.name);
      copyBtn.addEventListener('click', async () => {
        const ok = await copyText(it.password);
        copyBtn.textContent = ok ? 'Copiata' : 'Seleziona';
        setTimeout(() => { copyBtn.textContent = 'Copia'; }, 1400);
      });

      wrap.append(val, showBtn, copyBtn);
      r.append(l, wrap);
      creds.appendChild(r);
    }

    art.appendChild(creds);

    if (it.note) {
      const note = document.createElement('p');
      note.className = 'entry-note';
      note.textContent = it.note;
      art.appendChild(note);
    }
    return art;
  }

  fetch('/api/secrets')
    .then(async (res) => {
      if (res.status === 401) {
        location.replace('/');
        return;
      }
      if (!res.ok) {
        show('Errore nel caricamento del vault.');
        return;
      }
      const items = await res.json();
      if (!items.length) {
        const empty = document.createElement('p');
        empty.className = 'empty';
        empty.textContent = 'Nessuna credenziale archiviata nel vault.';
        groupsEl.appendChild(empty);
        return;
      }
      const byCat = new Map();
      for (const it of items) {
        const cat = it.category || 'Altro';
        if (!byCat.has(cat)) byCat.set(cat, []);
        byCat.get(cat).push(it);
      }
      const cats = [...byCat.keys()].sort((a, b) => {
        const ia = order.indexOf(a);
        const ib = order.indexOf(b);
        return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
      });
      for (const cat of cats) {
        const sec = document.createElement('section');
        sec.className = 'group';
        const h2 = document.createElement('h2');
        h2.textContent = cat;
        sec.appendChild(h2);
        const entries = document.createElement('div');
        entries.className = 'entries';
        for (const it of byCat.get(cat)) entries.appendChild(makeEntry(it));
        sec.appendChild(entries);
        groupsEl.appendChild(sec);
      }
    })
    .catch(() => show('Server non raggiungibile.'));

  document.getElementById('logout').addEventListener('click', async () => {
    try {
      await fetch('/api/logout', { method: 'POST' });
    } catch {}
    location.replace('/');
  });
})();
