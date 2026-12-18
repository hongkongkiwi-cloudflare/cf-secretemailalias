// Minimal passkey (WebAuthn) helpers for the server-rendered UI. No external deps.
(function () {
  function b64urlToBytes(s) {
    s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }
  function showError(err) {
    console.error(err);
    const box = document.getElementById('passkey-error');
    if (box) {
      box.textContent = err && err.message ? err.message : String(err);
      box.hidden = false;
    } else {
      alert(err && err.message ? err.message : String(err));
    }
  }
  async function postJson(url, body, withCsrf) {
    const headers = { 'Content-Type': 'application/json' };
    if (withCsrf) headers['X-CSRF-Token'] = csrf();
    const resp = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body || {}) });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error) throw new Error(data.error || data.message || ('HTTP ' + resp.status));
    return data;
  }

  document.addEventListener('DOMContentLoaded', function () {
    const loginBtn = document.getElementById('passkey-login');
    if (loginBtn) {
      loginBtn.addEventListener('click', async function () {
        try {
          if (!window.PublicKeyCredential) throw new Error('This browser does not support passkeys.');
          const opts = await postJson('/login/passkey/options', {}, false);
          const cred = await navigator.credentials.get({
            publicKey: {
              challenge: b64urlToBytes(opts.challenge),
              rpId: opts.rpId,
              timeout: opts.timeout || 60000,
              userVerification: opts.userVerification || 'preferred',
              allowCredentials: (opts.allowCredentials || []).map(function (c) {
                return { type: 'public-key', id: b64urlToBytes(c.id) };
              }),
            },
          });
          if (!cred) throw new Error('Passkey login was cancelled.');
          const r = cred.response;
          await postJson('/login/passkey/verify', {
            id: cred.id,
            response: {
              clientDataJSON: bytesToB64url(r.clientDataJSON),
              authenticatorData: bytesToB64url(r.authenticatorData),
              signature: bytesToB64url(r.signature),
              userHandle: r.userHandle ? bytesToB64url(r.userHandle) : null,
            },
          }, false);
          window.location = '/';
        } catch (e) {
          showError(e);
        }
      });
    }

    const regBtn = document.getElementById('passkey-register');
    if (regBtn) {
      regBtn.addEventListener('click', async function () {
        try {
          if (!window.PublicKeyCredential) throw new Error('This browser does not support passkeys.');
          const nameInput = document.getElementById('passkey-name');
          const name = nameInput && nameInput.value ? nameInput.value.trim() : 'Passkey';
          const opts = await postJson('/account/passkeys/register/options', { name: name }, true);
          const publicKey = {
            challenge: b64urlToBytes(opts.challenge),
            rp: opts.rp,
            user: {
              id: b64urlToBytes(opts.user.id),
              name: opts.user.name,
              displayName: opts.user.displayName,
            },
            pubKeyCredParams: opts.pubKeyCredParams,
            timeout: opts.timeout || 60000,
            attestation: opts.attestation || 'none',
            authenticatorSelection: opts.authenticatorSelection,
            excludeCredentials: (opts.excludeCredentials || []).map(function (c) {
              return { type: 'public-key', id: b64urlToBytes(c.id) };
            }),
          };
          const cred = await navigator.credentials.create({ publicKey: publicKey });
          if (!cred) throw new Error('Passkey registration was cancelled.');
          const r = cred.response;
          let transports = [];
          if (typeof r.getTransports === 'function') {
            try { transports = r.getTransports() || []; } catch (_) {}
          }
          await postJson('/account/passkeys/register/verify', {
            id: cred.id,
            name: name,
            transports: transports.join(','),
            response: {
              clientDataJSON: bytesToB64url(r.clientDataJSON),
              attestationObject: bytesToB64url(r.attestationObject),
            },
          }, true);
          window.location.reload();
        } catch (e) {
          showError(e);
        }
      });
    }
  });
})();
