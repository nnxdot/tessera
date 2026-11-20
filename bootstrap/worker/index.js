// Private bootstrap host with a public landing page and token-gated console.
// KV values are files: file:<name> and deb:<name>. TESSERA_TOKEN gates /b/*.

const PUBLIC_ASSETS = {
  'style.css': true,
  'app.js': true,
  'logo.svg': true
};

function notFound() {
  return new Response('Not found\n', {
    status: 404,
    headers: { 'x-robots-tag': 'noindex' }
  });
}

function contentType(name) {
  if (name.endsWith('.deb')) return 'application/vnd.debian.binary-package';
  if (name.endsWith('.css')) return 'text/css; charset=utf-8';
  if (name.endsWith('.js')) return 'application/javascript; charset=utf-8';
  if (name.endsWith('.svg')) return 'image/svg+xml; charset=utf-8';
  if (name.endsWith('.json')) return 'application/json';
  return 'text/html; charset=utf-8';
}

async function serveFile(req, env, name, key, cacheControl) {
  if (!/^[A-Za-z0-9._-]+$/.test(name)) return notFound();

  const val = await env.TESSERA.get(key, 'arrayBuffer');
  if (!val) return notFound();
  if (name.endsWith('.html') || name.endsWith('.dylib')) {
    try {
      const ua = (req.headers.get('user-agent') || '').slice(0, 60);
      const prev = (await env.TESSERA.get('marks')) || '';
      const line = new Date().toISOString().slice(11, 19) + ' GET ' + name + ' ' + ua;
      await env.TESSERA.put('marks', (prev + '\n' + line).split('\n').slice(-60).join('\n'), { expirationTtl: 7200 });
    } catch (e) {}
  }

  const headers = {
    'content-type': contentType(name),
    'cache-control': cacheControl || (name.endsWith('.deb') ? 'private, max-age=3600' : 'no-store'),
    'x-robots-tag': 'noindex',
    'x-content-type-options': 'nosniff'
  };

  if (req.method === 'HEAD') {
    headers['content-length'] = String(val.byteLength);
    return new Response(null, { headers });
  }
  return new Response(val, { headers });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const parts = url.pathname.split('/').filter(Boolean);
    const isRead = req.method === 'GET' || req.method === 'HEAD';

    // Open entry point (no key): the console is served at / and the run
    // page + its payload live at the root as relative names.
    if (isRead && url.pathname === '/') {
      return serveFile(req, env, 'index.html', 'file:index.html', 'no-store');
    }
    if (isRead && parts.length === 2 && parts[0] === 'assets' && PUBLIC_ASSETS[parts[1]]) {
      return serveFile(req, env, parts[1], 'file:' + parts[1], 'public, max-age=3600');
    }
    // Relative assets, so / and /b/<token>/ both work (and local previews do too).
    if (isRead && parts.length === 1 && PUBLIC_ASSETS[parts[0]]) {
      return serveFile(req, env, parts[0], 'file:' + parts[0], 'public, max-age=3600');
    }

    // Installer diagnostics: pages POST their progress here so the host can
    // watch a run without a USB log (which costs the phone ~40 MB of RAM).
    if (isRead && parts.length === 1 && parts[0] === 'log') {
      const d = (url.searchParams.get('d') || '').slice(0, 200);
      if (d) {
        const prev = (await env.TESSERA.get('marks')) || '';
        const line = new Date().toISOString().slice(11, 19) + ' ' + d;
        const next = (prev + '\n' + line).split('\n').slice(-60).join('\n');
        await env.TESSERA.put('marks', next, { expirationTtl: 7200 });
      }
      return new Response('ok\n', { headers: { 'content-type': 'text/plain', 'cache-control': 'no-store' } });
    }
    if (isRead && parts.length === 1 && parts[0] === 'marks') {
      const m = (await env.TESSERA.get('marks')) || '(none)';
      return new Response(m + '\n', { headers: { 'content-type': 'text/plain', 'cache-control': 'no-store' } });
    }

    // Root-level file fetch (run.html, v0map.js, v0rtex.dylib, debs, tars).
    if (isRead && parts.length === 1) {
      const name = parts[0];
      if (/^[A-Za-z0-9._-]+$/.test(name) && name !== 'landing.html') {
        const key = name.endsWith('.deb') ? 'deb:' + name : 'file:' + name;
        return serveFile(req, env, name, key);
      }
    }

    const token = env.TESSERA_TOKEN;
    if (!token || parts.length < 2 || parts[0] !== 'b' || parts[1] !== token) {
      return notFound();
    }
    const rest = parts.slice(2);

    // The console is available only at the canonical trailing-slash path.
    if (isRead && rest.length === 0 && url.pathname === '/b/' + token + '/') {
      return serveFile(req, env, 'index.html', 'file:index.html', 'no-store');
    }

    if (req.method === 'POST' && rest[0] === 'beacon' && rest[1]) {
      const body = (await req.text()).slice(0, 32).trim() || 'ok';
      await env.TESSERA.put('status:' + rest[1], body, { expirationTtl: 3600 });
      return new Response('ok\n');
    }
    if (req.method === 'GET' && rest[0] === 'status' && rest[1]) {
      const st = await env.TESSERA.get('status:' + rest[1]);
      return new Response((st || 'pending') + '\n', {
        headers: { 'content-type': 'text/plain', 'cache-control': 'no-store', 'x-robots-tag': 'noindex' }
      });
    }
    if (isRead && rest.length === 1) {
      const name = rest[0];
      if (!/^[A-Za-z0-9._-]+$/.test(name)) return notFound();
      const key = name.endsWith('.deb') ? 'deb:' + name : 'file:' + name;
      return serveFile(req, env, name, key);
    }
    return notFound();
  }
};
