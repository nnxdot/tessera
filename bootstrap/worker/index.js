// Private bootstrap host. Everything lives under /b/<TESSERA_TOKEN>/.
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const parts = url.pathname.split('/').filter(Boolean);
    const token = env.TESSERA_TOKEN;
    if (!token || parts.length < 2 || parts[0] !== 'b' || parts[1] !== token) {
      return new Response('Not found\n', { status: 404, headers: { 'x-robots-tag': 'noindex' } });
    }
    const rest = parts.slice(2);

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
    if (req.method === 'GET' && rest.length === 1) {
      const name = rest[0];
      if (!/^[A-Za-z0-9._-]+$/.test(name)) return new Response('Not found\n', { status: 404 });
      const key = name.endsWith('.deb') ? 'deb:' + name : 'file:' + name;
      const val = await env.TESSERA.get(key, 'arrayBuffer');
      if (!val) return new Response('Not found\n', { status: 404, headers: { 'x-robots-tag': 'noindex' } });
      const type = name.endsWith('.deb') ? 'application/vnd.debian.binary-package'
                 : name.endsWith('.js') ? 'application/javascript; charset=utf-8'
                 : name.endsWith('.json') ? 'application/json'
                 : 'text/html; charset=utf-8';
      return new Response(val, {
        headers: {
          'content-type': type,
          'cache-control': name.endsWith('.deb') ? 'private, max-age=3600' : 'no-store',
          'x-robots-tag': 'noindex',
          'x-content-type-options': 'nosniff',
        }
      });
    }
    return new Response('Not found\n', { status: 404, headers: { 'x-robots-tag': 'noindex' } });
  }
};
