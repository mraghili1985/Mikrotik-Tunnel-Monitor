// TunnelMonitor - Telegram relay (Cloudflare Worker)
//
// Used when a router cannot reach api.telegram.org through its tunnels
// (for example a server with a single tunnel that is down). The router
// sends the same request to this Worker, which passes it to Telegram.
//
// - Only POST .../bot<token>/sendMessage is relayed; everything else: 404
// - The X-Relay-Key header must match the RELAY_KEY secret, else 403
// - Nothing is stored or logged by this code
//
// Set the secret in the dashboard: Worker > Settings > Variables and
// Secrets > Add > type "Secret", name RELAY_KEY.

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "POST" ||
        !/^\/bot\d+:[A-Za-z0-9_-]+\/sendMessage$/.test(url.pathname)) {
      return new Response("not found", { status: 404 });
    }
    if (!env.RELAY_KEY || request.headers.get("X-Relay-Key") !== env.RELAY_KEY) {
      return new Response("forbidden", { status: 403 });
    }
    const tg = await fetch("https://api.telegram.org" + url.pathname, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: await request.text(),
    });
    return new Response(await tg.text(), {
      status: tg.status,
      headers: { "Content-Type": "application/json" },
    });
  },
};
