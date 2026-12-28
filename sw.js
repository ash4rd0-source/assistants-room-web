// Assistants Room service worker: Web Push notifications.
// No secrets here. Payload comes from the send-push Edge Function.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (_) {
    data = { body: event.data ? event.data.text() : "" };
  }
  const title = data.title || "غرفة المساعدين";
  const options = {
    body: data.body || "رسالة جديدة",
    tag: data.tag || "room-message",
    renotify: true,
    icon: "icon-192.png",
    badge: "icon-192.png",
    dir: "rtl",
    lang: "ar",
    data: { url: data.url || "./" }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const requested = new URL(event.notification.data?.url || "./", self.registration.scope);
  const target = requested.href.startsWith(self.registration.scope)
    ? requested.href
    : self.registration.scope;
  event.waitUntil((async () => {
    const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of clients) {
      if (client.url.startsWith(self.registration.scope)) {
        await client.focus();
        if ("navigate" in client) { try { await client.navigate(target); } catch (_) {} }
        return;
      }
    }
    await self.clients.openWindow(target);
  })());
});

// If the browser rotates the push subscription, tell open pages to re-sync;
// if none is open, the page re-syncs on next visit (see app.js).
self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil((async () => {
    const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    clients.forEach(c => c.postMessage({ type: "push-subscription-changed" }));
  })());
});
