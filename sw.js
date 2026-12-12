// sw.js - Awlelo - PWA + Push + Sonnerie Appel / Message - COMPLET
const CACHE_NAME = 'awlelo-v3';
const FICHIERS_A_CACHER = [
  '/',
  '/index.php',
  '/createur_dashboard.php',
  '/dashboard.php',
  '/messagerie.php',
  '/falezem.php',
  '/marche.php',
  '/offline.html',
  '/logo.png',
  '/sonnerie.mp3',
  '/manifest.webmanifest'
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE_NAME).then(c => c.addAll(FICHIERS_A_CACHER)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.map(k => k !== CACHE_NAME ? caches.delete(k) : null))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  e.respondWith(
    fetch(e.request).then(res => {
      const copy = res.clone();
      caches.open(CACHE_NAME).then(c => c.put(e.request, copy));
      return res;
    }).catch(() => caches.match(e.request).then(cached => cached || caches.match('/offline.html')))
  );
});

// ========== PUSH : ca sonne meme quand le site est ferme ==========
self.addEventListener('push', (e) => {
  let data = { title: 'Awlelo', body: 'Nouvelle notification', url: '/messagerie.php', tag: 'awlelo', type: 'message' };
  try { if (e.data) data = Object.assign(data, e.data.json()); } catch (err) {}

  const isCall = data.type === 'call';
  const options = {
    body: data.body,
    icon: '/logo.png',
    badge: '/logo.png',
    image: data.image || undefined,
    tag: data.tag,
    renotify: true,
    requireInteraction: isCall, // appel : la notif ne disparait pas toute seule
    silent: false, // on veut le son systeme du telephone
    vibrate: data.vibrate || (isCall ? [500,200,500,200,500] : [200,100,200]),
    data: { url: data.url || '/messagerie.php', type: data.type || 'message', appel_id: data.appel_id || null, typeAppel: data.typeAppel || 'audio', de_id: data.de_id || null },
    actions: isCall ? [
      { action: 'accepter', title: '✅ Accepter' },
      { action: 'refuser', title: '❌ Refuser' }
    ] : [
      { action: 'ouvrir', title: '👀 Ouvrir' }
    ]
  };
  e.waitUntil(self.registration.showNotification(data.title, options));

  // Pour un appel : on renvoie la notif toutes les 5 sec tant que personne ne repond pas, comme WhatsApp
  // On arrete quand l'utilisateur clique Accepter / Refuser, ou apres 30 sec
  if (isCall) {
    e.waitUntil((async () => {
      for (let i = 0; i < 5; i++) {
        await new Promise(r => setTimeout(r, 5000));
        const notifs = await self.registration.getNotifications({ tag: data.tag });
        if (!notifs.length) break; // deja accepte / refuse
        await self.registration.showNotification(data.title, options);
      }
    })());
  }
});

// ========== CLIC SUR LA NOTIF ==========
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const d = e.notification.data || {};
  const url = d.url || '/messagerie.php';

  // Si c'est un appel et que l'utilisateur refuse depuis la notif
  if (d.type === 'call' && e.action === 'refuser') {
    // On previent le site que l'appel est refuse (le site fera la bulle "Appel refuse")
    e.waitUntil(fetch('/messagerie.php?signal=1', {
      method: 'POST',
      body: new URLSearchParams({ csrf_token: '', type: 'refuser', vers_id: d.de_id || 0, appel_id: d.appel_id || '', payload: '{}' })
    }).catch(() => {}));
    return;
  }

  // Sinon on ouvre / on ramene la page au premier plan
  e.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
    for (const c of list) {
      if (c.url.includes(url.split('?')[0]) && 'focus' in c) { c.navigate(url); return c.focus(); }
    }
    if (clients.openWindow) return clients.openWindow(url);
  }));
});

self.addEventListener('notificationclose', (e) => {
  // Si on ferme la notif d'appel sans accepter, on considere que c'est manque
  const d = e.notification.data || {};
  if (d.type === 'call') {
    // Rien a faire ici, le timeout de 30 sec dans messagerie.php loguera "manque"
  }
});