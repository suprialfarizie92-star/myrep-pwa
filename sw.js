// Hanya untuk notifikasi. Sengaja tidak menyimpan halaman, supaya aplikasi selalu memakai versi terbaru.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('push', e => {
  let d = {};
  try { d = e.data.json(); } catch { /* isi tidak terbaca: tetap tampilkan judul umum */ }
  // iPhone mencabut izin bila sebuah kiriman tidak menampilkan notifikasi, jadi selalu tampilkan.
  e.waitUntil(self.registration.showNotification(d.judul || 'My REP', { body: d.isi || '', icon: '/logo.png', badge: '/logo.png' }));
});

self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(([c]) => {
    if (!c) return self.clients.openWindow('/?info');
    c.postMessage('buka-info');
    return c.focus();
  }));
});
