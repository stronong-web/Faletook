// push_init.js - Abonnement Push + Sons Message / Appel quand le site est ouvert
// A inclure dans TOUTES les pages : <script src="/push_init.js"></script>
const VAPID_PUBLIC_KEY = 'BHq_hHZVCZYXbs7fDtVuxPbmRJfKHH0uCm9QA75TqJDDAPrZM7vRNS6ty10ShCF92X3euxjtfQcbuK2FCsWEg_A';

let sonMessage = null;
let sonnerieAppel = null;
let sonnerieEnCours = false;

function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - base64String.length % 4) % 4);
  const base64 = (base64String + padding).replace(/\-/g, '+').replace(/_/g, '/');
  const rawData = window.atob(base64);
  const outputArray = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; ++i) outputArray[i] = rawData.charCodeAt(i);
  return outputArray;
}

// --- Sons ---
function jouerSonMessage() {
  try {
    if (!sonMessage) sonMessage = new Audio('/sonnerie.mp3');
    sonMessage.currentTime = 0;
    sonMessage.play().catch(() => {});
    if (navigator.vibrate) navigator.vibrate([200, 100, 200]);
  } catch (e) {}
}
function demarrerSonnerieAppel() {
  if (sonnerieEnCours) return;
  sonnerieEnCours = true;
  try {
    if (!sonnerieAppel) { sonnerieAppel = new Audio('/sonnerie.mp3'); sonnerieAppel.loop = true; }
    sonnerieAppel.currentTime = 0;
    sonnerieAppel.play().catch(() => {});
    if (navigator.vibrate) navigator.vibrate([500, 200, 500, 200, 500]);
  } catch (e) {}
}
function arreterSonnerieAppel() {
  sonnerieEnCours = false;
  try { if (sonnerieAppel) { sonnerieAppel.pause(); sonnerieAppel.currentTime = 0; } } catch (e) {}
  if (navigator.vibrate) navigator.vibrate(0);
}
// On expose pour messagerie.php : quand l'appel arrive / se termine, on appelle ces fonctions
window.awleloJouerSonMessage = jouerSonMessage;
window.awleloDemarrerSonnerieAppel = demarrerSonnerieAppel;
window.awleloArreterSonnerieAppel = arreterSonnerieAppel;

// --- Abonnement Push : a appeler apres connexion ---
async function awleloActiverPush() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return;
  try {
    if (Notification.permission === 'denied') return;
    if (Notification.permission !== 'granted') {
      const perm = await Notification.requestPermission();
      if (perm !== 'granted') return;
    }
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: urlBase64ToUint8Array(VAPID_PUBLIC_KEY) });
    }
    // On envoie l'abonnement au serveur
    const csrf = window.CSRF_TOKEN || document.querySelector('input[name="csrf_token"]')?.value || '';
    await fetch('/push_subscribe.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subscription: sub.toJSON(), csrf_token: csrf })
    });
    console.log('Push Awlelo : abonne');
  } catch (e) { console.log('Push :', e); }
}

// On demande l'autorisation 3 sec apres l'entree, pour ne pas bloquer la page
window.addEventListener('load', () => { setTimeout(awleloActiverPush, 3000); });

// --- Quand un message arrive pendant que la page est ouverte ---
// stream.php / longPoll de messagerie.php doit appeler window.awleloJouerSonMessage() quand un message d'un autre arrive
// Pour les autres pages (index, falezem...), on ecoute aussi les messages du Service Worker
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'nouveau-message') jouerSonMessage();
    if (event.data && event.data.type === 'appel-entrant') demarrerSonnerieAppel();
    if (event.data && event.data.type === 'appel-termine') arreterSonnerieAppel();
  });
}