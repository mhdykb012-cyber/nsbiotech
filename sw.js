const CACHE='nsbio-tech-pwa-v9b';
const CORE=['./','./index.html','./config.js','./manifest.webmanifest','./icons/icon-192.png','./icons/icon-512.png','./icons/apple-touch-icon.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(CORE)).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==CACHE).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
// Réseau d'abord (les mises à jour arrivent tout de suite), mais si le réseau met plus de 3,5 s à répondre,
// l'application s'ouvre immédiatement depuis le cache pendant que la mise à jour se termine en arrière-plan.
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET')return;
  const u=new URL(e.request.url);if(u.origin!==self.location.origin)return;
  if(/^\/(rest|auth)\//.test(u.pathname))return;   // jamais de cache pour les appels à la base de données
  e.respondWith((async()=>{
    const cache=await caches.open(CACHE);
    const net=fetch(e.request).then(r=>{if(r.ok)cache.put(e.request,r.clone());return r});
    e.waitUntil(net.catch(()=>{}));
    const cached=await cache.match(e.request)||(e.request.mode==='navigate'?await cache.match('./index.html',{ignoreSearch:true}):undefined);
    if(!cached)return net.catch(()=>Response.error());
    return Promise.race([net.catch(()=>cached),new Promise(res=>setTimeout(()=>res(cached),3500))]);
  })());
});
