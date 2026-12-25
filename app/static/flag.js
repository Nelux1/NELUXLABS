// En un laboratorio: cuando conseguís la flag aparece un aviso para copiarla o llevarla a la consigna.
// La ve en la página, y además el portal anota cuando te llegó por una API, un archivo, una cabecera o una cookie.
// En la consigna: la completa sola y te lleva a contar cómo lo hiciste.
(function () {
  var RE = /NELUX\{[0-9a-f]{16}\}/, campo = document.getElementById('f');
  if (campo) {
    var m = decodeURIComponent(location.hash).match(RE);
    if (m) { campo.value = m[0]; history.replaceState(null, '', location.pathname); }
    if (m || document.getElementById('cargada')) { var c = document.getElementById('c'); c.scrollIntoView({ block: 'center' }); c.focus(); }
    return;
  }
  var yo = document.currentScript, lab = (yo && yo.getAttribute('data-lab')) || (location.pathname.match(/^\/lab\/(\d+-\d+)\//) || [])[1];
  if (!lab) return;
  var puesta = null, caja = null;

  function copiar(f, b) {
    function listo() { b.textContent = '¡Copiada!'; setTimeout(function () { b.textContent = 'Copiar'; }, 1800); }
    function aMano() {  // el portal corre por http: fuera de localhost el navegador no deja usar navigator.clipboard
      var t = document.createElement('textarea'); t.value = f; t.style.cssText = 'position:fixed;opacity:0'; document.body.appendChild(t); t.select();
      try { document.execCommand('copy'); listo(); } catch (e) { b.textContent = 'Seleccionala y copiala'; }
      t.remove();
    }
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(f).then(listo, aMano); else aMano();
  }

  function mostrar(f, resuelto) {
    if (puesta === f) return; puesta = f;
    if (!document.getElementById('nlflag-css')) {  // estilos propios: hay laboratorios que imitan sitios reales y no cargan lab.css
      var s = document.createElement('style'); s.id = 'nlflag-css';
      s.textContent = '.nlflag{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:2147483000;background:#39ff7e;color:#04140b;border:3px solid #04140b;box-shadow:0 6px 24px #0006;padding:12px 16px;font:bold 16px monospace;display:flex;flex-wrap:wrap;align-items:center;gap:10px;max-width:calc(100vw - 24px)}'
        + '.nlflag code{background:#04140b;color:#7dffae;padding:4px 8px;font:bold 16px monospace;user-select:all;overflow-wrap:anywhere}'
        + '.nlflag button,.nlflag a{font:bold 15px monospace;background:#04140b;color:#39ff7e;border:0;padding:8px 12px;cursor:pointer;text-decoration:none;border-radius:0}'
        + '.nlflag button:hover,.nlflag a:hover{color:#fff}.nlflag .x{background:none;color:#04140b;padding:4px 6px}';
      document.head.appendChild(s);
    }
    if (caja) caja.remove();
    caja = document.createElement('div'); caja.className = 'nlflag'; caja.setAttribute('role', 'status');
    var txt = document.createElement('span'); txt.textContent = resuelto ? 'Ya cargaste este laboratorio. Tu flag:' : '¡Conseguiste la flag!';
    var cod = document.createElement('code'); cod.textContent = f;
    var bc = document.createElement('button'); bc.type = 'button'; bc.textContent = 'Copiar'; bc.onclick = function () { copiar(f, bc); };
    var ir = document.createElement('a'); ir.href = '/desafio/' + lab + (resuelto ? '' : '#' + encodeURIComponent(f)); ir.textContent = resuelto ? 'Ver la consigna' : 'Cargarla en la consigna →';
    var x = document.createElement('button'); x.type = 'button'; x.className = 'x'; x.title = 'Cerrar'; x.textContent = '✕'; x.onclick = function () { caja.remove(); };
    caja.append(txt, cod, bc, ir, x); document.body.appendChild(caja);
  }

  function mirar() { var m = document.body && document.body.textContent.match(RE); if (m) mostrar(m[0], false); }
  function preguntar() {
    if (document.hidden) return;
    fetch('/flag/' + lab, { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && d.flag) mostrar(d.flag, d.resuelto); })
      .catch(function () {});
  }
  mirar(); preguntar();
  new MutationObserver(mirar).observe(document.body, { childList: true, subtree: true, characterData: true });
  // Si la flag te llegó por Burp, curl, la consola o un archivo, al volver a la pestaña aparece el aviso.
  window.addEventListener('focus', preguntar); document.addEventListener('visibilitychange', preguntar);
})();
