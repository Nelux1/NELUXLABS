// En un laboratorio: cuando aparece una flag, ofrece llevarla al formulario. En la consigna: la completa sola.
(function () {
  var campo = document.getElementById('f'), RE = /NELUX\{[0-9a-f]{16}\}/;
  if (campo) {
    var m = decodeURIComponent(location.hash).match(RE);
    if (m) { campo.value = m[0]; history.replaceState(null, '', location.pathname); var c = document.getElementById('c'); c.scrollIntoView({ block: 'center' }); c.focus(); }
    return;
  }
  var barra = document.querySelector('.nl'), puesta = false; if (!barra) return;
  function mirar() {
    if (puesta) return; var m = document.body.textContent.match(RE); if (!m) return; puesta = true;
    var a = document.createElement('a'); a.className = 'llevar'; a.href = barra.querySelector('a').getAttribute('href') + '#' + encodeURIComponent(m[0]); a.textContent = '¡Conseguiste la flag! Tocá acá para cargarla'; document.body.appendChild(a);
  }
  mirar(); new MutationObserver(mirar).observe(document.body, { childList: true, subtree: true });
})();
