// Cuenta regresiva de la próxima pista. Al llegar a cero recarga para mostrar el botón (el servidor decide).
(function () {
  var e = document.querySelector('[data-faltan]'); if (!e) return;
  var r = e.querySelector('.reloj'), fin = Date.now() + (+e.dataset.faltan) * 1000;
  var t = setInterval(function () {
    var s = Math.max(0, Math.round((fin - Date.now()) / 1000));
    r.textContent = Math.floor(s / 60) + ':' + ('0' + s % 60).slice(-2);
    if (!s) { clearInterval(t); location.hash = 'pistas'; location.reload(); }
  }, 1000);
})();
