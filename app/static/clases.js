// Inicio: cada clase se pliega o se despliega con su flechita, y el navegador recuerda cómo la dejaste.
// La primera vez queda abierta solo la clase del laboratorio que te toca.
(function () {
  var CLAVE = 'neluxlabs-clases', guardado = {};
  try { guardado = JSON.parse(localStorage.getItem(CLAVE)) || {}; } catch (e) {}
  var clases = document.querySelectorAll('details.clase');
  function guardar() { try { localStorage.setItem(CLAVE, JSON.stringify(guardado)); } catch (e) {} }
  clases.forEach(function (d) {
    var c = d.getAttribute('data-clase');
    if (c in guardado) d.open = guardado[c];
    d.addEventListener('toggle', function () { guardado[c] = d.open; guardar(); });
  });
  document.querySelectorAll('[data-todas]').forEach(function (b) {
    b.addEventListener('click', function () {
      var abrir = b.getAttribute('data-todas') === '1';
      clases.forEach(function (d) { d.open = abrir; guardado[d.getAttribute('data-clase')] = abrir; });
      guardar();
    });
  });
})();
