// Muestra el puntaje mientras se elige. El servidor lo vuelve a calcular al guardar.
(function () {
  var f = document.getElementById('cvss'); if (!f) return;
  var P = { AV: { N: .85, A: .62, L: .55, P: .2 }, AC: { L: .77, H: .44 }, UI: { N: .85, R: .62 }, X: { N: 0, L: .22, H: .56 } }, K = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  window.cvss31 = function (v) {
    var c = v.S === 'C', pr = { N: .85, L: c ? .68 : .62, H: c ? .5 : .27 }[v.PR], iss = 1 - (1 - P.X[v.C]) * (1 - P.X[v.I]) * (1 - P.X[v.A]);
    var i = c ? 7.52 * (iss - .029) - 3.25 * Math.pow(iss - .02, 15) : 6.42 * iss; if (i <= 0) return 0;
    var n = Math.round(Math.min((c ? 1.08 : 1) * (i + 8.22 * P.AV[v.AV] * P.AC[v.AC] * pr * P.UI[v.UI]), 10) * 100000);
    return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10;
  };
  function ver() {
    var d = new FormData(f), v = {}, falta = 0; K.forEach(function (k) { v[k] = d.get(k); if (!v[k]) falta++; });
    var n = '', s; if (!falta) { s = cvss31(v); n = s === 0 ? 'Ninguna' : s < 4 ? 'Baja' : s < 7 ? 'Media' : s < 9 ? 'Alta' : 'Crítica'; }
    document.getElementById('pts').textContent = falta ? '–' : s.toFixed(1);
    document.getElementById('niv').textContent = falta ? (falta === 1 ? 'Falta 1 fila' : 'Faltan ' + falta + ' filas') : n;
    document.getElementById('vec').textContent = falta ? '' : 'CVSS:3.1/' + K.map(function (k) { return k + ':' + v[k]; }).join('/');
    f.querySelectorAll('.escala td').forEach(function (t) { t.classList.toggle('aca', t.dataset.n === n); });
  }
  f.addEventListener('change', ver); ver();
})();
