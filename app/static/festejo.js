// Papel picado al resolver un laboratorio. Se muestra una sola vez.
(function () {
  var f = document.getElementById('festejo'), c = f.querySelector('canvas'), b = document.getElementById('cerrar'), x = c.getContext('2d'), vivo = true, p = [];
  function cerrar() { vivo = false; f.remove(); document.removeEventListener('keydown', tecla); }
  function tecla(e) { if (e.key === 'Escape') cerrar(); }
  b.addEventListener('click', function () { cerrar(); var d = document.getElementById(b.dataset.ir); if (d) d.scrollIntoView(); }); document.addEventListener('keydown', tecla);
  f.addEventListener('click', function (e) { if (e.target === f || e.target === c) cerrar(); }); b.focus();
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  function medir() { c.width = innerWidth; c.height = innerHeight; } medir(); addEventListener('resize', medir);
  var col = ['#39ff7e', '#ffc53d', '#8fb7ff', '#ff8fa3', '#ffffff'];
  function tirar(n, ox, dir) { for (var i = 0; i < n; i++) p.push({ x: ox, y: c.height * .75, vx: dir * (3 + Math.random() * 11), vy: -(9 + Math.random() * 13), t: 6 + Math.random() * 9, a: Math.random() * 6, va: Math.random() * .3 - .15, c: col[i % 5] }); }
  var golpes = 0, antes = performance.now();
  function golpe() { if (!vivo || golpes++ > 3) return; tirar(90, 0, 1); tirar(90, c.width, -1); setTimeout(golpe, 900); } golpe();
  (function cuadro(ahora) {
    if (!vivo) return; var d = Math.min(3, Math.max(0, (ahora - antes) / 16.7)); antes = ahora; x.clearRect(0, 0, c.width, c.height);
    p = p.filter(function (q) { q.vy += .32 * d; q.vx *= Math.pow(.985, d); q.vy = Math.min(q.vy, 5); q.x += q.vx * d; q.y += q.vy * d; q.a += q.va * d;
      x.save(); x.translate(q.x, q.y); x.rotate(q.a); x.fillStyle = q.c; x.fillRect(-q.t / 2, -q.t / 3, q.t, q.t * .66); x.restore(); return q.y < c.height + 20; });
    if (p.length || golpes <= 3) requestAnimationFrame(cuadro);
  })(antes);
})();
