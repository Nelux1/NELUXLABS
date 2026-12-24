// Avisa cuando se ejecuta alert() y le pide la flag al servidor.
(function(){var original=window.alert.bind(window),listo=false;
window.alert=function(m){original(m);if(listo)return;listo=true;
var q=new URLSearchParams(location.search).get('q')||'',h='';try{h=decodeURIComponent(location.hash.slice(1))}catch(e){h=location.hash}
fetch('/lab/'+window.LAB+'/alerta',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({entrada:window.LAB==='16-2'?h:q})}).then(function(r){return r.json()}).then(function(j){
var poner=function(){var d=document.createElement('div');d.className=j.flag?'nota':'er';d.id='resultado';d.style.margin='20px';d.textContent=j.flag?'¡Lo lograste! Tu flag: '+j.flag:j.error;document.querySelector('.nl').after(d);if(!j.flag)listo=false};
document.readyState==='loading'?document.addEventListener('DOMContentLoaded',poner):poner()})}})();
