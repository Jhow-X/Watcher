'use strict';
if (window.vigiaNative) {
  window.vigiaNative.aoCarregar((msg) => { document.getElementById('msg').textContent = msg; });
}
