try {
  var m = document.querySelector('meta[name="color-scheme"]');
  var s = localStorage.getItem('lascito_theme');
  if (m && (s === 'light' || s === 'dark')) {
    m.setAttribute('content', s);
  }
} catch (_) {
  /* ignore storage errors */
}
