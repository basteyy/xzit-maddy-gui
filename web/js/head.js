// Sets theme and language before the first paint, so the page does not flash.
(() => {
  const read = (k) => { try { return localStorage.getItem(k) || ''; } catch { return ''; } };
  const dark = matchMedia('(prefers-color-scheme: dark)');
  window.mxgTheme = () => {
    const t = read('mxg-theme') || (dark.matches ? 'dark' : 'light');
    document.documentElement.setAttribute('data-bs-theme', t);
  };
  window.mxgLang = read('mxg-lang') || ((navigator.language || 'en').toLowerCase().startsWith('de') ? 'de' : 'en');
  document.documentElement.lang = window.mxgLang;
  dark.addEventListener('change', window.mxgTheme);
  window.mxgTheme();
})();
