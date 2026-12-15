/* Set the theme before first paint (classic script in <head>; the module runtime does the rest). */
(function () {
  try { document.documentElement.dataset.theme = localStorage.getItem('twin_theme') === 'light' ? 'light' : 'dark'; }
  catch (e) { document.documentElement.dataset.theme = 'dark'; }
})();
