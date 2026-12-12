// Applies the saved colour theme before the app renders, so a dark page never flashes light.
// A separate file (not inline) because the Content-Security-Policy allows only the site's own scripts.
// Keep the key and logic in sync with src/lib/theme.ts.
;(function () {
  var pref = 'system'
  try {
    pref = localStorage.getItem('theme') || 'system'
  } catch (e) {
    /* storage blocked: follow the system */
  }
  var dark = pref === 'dark' || (pref !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.classList.toggle('dark', dark)
})()
