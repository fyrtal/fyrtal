// Puts the chosen theme on the page before it is drawn, so a dark page never
// flashes white. Light unless the person chose dark; `app.js` changes the choice.
try {
  if (localStorage.getItem('fyrtal-theme') === 'dark') {
    document.documentElement.classList.add('dark');
    document.querySelector('meta[name="theme-color"]').content = '#0a0a0a';
  }
} catch { /* storage is closed to the page: light it is */ }
