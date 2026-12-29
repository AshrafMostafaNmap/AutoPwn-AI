// Loaded synchronously before React renders (same-origin file, allowed by CSP `default-src 'self'`).
// Matches ThemeProvider.storedTheme(): honors saved choice, else follows OS preference on first visit.
(function () {
  var KEY = "autopwn.theme";
  var mq = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)") : null;
  function readChoice() {
    try {
      var saved = localStorage.getItem(KEY);
      if (saved === "light" || saved === "dark" || saved === "system") return saved;
    } catch (e) {}
    return mq && mq.matches ? "dark" : "light";
  }
  function apply() {
    var choice = readChoice();
    var dark = choice === "dark" || (choice === "system" && mq && mq.matches);
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  }
  if (mq && mq.addEventListener) mq.addEventListener("change", apply);
  apply();
})();
