// Sets the colour theme before the first paint, from the one value the
// console keeps in the browser. A classic script, so it runs before the page.
(function () {
  try {
    var saved = window.localStorage.getItem("nsbos.theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (error) {
    // storage is unavailable: the system setting applies
  }
})();
