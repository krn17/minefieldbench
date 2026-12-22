/* DomainFA Security - Minimal Theme & Copy Controller (strict CSP script-src 'self') */
(() => {
  "use strict";

  const THEME_KEY = "domainfa-minefieldbench-theme";
  const root = document.documentElement;
  try {
    if (localStorage.getItem(THEME_KEY) === "light") {
      root.classList.remove("dark");
    } else {
      root.classList.add("dark");
    }
  } catch (_) {
    root.classList.add("dark");
  }

  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const isDark = root.classList.toggle("dark");
      try {
        localStorage.setItem(THEME_KEY, isDark ? "dark" : "light");
      } catch (_) {}
    });
  }

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const el = document.getElementById(btn.getAttribute("data-copy-target"));
      if (!el || !navigator.clipboard || !navigator.clipboard.writeText) return;
      navigator.clipboard.writeText(el.textContent || "").then(() => {
        const orig = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = orig; }, 1400);
      }).catch(() => {});
    });
  });
})();
