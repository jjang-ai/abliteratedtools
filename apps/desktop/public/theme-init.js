// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

(function () {
  try {
    var bg = "#09090B";
    var raw = window.localStorage.getItem("abliterated.tools:settings:v2");
    if (raw) {
      var parsed = JSON.parse(raw);
      var id = parsed && typeof parsed.themeId === "string" ? parsed.themeId : "";
      if (id === "carbon-polar" || id === "cobalt-polar") {
        document.documentElement.setAttribute("data-theme", "carbon-polar");
        document.documentElement.setAttribute("data-appearance", "light");
        bg = "#F7F8FA";
      } else if (id === "carbon-oled" || id === "cobalt-oled") {
        document.documentElement.setAttribute("data-theme", "carbon-oled");
        document.documentElement.setAttribute("data-appearance", "dark");
        bg = "#000000";
      } else if (id === "lyber-obsidian") {
        document.documentElement.setAttribute("data-theme", "lyber-obsidian");
        document.documentElement.setAttribute("data-appearance", "dark");
        bg = "#0B0B0A";
      } else if (id === "lyber-oled") {
        document.documentElement.setAttribute("data-theme", "lyber-oled");
        document.documentElement.setAttribute("data-appearance", "dark");
        bg = "#000000";
      }
    }
    document.documentElement.style.setProperty("--bg-void", bg);
    document.documentElement.style.backgroundColor = bg;
  } catch (_) {}
})();
