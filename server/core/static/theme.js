/* Sets the colour mode before the first paint, so a dark page never flashes white.
   Loaded in <head> without defer; style.js keeps following later changes of the system setting. */
document.documentElement.setAttribute(
    "data-bs-theme",
    window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light",
);
