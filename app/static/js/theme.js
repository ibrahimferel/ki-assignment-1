// Light / dark theme for the signed-in pages (palette in css/theme.css).
//
// This file is loaded in <head> WITHOUT defer, so the theme is set before
// the first paint and the page never flashes in the wrong colours.
// The choice is a display preference only, so it is kept in localStorage;
// with no saved choice the page follows the system setting.
(() => {
  'use strict';

  const KEY = 'medvault-theme';
  const root = document.documentElement;
  const media = window.matchMedia('(prefers-color-scheme: light)');

  function saved() {
    try {
      const value = window.localStorage.getItem(KEY);
      return value === 'light' || value === 'dark' ? value : null;
    } catch (_) {
      return null; // storage blocked: just follow the system
    }
  }

  function apply(theme) {
    root.dataset.theme = theme;
    const button = document.getElementById('theme-toggle');
    if (button) {
      const next = theme === 'light' ? 'dark' : 'light';
      button.setAttribute('aria-label', `Switch to ${next} mode`);
      button.setAttribute('aria-pressed', String(theme === 'light'));
      button.title = `Switch to ${next} mode`;
    }
  }

  apply(saved() || (media.matches ? 'light' : 'dark'));

  // Follow the system while the user has not picked a theme themselves.
  media.addEventListener('change', (event) => {
    if (!saved()) apply(event.matches ? 'light' : 'dark');
  });

  document.addEventListener('DOMContentLoaded', () => {
    apply(root.dataset.theme);
    // Colour transitions only after the first paint, never on page load.
    window.requestAnimationFrame(() => root.classList.add('theme-ready'));
    const button = document.getElementById('theme-toggle');
    if (!button) return;
    button.addEventListener('click', () => {
      const theme = root.dataset.theme === 'light' ? 'dark' : 'light';
      apply(theme);
      try { window.localStorage.setItem(KEY, theme); } catch (_) { /* not saved */ }
    });
  });
})();
