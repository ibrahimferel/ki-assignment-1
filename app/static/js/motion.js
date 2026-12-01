// Motion layer for the signed-in pages (see css/motion.css).
// Two small effects, both purely visual and both skipped for people who ask
// for reduced motion:
//  * panels below the first screen fade up when scrolled into view;
//  * cards light up where the mouse pointer is.
// Positions are set through the CSSOM (style.setProperty), which the content
// security policy allows; no inline style attribute is written.
(() => {
  'use strict';

  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  // ------------------------------------------------------ scroll reveal
  if ('IntersectionObserver' in window) {
    const below = Array.from(document.querySelectorAll('.vault-content > .panel, .vault-content > section.panel'))
      .filter((node) => node.getBoundingClientRect().top > window.innerHeight);
    if (below.length) {
      document.documentElement.classList.add('motion-ready');
      const observer = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add('is-in');
          observer.unobserve(entry.target);
        });
      }, { rootMargin: '0px 0px -8% 0px' });
      below.forEach((node) => {
        node.classList.add('reveal');
        observer.observe(node);
      });
    }
  }

  // ---------------------------------------------------- pointer light
  if (!window.matchMedia('(pointer: fine)').matches) return;
  const SELECTOR = '.panel, .overview-card, .mode-tab';
  let frame = 0;
  let last = null;
  document.addEventListener('pointermove', (event) => {
    last = event;
    if (frame) return;
    frame = window.requestAnimationFrame(() => {
      frame = 0;
      const card = last.target instanceof Element ? last.target.closest(SELECTOR) : null;
      if (!card) return;
      const box = card.getBoundingClientRect();
      card.style.setProperty('--mx', `${last.clientX - box.left}px`);
      card.style.setProperty('--my', `${last.clientY - box.top}px`);
    });
  }, { passive: true });
})();
