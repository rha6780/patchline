import React from 'react';
import { createRoot } from 'react-dom/client';
import { HeadingContent, Intro } from './components.jsx';

const page = document.querySelector('main[data-page]');

if (page?.dataset.page === 'landing') {
  const intro = page.querySelector('.landing-intro');
  const link = intro.querySelector('a');
  const features = Array.from(page.querySelectorAll('.landing-features section'), (feature) => ({
    title: feature.querySelector('h2').textContent,
    body: feature.querySelector('p').textContent,
  }));
  const model = {
    title: intro.querySelector('h1').textContent,
    summary: intro.querySelector('p').textContent,
    signIn: { href: link.getAttribute('href'), label: link.textContent },
    features,
  };
  createRoot(page.querySelector('[data-intro]')).render(<Intro {...model} />);
} else if (page) {
  // Only mount the existing title contents so adjacent links, forms and
  // server-rendered sections retain their state and native behavior.
  for (const heading of page.querySelectorAll('h1, h2')) {
    const nodes = Array.from(heading.childNodes);
    if (!nodes.every((node) => node.nodeType === Node.TEXT_NODE ||
      (node instanceof HTMLSpanElement && node.matches('.pill, .tag, .count-badge')))) continue;

    const parts = nodes.map((node) => ({
      text: node.textContent,
      badge: node instanceof HTMLSpanElement ? node.className : undefined,
    }));
    createRoot(heading).render(<HeadingContent parts={parts} />);
  }
}
