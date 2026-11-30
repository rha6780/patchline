import React from 'react';

export function StatusBadge({ className, children }) {
  return <span className={className}>{children}</span>;
}

export function HeadingContent({ parts }) {
  return parts.map(({ text, badge }, index) => badge
    ? <StatusBadge key={index} className={badge}>{text}</StatusBadge>
    : text);
}

export function PageHeading({ children }) {
  return <header className="page-head"><h1>{children}</h1></header>;
}

export function Intro({ title, summary, signIn, features }) {
  return (
    <>
      <section className="landing-intro">
        <h1>{title}</h1>
        <p className="muted">{summary}</p>
        <a className="btn primary" href={signIn.href}>{signIn.label}</a>
      </section>
      <div className="landing-features">
        {features.map(({ title, body }) => (
          <section key={title} className="card">
            <h2>{title}</h2>
            <p className="muted">{body}</p>
          </section>
        ))}
      </div>
    </>
  );
}
