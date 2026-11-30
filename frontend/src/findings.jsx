import './findings.css';
import React, { useLayoutEffect } from 'react';
import { createRoot } from 'react-dom/client';
import { PageHeading, StatusBadge } from './components.jsx';
import { MantineProvider, NativeSelect, TextInput, UnstyledButton } from '@mantine/core';

const columns = ['severity', 'vulnerability', 'component', 'service_env', 'state', 'due'];

function FindingPresets({ label, presets }) {
  return (
    <nav className="presets" aria-label={label}>
      {presets.map(({ Label, URL, Active }) => (
        <a key={URL} className="chip" href={URL} aria-current={Active ? 'true' : undefined}>
          {Label}
        </a>
      ))}
    </nav>
  );
}

function FindingFilters({ model, labels }) {
  return (
    <form className="filter-panel" method="get" action="/findings">
      <div className="filter-grid">
        <TextInput unstyled className="findings-query" classNames={{ label: 'findings-filter-label', input: 'text' }}
          name="q" type="search" label={labels['filter.q']} defaultValue={model.Query}
          placeholder="CVE-2021-44228, log4j, openssl" />
        <TextInput unstyled classNames={{ label: 'findings-filter-label', input: 'text' }}
          name="assignee" label={labels['filter.assignee']} defaultValue={model.Assignee} />
        {model.Selects.map(({ Name, Value, Options }) => (
          <NativeSelect unstyled key={Name} name={Name} label={labels['filter.' + Name]} defaultValue={Value}
            classNames={{ label: 'findings-filter-label', section: 'findings-select-chevron' }}
            data={Options.map(({ Value, Label }) => ({ value: Value, label: Label }))} />
        ))}
      </div>
      {model.Repository && <input type="hidden" name="repository" value={model.Repository} />}
      {model.Component && <input type="hidden" name="component" value={model.Component} />}
      <div className="filter-actions">
        <label className="toggle">
          <input type="checkbox" name="open" value="1" defaultChecked={model.Open} />
          <span>{labels['filter.open_only']}</span>
        </label>
        <span className="spacer" />
        <a className="btn ghost" href="/findings">{labels['filter.reset']}</a>
        <UnstyledButton className="btn primary" type="submit">{labels['filter.apply']}</UnstyledButton>
      </div>
    </form>
  );
}

function ActiveFindingFilters({ filters, labels }) {
  if (!filters?.length) return null;

  return (
    <div className="active-filters">
      <span className="muted">{labels.active_filters}</span>
      {filters.map(({ Label, Value, RemoveURL, RemoveLabel }) => (
        <a key={RemoveURL} className="chip removable" href={RemoveURL} aria-label={RemoveLabel}>
          {Value ? <>{Label}: <strong>{Value}</strong></> : Label}
          <span aria-hidden="true">×</span>
        </a>
      ))}
      <a className="clear" href="/findings">{labels.clear_all}</a>
    </div>
  );
}

function FindingRow({ row, unregisteredLabel }) {
  return (
    <tr>
      <td>
        <StatusBadge className={'pill sev-' + row.Severity}>{row.Severity}</StatusBadge>
        {row.KEV && <> <StatusBadge className="tag kev">KEV</StatusBadge></>}
      </td>
      <td>
        <a href={row.URL}>{row.Vulnerability}</a>
        {row.Aliases && <div className="meta">{row.Aliases}</div>}
      </td>
      <td><code>{row.Component}</code></td>
      <td>
        <a href={row.ServiceURL}>{row.Service}</a> / {row.Environment}
        {!row.Registered && <> <StatusBadge className="tag warn">{unregisteredLabel}</StatusBadge></>}
      </td>
      <td>
        <span className={'state ' + row.StateClass}>{row.State}</span>
        {row.Assignee && <div className="meta">👤 {row.Assignee}</div>}
      </td>
      <td className="nowrap">
        {row.Due ? <span className={row.Overdue ? 'late' : undefined}>{row.Due}</span> : <span className="muted">—</span>}
      </td>
    </tr>
  );
}

function FindingResults({ rows, pager, empty, labels }) {
  if (!rows.length) {
    return <div className="empty"><p>{empty.Message}</p><a href={empty.URL}>{empty.Action}</a></div>;
  }

  return (
    <>
      <div className="scroll">
        <table>
          <thead>
            <tr>{columns.map((key) => <th key={key} scope="col">{labels['col.' + key]}</th>)}</tr>
          </thead>
          <tbody>
            {rows.map((row) => <FindingRow key={row.URL} row={row} unregisteredLabel={labels.unregistered} />)}
          </tbody>
        </table>
      </div>
      <div className="result-pages">
        <p className="muted">{pager.Summary}</p>
        {(pager.Previous || pager.Next) && (
          <nav aria-label={labels.pagination}>
            {pager.Previous && <a className="btn ghost small" rel="prev" href={pager.Previous}>{labels.previous_page}</a>}
            {pager.Next && <a className="btn ghost small" rel="next" href={pager.Next}>{labels.next_page}</a>}
          </nav>
        )}
      </div>
    </>
  );
}

function Findings({ model, onReady }) {
  const labels = model.Labels;
  useLayoutEffect(onReady, [onReady]);

  return (
    <>
      <PageHeading>{labels.findings} <StatusBadge className="count-badge">{model.Total}</StatusBadge></PageHeading>
      <FindingPresets label={labels.filters} presets={model.Presets} />
      <FindingFilters model={model} labels={labels} />
      <ActiveFindingFilters filters={model.Active} labels={labels} />
      <FindingResults rows={model.Rows} pager={model.Pager} empty={model.Empty} labels={labels} />
    </>
  );
}

const mount = document.getElementById('findings-react');
const fallback = document.getElementById('findings-fallback');
const model = JSON.parse(mount.dataset.model);
const scheme = document.documentElement.dataset.theme ?? 'auto';

createRoot(mount).render(
  <MantineProvider forceColorScheme={scheme === 'auto' ? undefined : scheme}
    defaultColorScheme={scheme} withCssVariables={false} withGlobalClasses={false}>
    <Findings model={model} onReady={() => {
      fallback.hidden = true;
      mount.hidden = false;
    }} />
  </MantineProvider>,
);
