import '@mantine/core/styles.layer.css';
import './findings.css';
import React, { useLayoutEffect } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Anchor, Badge, Button, Checkbox, Code, Group, MantineProvider,
  NativeSelect, Paper, Stack, Table, Text, TextInput, Title,
} from '@mantine/core';

const severityColors = {
  critical: 'red', high: 'orange', medium: 'yellow', low: 'blue', info: 'gray',
};

function Findings({ model, onReady }) {
  const t = (key) => model.Labels[key];
  useLayoutEffect(onReady, [onReady]);

  return (
    <Stack gap="md">
      <Group gap="xs">
        <Title order={1}>{t('findings')}</Title>
        <Badge variant="light">{model.Rows.length}</Badge>
      </Group>
      <Group component="nav" gap="xs" aria-label={t('filters')}>
        {model.Presets.map(({ Label, URL, Active }) => (
          <Button key={URL} component="a" href={URL} size="compact-sm"
            variant={Active ? 'filled' : 'light'} aria-current={Active || undefined}>
            {Label}
          </Button>
        ))}
      </Group>
      <Paper component="form" method="get" action="/findings" withBorder p="md">
        <div className="findings-filter-grid">
          <TextInput className="findings-query" name="q" type="search"
            label={t('filter.q')} defaultValue={model.Query}
            placeholder="CVE-2021-44228, log4j, openssl" />
          {model.Selects.map(({ Name, Value, Options }) => (
            <NativeSelect key={Name} name={Name} label={t('filter.' + Name)} defaultValue={Value}
              data={Options.map(({ Value, Label }) => ({ value: Value, label: Label }))} />
          ))}
        </div>
        {model.Repository && <input type="hidden" name="repository" value={model.Repository} />}
        {model.Assignee && <input type="hidden" name="assignee" value={model.Assignee} />}
        <Group justify="space-between" mt="md">
          <Checkbox name="open" value="1" defaultChecked={model.Open} label={t('filter.open_only')} />
          <Group gap="xs">
            <Button component="a" href="/findings" variant="subtle">{t('filter.reset')}</Button>
            <Button type="submit">{t('filter.apply')}</Button>
          </Group>
        </Group>
      </Paper>
      {model.Active?.length > 0 && (
        <Group gap="xs">
          <Text size="sm" c="dimmed">{t('active_filters')}</Text>
          {model.Active.map(({ Label, Value, RemoveURL }) => (
            <Button key={RemoveURL} component="a" href={RemoveURL} size="compact-sm" variant="light">
              {Value ? Label + ': ' + Value : Label} <span aria-hidden="true">&nbsp;×</span>
            </Button>
          ))}
          <Anchor size="sm" href="/findings">{t('clear_all')}</Anchor>
        </Group>
      )}
      {model.Rows.length ? (
        <>
          <div className="findings-table-scroll">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  {['severity', 'vulnerability', 'component', 'service_env', 'state', 'due'].map((key) => (
                    <Table.Th key={key} scope="col">{t('col.' + key)}</Table.Th>
                  ))}
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {model.Rows.map((row) => (
                  <Table.Tr key={row.URL}>
                    <Table.Td>
                      <Badge color={severityColors[row.Severity] ?? 'gray'} variant="light">{row.Severity}</Badge>
                      {row.KEV && <Badge color="red" variant="outline" ml="xs">KEV</Badge>}
                    </Table.Td>
                    <Table.Td>
                      <Anchor href={row.URL}>{row.Vulnerability}</Anchor>
                      {row.Aliases && <Text size="xs" c="dimmed">{row.Aliases}</Text>}
                    </Table.Td>
                    <Table.Td><Code>{row.Component}</Code></Table.Td>
                    <Table.Td>
                      <Anchor href={row.ServiceURL}>{row.Service}</Anchor> / {row.Environment}
                      {!row.Registered && <Badge color="yellow" variant="light" ml="xs">{t('unregistered')}</Badge>}
                    </Table.Td>
                    <Table.Td>
                      <Badge variant="outline" color="gray">{row.State}</Badge>
                      {row.Assignee && <Text size="xs" c="dimmed">{row.Assignee}</Text>}
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" c={row.Overdue ? 'red' : undefined}>{row.Due || '—'}</Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
          <Text size="sm" c="dimmed">{model.Count}</Text>
        </>
      ) : (
        <Paper p="lg" withBorder><Text c="dimmed">{t('empty.findings')}</Text></Paper>
      )}
    </Stack>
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
