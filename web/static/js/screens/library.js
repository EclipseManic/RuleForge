import { h, fmtTime, shortHash } from '../ui/dom.js';
import { btn, card, dataTable, badge, toast } from '../ui/components.js';
import * as api from '../core/api.js';
import { state, rerender } from '../core/state.js';
import { page } from './shared.js';
import { forgetReports } from './testbench.js';

async function confirmClear(event) {
  const trigger = event.currentTarget;
  trigger.disabled = true;
  try {
    const { total, through_id } = await api.validationHistory();
    if (!total) {
      state.cache.runs = (await api.testRuns()).test_runs;
      rerender();
      return toast('Validation history is already empty.', 'good');
    }
    const cancel = btn('Cancel', { onClick: () => dialog.close() });
    const remove = btn('Delete reports', { id: 'confirm-clear-history', kind: 'danger', onClick: async () => {
      remove.disabled = cancel.disabled = true;
      try {
        const { deleted } = await api.clearValidationHistory(through_id);
        forgetReports(through_id);
        state.cache.runs = state.cache.runs.filter(r => r.id > through_id || !r.note?.startsWith('Detection Testbench:'));
        dialog.close();
        rerender();
        toast('Deleted ' + deleted + ' validation report(s). Saved datasets kept.', 'good');
        state.cache.runs = (await api.testRuns()).test_runs;
        rerender();
      } catch (err) {
        remove.disabled = cancel.disabled = false;
        if (dialog.open) message.textContent = err.message;
        else toast(err.message, 'bad');
      }
    } });
    const message = h('p', { role: 'alert' });
    const dialog = h('dialog', { class: 'tb-confirm', 'aria-labelledby': 'clear-title' },
      h('div', { class: 'stack' },
        h('h2', { id: 'clear-title', text: 'Clear validation history?' }),
        h('p', { text: 'Permanently delete ' + total + ' saved validation ' + (total === 1 ? 'report' : 'reports') +
          ' across all pages? Saved datasets and exported files will stay. This cannot be undone.' }),
        message, h('div', { class: 'row' }, cancel, remove)));
    dialog.addEventListener('close', () => dialog.remove(), { once: true });
    document.body.appendChild(dialog);
    dialog.showModal();
    cancel.focus();
  } catch (err) { toast(err.message, 'bad'); }
  finally { trigger.disabled = false; }
}

function more(key) {
  const rows = state.cache[key];
  if (!rows.length || rows.length % 50) return null;
  return btn(key === 'runs' ? 'Load older reports' : 'Load older datasets', {
    onClick: async event => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        const next = key === 'runs' ? (await api.testRuns(rows.length)).test_runs :
          (await api.datasets('', rows.length)).datasets;
        const ids = new Set(rows.map(row => row.id));
        const added = next.filter(row => !ids.has(row.id));
        if (!added.length) { button.textContent = 'All loaded'; return; }
        rows.push(...added);
        rerender();
      } catch (err) { button.disabled = false; button.textContent = 'Retry · ' + err.message; }
    }
  });
}

export function render(route) {
  const runs = state.cache.runs.filter(r => r.note?.startsWith('Detection Testbench:'));
  const datasets = state.cache.datasets;
  const library = route.name === 'datasets';
  const launch = () => { location.hash = '#/studio/testbench/new'; };
  const status = r => r.note.split(': ').pop();
  const table = (names, rows) => h('div', {class:'tb-scroll'}, dataTable({
    columns:names.map(label => ({label})), rows
  }));
  const recent = card({title:'Validation history',
    actions: btn('Clear history', { id: 'clear-history', kind: 'danger', disabled: !state.cache.runs.length, onClick: confirmClear }),
    sub:'Open a run to review the original rule, compare outcomes or export a report.',
    body:runs.length ? table(['Run','Rule','Result','Dataset','Saved'],runs.map(r => [
      h('a',{href:'#/studio/testbench/'+r.id,text:'#'+r.id}), r.title || r.rule_id || 'Untitled rule',
      badge(status(r),status(r)==='passed'?'ok':status(r)==='failed'?'danger':'info'),
      shortHash(r.dataset_hash),fmtTime(r.created_at)
    ])) : h('p',{class:'dim',text:'Your first validation will appear here.'})});
  const evidence = card({title:'Saved evidence',sub:'Repeat imports reuse identical evidence. Changed logs are saved separately.',body:datasets.length ? table(['Dataset','Records','Fingerprint','Replay'],
    datasets.map(d => [d.name,d.event_count,shortHash(d.dataset_hash || d.content_hash || d.hash),
      h('a',{href:'#/studio/testbench/data-'+d.id,text:'Use dataset'})])) :
      h('p',{class:'dim',text:'Import a log file or paste records to create a reusable dataset.'})});
  return page(library ? 'Test datasets' : 'Saved reports', {
    eyebrow: 'RuleForge · local replay',
    sub: library ? 'Choose a dataset to test another rule against the same evidence.'
      : 'Review a validation, compare runs or download the results.',
    actions: btn('New validation', {kind:'primary', id:'new-validation', onClick:launch}),
    body: h('div', {class:'tb-workspace stack'}, library ? evidence : recent,
      more(library ? 'datasets' : 'runs'))
  });
}
