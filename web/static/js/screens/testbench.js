/* File -> evidence -> expectations -> reproducible results. No logs leave the local server. */
import { exampleRule, exampleEvents } from '../core/example.js';
import { h, shortHash, fmtTime } from '../ui/dom.js';
import { btn, card, field, input, textarea, select, checkbox, badge, dataTable, toast } from '../ui/components.js';
import { state, rerender } from '../core/state.js';
let offset = 0, evidenceRows = [], changeOffset = 0, changeFilter = 'all';
import { page } from './shared.js';
import * as api from '../core/api.js';

const formats = [
  ['auto', 'Detect format'], ['json', 'JSON'], ['jsonl', 'JSON Lines'],
  ['csv', 'CSV'], ['tsv', 'TSV'], ['kv', 'Key=value'], ['syslog', 'Syslog'],
  ['text', 'Plain text / message lines'], ['windows_xml', 'Windows event XML'], ['evtx', 'Windows EVTX'],
].map(([value, label]) => ({ value, label }));
let errorCode = '';
let step = 0, busy = '', error = '', preview = null, dataset = null, run = null;
let fileData = null, comparison = null, baseline = '', outcomeFilter = 'all';
const isTestbench = receipt => receipt.note?.startsWith('Detection Testbench:');
const initial = { text: '', filename: '', format: 'auto', encoding: 'auto', records_path: '', delimiter: '', name: '',
  dialect: 'sigma', rule: '', mode: 'events', expected: '', label_field: '', vendor_field: '', expected_count: '', source_confirmed: false, mappings: [] };

const draft = structuredClone(initial);

async function action(label, fn) {
  if (busy) return;
  busy = label; errorCode = error = ''; rerender();
  try { await fn(); } catch (err) { errorCode = err.code; error = (err.code ? err.code + ' · ' : '') + (err.message || String(err)); }
  finally { busy = ''; rerender(); }
}
function invalidate() {
  preview = null; dataset = null;
  const save = document.getElementById('tb-save-evidence');
  if (save) save.disabled = true;
  const note = document.getElementById('tb-preview-status');
  if (note) note.textContent = 'Input changed. Preview the records again before saving.';
}
function uploadBody() {
  return { format: draft.format, encoding: draft.encoding, filename: draft.filename || 'pasted-logs',
    name: draft.name, records_path: draft.records_path, delimiter: draft.delimiter,
    ...(fileData ? { content_base64: fileData } : { text: draft.text }) };
}
async function chooseFile(file) {
  if (!file) return;
  await action('Reading file…', async () => {
    if (file.size > 10 * 1024 * 1024) throw new Error('Choose a file of 10 MB or less.');
    const encoded = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',')[1]);
      reader.onerror = () => reject(new Error('Cannot read this file.'));
      reader.readAsDataURL(file);
    });
    invalidate(); fileData = encoded; draft.filename = file.name; draft.name = file.name; draft.text = '';
  });
}
const selector = (label, key, options, extra = {}) => field({ label, control: select({
  id: 'tb-' + key, value: draft[key], options, onChange: event => {
    draft[key] = event.target.value;
    if (key === "dialect") draft.source_confirmed = false;
    if (extra.import) invalidate();
    if (extra.refresh) rerender();
  },
}) });
const textField = (label, key, placeholder = '', extra = {}) => field({ label, hint: extra.hint,
  control: input({ id: 'tb-' + key, value: draft[key], placeholder, onInput: event => {
    draft[key] = event.target.value; if (extra.import) invalidate();
  } }) });

export function forgetReports(throughId) {
  if (run && run.id <= throughId) {
    run = null;
    evidenceRows = [];
    if (step === 2) step = dataset ? 1 : 0;
  }
  baseline = ''; comparison = null;
}

export function render(route, fresh) {
  if (fresh && route.id && !busy) {
    run = dataset = comparison = preview = fileData = null;
    evidenceRows = []; step = offset = 0; baseline = error = ''; outcomeFilter = 'all';
    Object.assign(draft, structuredClone(initial));
    if (route.id === 'example') {
      demo();
    } else if (route.id.startsWith('data-')) {
      action('Opening dataset…', async () => {
        dataset = await api.dataset(Number(route.id.slice(5))); step = 1;
      });
    } else if (route.id !== 'new') {
    action('Opening saved run…', async () => {
      const saved = await api.testRun(route.id);
      if (!saved.result?.testbench) throw new Error('This receipt predates the Testbench. Open it in Receipts.');
      dataset = await api.dataset(saved.dataset_id);
      evidenceRows = dataset.events || [];
      run = saved; step = 2;
      const report = saved.result.testbench;
      Object.assign(draft, report.options, { mappings: structuredClone(report.options.mappings),
        expected_count: report.options.expected_count === null ? '' : String(report.options.expected_count) });
      if (report.source_rule) {
        draft.dialect = report.source_rule.dialect; draft.rule = report.source_rule.text;
      } else {
        draft.rule = (await api.render(draft.dialect, saved.rule)).text;
      }
    });
    }
  }
  return page('Detection Testbench', {
    eyebrow: 'RuleForge · local evidence',
    sub: 'Bring logs from any source in a supported format. Test what your rule actually does on that evidence.',
    body: h('div', { class: 'tb-workspace' },
      h('nav', { class: 'tb-steps', 'aria-label': 'Validation workflow' },
        ...['Import evidence', 'Rule & expectations', 'Results & comparison'].map((title, index) =>
          h('button', { type: 'button', class: 'tb-step' + (step === index ? ' is-active' : ''),
            disabled: !!busy, 'aria-current': step === index ? 'step' : null,
            on: { click: () => { step = index; error = ''; rerender(); } } },
            h('span', { class: 'tb-step-number', text: String(index + 1) }), title))),
      error ? h('div', { class: 'tb-error', role: 'alert' }, h('span', { text: error }),
        errorCode === 'TESTBENCH_SCENARIO_REQUIRED' && step === 1 && draft.mode === 'events'
          ? btn('Switch to whole dataset', { onClick: () => {
              Object.assign(draft, { mode: 'scenario', expected: '', expected_count: '', source_confirmed: false });
              errorCode = error = ''; rerender();
              document.getElementById('tb-expected')?.focus();
            } }) : null) : null,
      busy ? h('div', { class: 'tb-progress', role: 'status', text: busy }) : null,
      h('fieldset', { class: 'tb-content', disabled: !!busy }, step === 0 ? evidence() : step === 1 ? rules() : results())),
  });
}

function evidence() {
  const drop = h('div', { class: 'tb-drop', on: {
    dragover: event => { event.preventDefault(); },
    drop: event => { event.preventDefault(); if (!busy) chooseFile(event.dataTransfer.files[0]); },
  } },
    h('strong', { text: draft.filename || 'Drop a log file here' }),
    h('p', { class: 'dim', text: 'JSON · JSONL · CSV · TSV · LOG · TXT · XML · EVTX' }),
    field({ label: 'Choose log file', control: h('input', { type: 'file', id: 'tb-file', disabled: !!busy,
      on: { change: event => chooseFile(event.target.files[0]) } }) }),
    h('span', { class: 'dim', text: 'Local processing · up to 10 MB and 50,000 records per file' }));
  return h('div', { class: 'tb-grid' },
    card({ title: '1 / Import a file', sub: 'The parser is chosen from the content and your settings.',
      body: h('div', { class: 'stack' }, drop,
        fileData ? btn('Use pasted text instead', { onClick: () => { fileData = null; draft.filename = ''; invalidate(); rerender(); } }) :
          field({ label: 'Or paste log records', control: textarea({ id: 'tb-log-text', value: draft.text, rows: 6, code: true,
            placeholder: '{"EventID":4625,"Computer":"WS-01"}',
            onInput: event => { draft.text = event.target.value; invalidate(); } }) }),
        h('div', { class: 'row-2' }, selector('Format', 'format', formats, { import: true, refresh: true }),
          selector('Text encoding', 'encoding', ['auto', 'utf-8', 'utf-16', 'cp1252'], { import: true })),
        textField('Dataset name', 'name', 'Authentication baseline'),
        h('details', {}, h('summary', { text: 'Parser settings' }),
          textField('JSON record path', 'records_path', 'Records', { import: true, hint: 'For wrapped exports, e.g. Records or data.events. Leave blank for a single object or array.' }),
          textField('Column delimiter', 'delimiter', 'Default for chosen format', { import: true, hint: 'One character, e.g. ; for semicolon-separated exports.' })),
        btn('Preview records', { kind: 'primary', id: 'tb-preview', disabled: !!busy, onClick: () => action('Parsing log records…', async () => {
          preview = await api.importPreview(uploadBody());
        }) })),
    }),
    h('div', { class: 'stack' }, preview ? previewCard() : card({ title: 'Your evidence, before testing',
      body: h('div', { class: 'tb-empty' },
        h('h3', { text: 'See what was read.' }),
        h('p', { text: 'Preview normalized records, field types and parsing failures before you save a dataset.' }),
        h('p', { class: 'dim', text: 'Unstructured text becomes a message field. An unfamiliar format is never silently treated as structured telemetry.' })) }),
      card({ title: 'Or reuse a saved dataset', body: h('div', { class: 'stack' },
        select({ id: 'tb-existing', value: dataset?.id || '', options: [{ value: '', label: 'Choose local evidence…' },
          ...state.cache.datasets.map(d => ({ value: d.id, label: d.name + ' · ' + d.event_count + ' records' }))],
          onChange: event => { const id = Number(event.target.value); if (id) action('Loading evidence…', async () => {
            dataset = await api.dataset(id); draft.source_confirmed = false; step = 1;
          }); } }),
        btn('Refresh library', { disabled: !!busy, onClick: () => action('Refreshing library…', async () => {
          state.cache.datasets = (await api.datasets('')).datasets;
        }) })) })));
}

function previewCard() {
  return card({ title: '2 / Inspect the import', sub: preview.filename,
    body: h('div', { class: 'stack' },
      h('p', { id: 'tb-preview-status', class: 'dim', text: 'Preview reflects the current import settings.' }),
      h('div', { class: 'row wrap' }, badge(preview.format, 'info'), badge(preview.event_count + ' parsed', 'ok'),
        badge(preview.rejected_count + ' rejected', preview.rejected_count ? 'danger' : null)),
      ...preview.warnings.map(text => h('p', { class: 'tb-note', text })),
      preview.errors.length ? h('div', { class: 'tb-error' }, h('strong', { text: 'Correct these records before saving.' }),
        ...preview.errors.slice(0, 15).map(e => h('p', { text: 'Line ' + e.line + ': ' + e.reason })),
        preview.rejected_count > 15 ? h('p', { text: 'More rejected records are listed in the preview response.' }) : null) : null,
      h('div', { class: 'tb-scroll' }, dataTable({ columns: ['Field', 'Present', 'Types', 'Example'].map(label => ({ label })),
        rows: preview.fields.slice(0, 60).map(f => [f.name, f.present + '/' + preview.event_count, Object.keys(f.types).join(', '), f.sample ?? 'null']) })),
      h('details', {}, h('summary', { text: 'Normalized records · first ' + preview.preview.length }),
        h('pre', { class: 'tb-json', text: JSON.stringify(preview.preview, null, 2) })),
      btn('Save evidence & continue →', { kind: 'primary', id: 'tb-save-evidence',
        disabled: !!busy || preview.rejected_count > 0 || !preview.event_count,
        onClick: () => action('Saving local evidence…', async () => {
          if (!preview) throw new Error('Preview the records again before saving.');
          dataset = await api.importSave(uploadBody()); draft.source_confirmed = false;
          if (dataset.reused) toast('Identical evidence already saved. Reusing dataset #' + dataset.id + '.', 'good');
          state.cache.datasets = (await api.datasets('')).datasets; step = 1;
        }) }),
      h('span', { class: 'dim', text: 'File SHA-256: ' + shortHash(preview.source_hash) })),
  });
}

function rules() {
  const options = state.cache.dialects.map(d => ({ value: d.key, label: d.label + ' · ' + d.language }));
  return h('div', { class: 'tb-grid' },
    card({ title: 'The detection rule', sub: 'Use the source language the rule was written in.',
      body: h('div', { class: 'stack' },
        selector('Rule format', 'dialect', options.length ? options : ['sigma'], {refresh:true}),
        field({label:'Import existing rule',control:h('input',{type:'file',id:'tb-rule-file',
          on:{change:e=>{
            const file=e.target.files[0];
            if (file) action('Reading rule…',async()=>{
              if (file.size > 1048576) throw new Error('Choose a UTF-8 rule file up to 1 MB.');
              draft.rule = new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
              draft.source_confirmed=false;
            });
          }}})}),
        field({ label: 'Rule text', control: textarea({ id: 'tb-rule', value: draft.rule, rows: 17, code: true,
          placeholder: 'Paste a detection rule here…', onInput: e => {
            draft.rule = e.target.value;
            draft.source_confirmed = false;
            document.getElementById('tb-source-confirmed').checked = false;
          } }) }),
        h('div', { class: 'row wrap' },
          btn('Load a worked test', { disabled: !!busy, onClick: demo }))),
    }),
    card({ title: 'Define the test', sub: dataset ? dataset.name + ' · ' + dataset.event_count + ' records' : 'Choose evidence in the Import step first.',
      body: h('div', { class: 'stack' },
        selector('Evaluation unit', 'mode', [{ value: 'events', label: 'Each event independently' }, { value: 'scenario', label: 'Whole dataset / sequence / threshold' }], { refresh: true }),
        selector(draft.mode === 'events' ? 'Expected outcome for each event' : 'Expected scenario outcome', 'expected', [
          { value: '', label: 'Observe only — no expected outcome' }, { value: 'matched', label: 'Should match' }, { value: 'no_match', label: 'Should not match' }]),
        draft.mode === 'events' ? textField('Per-event expectation field (optional)', 'label_field', 'expected',
          { hint: 'Held out of replay and mappings. Overrides the uniform expectation. Values: matched or no_match; empty means unlabelled. These are test expectations, not threat classifications.' }) :
          textField('Expected output rows (optional)', 'expected_count', 'e.g. 1', { hint: 'Checks the exact output count, not just whether anything matched.' }),
        draft.mode === 'events' ? textField('Recorded SIEM outcome field (optional)', 'vendor_field', 'siem_result', {
          hint: 'Use a result from the same rule and event. Values are matched, no_match or not_evaluated. Leave unknowns blank. This field is withheld from replay.' }) : null,
        h('details', { open: draft.mappings.length > 0 }, h('summary', { text: 'Field mappings & types' }),
          h('p', { class: 'dim', text: 'Map source fields to rule fields explicitly. Original evidence is kept unchanged.' }),
          ...draft.mappings.map((mapping, index) => h('div', { class: 'tb-mapping' },
            field({ label: 'Source field', control: input({ value: mapping.source, placeholder: 'src_ip', onInput: e => { mapping.source = e.target.value; } }) }),
            field({ label: 'Rule field', control: input({ value: mapping.target, placeholder: 'SourceIp', onInput: e => { mapping.target = e.target.value; } }) }),
            field({ label: 'Type', control: select({ value: mapping.type, options: ['preserve', 'number', 'string', 'boolean'], onChange: e => { mapping.type = e.target.value; } }) }),
            btn('Remove', { size: 'sm', onClick: () => { draft.mappings.splice(index, 1); rerender(); } }))),
          btn('+ Add mapping', { onClick: () => { draft.mappings.push({ source: '', target: '', type: 'preserve' }); rerender(); } })),
        checkbox({ id: 'tb-source-confirmed', checked: draft.source_confirmed,
          label: 'I confirm this dataset already satisfies the rule’s source / index filters.',
          onChange: e => { draft.source_confirmed = e.target.checked; } }),
        h('p', { class: 'dim', text: 'Use source confirmation only for a verified, prefiltered single-source export. Query schedules, ingestion and vendor execution remain outside this test.' }),
        btn('Run validation', { id: 'tb-run', kind: 'primary', block: true, disabled: !!busy || !dataset,
          onClick: validate }),
        h('p', { class: 'dim', text: 'Every completed run is saved locally with dataset, rule and engine fingerprints.' })),
    }));
}

async function validate() {
  await action('Evaluating rule and expectations…', async () => {
    if (!draft.rule.trim()) throw new Error('Provide a rule first.');
    const count = draft.mode === 'scenario' && draft.expected_count.trim() !== '' ? Number(draft.expected_count) : null;
    if (count !== null && (!Number.isInteger(count) || count < 0)) throw new Error('Expected output rows must be a nonnegative integer.');
    const evidence = dataset.events || (await api.dataset(dataset.id)).events;
    run = await api.runTestbench({ dataset_id: dataset.id, dialect: draft.dialect, text: draft.rule, options: {
      mode: draft.mode, expected: draft.expected, label_field: draft.mode === 'events' ? draft.label_field : '',
      vendor_field: draft.mode === 'events' ? draft.vendor_field : '',
      expected_count: count, mappings: draft.mappings, source_confirmed: draft.source_confirmed,
    } });
    evidenceRows = evidence; baseline = ''; offset = 0;
    window.history.replaceState(null, '', '#/studio/testbench/' + run.id);
    rerender();
    state.cache.runs = (await api.testRuns()).test_runs;
    step = 2; comparison = null; outcomeFilter = 'all';
  });
}

function results() {
  if (!run) return card({ title: 'Results will appear here', body: h('div', { class: 'tb-empty' },
    h('p', { text: 'Import evidence and define your test, then run validation.' }),
    btn('Import evidence', { kind: 'primary', onClick: () => { step = 0; rerender(); } }), historyList()) });
  const report = run.result.testbench, counts = report.counts;
  const {scores, vendor_comparison: vendor, performance: perf} = report;
  const pct = n => n == null ? '—' : (n*100).toFixed(1)+'%';
  const statuses = { passed: 'Passed the declared tests', failed: 'One or more tests failed', inconclusive: 'Some behavior could not be evaluated',
    partial: 'Declared tests passed; some cases have no expectation', observed: 'Behavior observed · no expectations declared' };
  const cases = report.cases.filter(c => outcomeFilter === 'all' || (outcomeFilter === 'failed' ? c.agrees === false : c.verdict === outcomeFilter || c.classification === outcomeFilter || c.vendor_comparison === outcomeFilter));
  return h('div', { class: 'stack' },
    h('section', { class: 'tb-verdict tb-verdict--' + report.status, 'aria-live': 'polite' },
      h('div', {}, h('span', { class: 'eyebrow', text: 'Run #' + run.id + ' · ' + fmtTime(run.created_at) }),
        h('h2', { text: statuses[report.status] }), h('p', { text: report.scope }),
        h('p',{text:[run.title || run.rule_id,report.source_rule?.dialect,'Dataset #'+run.dataset_id].filter(Boolean).join(' · ')}),
        perf ? h('p',{text:perf.records+' records · '+perf.elapsed_ms+' ms replay · '+perf.cpu_ms+' ms CPU · '+perf.operations+' operations'}) : null),
      h('div', { class: 'row wrap' }, btn('Edit & rerun', { onClick: () => { step = 1; rerender(); } }),
        btn('Print / Save PDF', { onClick: () => window.print() }),
        btn('Export report JSON', { id: 'tb-export', kind: 'primary', onClick: exportReport }))),
    h('div', { class: 'tb-metrics' }, ...[['matched', 'Matched'], ['no_match', 'Did not match'], ['not_evaluated', 'Unevaluated'], ['passed', 'Tests passed'], ['failed', 'Tests failed'], ['unlabelled', 'No expectation']].map(([key, label]) =>
      h('div', { class: 'tb-metric' }, h('strong', { text: String(counts[key]) }), h('span', { text: label })))),
    vendor ? card({title:'Recorded SIEM comparison',
      sub:'Compared against ' + report.options.vendor_field + '. The test verdict above reflects analyst expectations only.',
      body:h('div',{class:'stack'},
        h('p',{class:vendor.disagree?'tb-note':'dim',text:vendor.agree+' agree · '+vendor.disagree+' disagree · '+vendor.undecided+' undecided · '+vendor.missing+' missing'}),
        h('p',{class:'dim',text:'A difference may reflect source filters, field types or platform behavior. Inspect the input and trace before drawing conclusions.'}))}) : null,
    scores ? card({title:'Detection quality',sub:scores.scored+' of '+counts.total+' events scored against declared expectations. Unlabelled and unevaluated events are excluded. A dash means the rate is undefined.',
      body:h('div',{class:'tb-metrics'},...[
        ['True positives',scores.true_positive],['True negatives',scores.true_negative],
        ['False positives',scores.false_positive],['Missed detections',scores.false_negative],
        ['Precision',pct(scores.precision)],['Recall',pct(scores.recall)]
      ].map(([label,n])=>h('div',{class:'tb-metric'},h('strong',{text:String(n)}),h('span',{text:label}))))}) : null,
    h('details',{},h('summary',{text:'Tested rule and validation settings'}),
      h('pre',{class:'tb-json',text:(report.source_rule?.text || JSON.stringify(run.rule,null,2))+'\n'+JSON.stringify(report.options,null,2)})),
    h('div', { class: 'tb-grid' },
      card({ title: report.options.mode === 'events' ? 'Event outcomes' : 'Scenario outcome', sub: 'Every result is scoped to this saved dataset.',
        body: h('div', { class: 'stack' },
          field({label:'Filter outcomes',control:select({id:'tb-outcome',value:outcomeFilter,options:[
            ['all','All cases'],['failed','Failed checks'],['matched','Matched'],['no_match','No match'],['not_evaluated','Unevaluated'],
            ...(vendor ? [['disagree','SIEM disagreements'],['agree','SIEM agreements'],['missing','Missing SIEM result'],['undecided','Undecided comparison']] : []),
            ...(scores ? [['false_positive','False positives'],['false_negative','Missed detections']] : [])
          ].map(([value,label])=>({value,label})),onChange:e=>{offset=0;outcomeFilter=e.target.value;rerender();}})}),
          h('div', { class: 'tb-scroll' }, dataTable({ columns: ['Record', 'Expected', 'Observed', ...(vendor ? ['SIEM'] : []), 'Check'].map(label => ({ label })),
            rows: cases.slice(offset, offset+100).map(c => [c.record, [c.expected,report.options.expected_count !== null ? report.options.expected_count+' rows' : ''].filter(Boolean).join(' · ') || '—',
              h('details', {id:'case-'+c.record}, h('summary', { text: c.verdict.replaceAll('_',' ') + (report.options.mode === 'scenario' && c.output_count != null ? ' - ' + c.output_count + ' rows' : '') }),
                h('p',{text:c.output_count+' output rows'}),
                ...(c.comparisons || []).map(([id,v])=>h('p',{text:(v===null?'Unknown':v?'True':'False')+' · '+report.expressions[id]})),
                c.omitted_comparisons ? h('p',{text:c.omitted_comparisons+' additional comparisons omitted'}) : null,
                ...c.caveats.map(item=>h('p',{class:'tb-note',text:item.message})),
                c.refusal ? h('p',{class:'tb-error',text:c.refusal.code+' · '+c.refusal.message}) : null,
                h('pre',{class:'tb-json',text:JSON.stringify({input:report.options.mode==='events'?evidenceRows[c.record-1]:undefined,stages:c.trace},null,2)})),
              ...(vendor ? [badge(c.vendor_verdict || 'missing', c.vendor_comparison === 'disagree' ? 'danger' : 'info')] : []),
              c.agrees === true ? badge('pass', 'ok') : c.agrees === false ? badge('fail', 'danger') : '—']) })),
          h('div',{class:'row wrap'},
            btn('Previous',{disabled:offset===0,onClick:()=>{offset-=100;rerender();}}),
            h('span',{class:'dim',text:(cases.length?offset+1:0)+'–'+Math.min(offset+100,cases.length)+' of '+cases.length+' · '+outcomeFilter.replaceAll('_',' ')}),
            btn('Next',{disabled:offset+100>=cases.length,onClick:()=>{offset+=100;rerender();}})),
          h('p',{class:'dim',text:'Print includes this filtered page. JSON includes every case.'})) }),
      card({ title: 'Compare a previous run', sub: 'Same dataset, mappings and expectations; a different rule version is allowed.',
        body: h('div', { class: 'stack' }, select({ value: baseline,
          options: [{ value: '', label: 'Choose a saved run…' }, ...state.cache.runs.filter(r => r.id !== run.id && r.dataset_hash === run.dataset_hash && isTestbench(r)).map(r => ({ value: r.id, label: '#' + r.id + ' · ' + r.title + ' · ' + fmtTime(r.created_at) }))],
          onChange: e => { baseline = e.target.value; comparison = null; rerender(); } }),
          btn('Compare outcomes', { disabled: !!busy, onClick: () => action('Comparing saved evidence…', async () => {
            if (!baseline) throw new Error('Choose a baseline run.');
            comparison = await api.compareTestbench(Number(baseline), run.id);
            changeOffset = 0; changeFilter = 'all';
          }) }),
          comparison ? h('div', { class: 'stack' },
            h('p', { text: comparison.regressions + ' regressions · ' + comparison.improvements + ' improvements · ' + comparison.changes.length + ' changed cases' }),
            comparison.engine_changed ? h('p', { class: 'tb-note', text: 'The engine build also changed. Differences cannot be attributed only to the rule.' }) : null,
            changedCases()) : null,
          h('div', { class: 'tb-fingerprints' }, h('p', { text: 'Rule: ' + shortHash(run.rule_hash) }), h('p', { text: 'Dataset: ' + shortHash(run.dataset_hash) }),
            h('p', { text: 'Engine: ' + report.evaluator_version }))) })),
    card({ title: 'Telemetry & execution scope', sub: 'Absence in this sample does not establish absence in your environment.',
      body: h('div', { class: 'stack' },
        h('div', { class: 'tb-scroll' }, dataTable({ columns: ['Referenced field', 'Present', 'Missing', 'Null', 'Types'].map(label => ({ label })),
          rows: report.telemetry.map(f => [f.name, f.present, f.missing, f.null, Object.keys(f.types).join(', ') || 'not observed']) })),
        ...report.caveats.map(c => h('p', { class: 'tb-note', text: c.code + ': ' + c.message })),
        ...(report.import_warnings || []).map(text => h('p', { class: 'tb-note', text })),
        h('details', {}, h('summary', { text: 'Rule stages, source declarations & parse notes' }),
          h('pre', { class: 'tb-json', text: JSON.stringify({ stages: report.stages, sources: report.source_filters, notes: report.parse_notes }, null, 2) })),
        ...report.limitations.map(text => h('p', { class: 'dim', text }))) }),
    historyList());
}

function changedCases() {
  const category = c => c.before_agrees === true && c.after_agrees !== true ? 'Regression'
    : c.before_agrees !== true && c.after_agrees === true ? 'Improvement' : 'Changed';
  const rows = comparison.changes.filter(c => changeFilter === 'all' || category(c) === changeFilter);
  const format = (verdict, count) => verdict.replaceAll('_', ' ') + (count == null ? '' : ' · ' + count + ' rows');
  const turn = delta => { changeOffset += delta; rerender(); };
  return h('div', {class:'stack'},
    field({label:'Filter changes',control:select({id:'tb-changes',value:changeFilter,
      options:[{value:'all',label:'All changes'},'Regression','Improvement','Changed'],
      onChange:e => { changeFilter = e.target.value; changeOffset = 0; rerender(); }})}),
    rows.length ? h('div',{class:'tb-scroll'},dataTable({
      columns:['Record','Before','After','Change'].map(label => ({label})),
      rows:rows.slice(changeOffset,changeOffset+100).map(c => [
        btn(String(c.record),{size:'sm',onClick:() => {
          outcomeFilter = 'all'; offset = Math.floor((c.record-1)/100)*100; rerender();
          const detail = document.getElementById('case-' + c.record);
          if (detail) { detail.open = true; detail.scrollIntoView({block:'center'}); }
        }}),format(c.before,c.before_rows),format(c.after,c.after_rows),category(c)])
    })) : h('p',{class:'dim',text:'No changes in this selection.'}),
    rows.length ? h('div',{class:'row wrap'},
      btn('Previous changes',{disabled:changeOffset===0,onClick:()=>turn(-100)}),
      h('span',{text:(changeOffset+1)+'–'+Math.min(changeOffset+100,rows.length)+' of '+rows.length}),
      btn('Next changes',{disabled:changeOffset+100>=rows.length,onClick:()=>turn(100)})) : null);
}

function historyList() {
  const runs = state.cache.runs.filter(isTestbench);
  return h('details', {}, h('summary', { text: 'Saved Testbench runs (' + runs.length + ')' }),
    ...runs.map(r => h('p', {}, h('a', { href: '#/studio/testbench/' + r.id, text: '#' + r.id + ' · ' + (r.title || r.rule_id) + ' · ' + fmtTime(r.created_at) }))));
}

function exportReport() {
  const url = URL.createObjectURL(new Blob([JSON.stringify(comparison ? {...run, comparison:{baseline_id:Number(baseline),...comparison}} : run, null, 2)], { type: 'application/json' }));
  const link = h('a', { href: url, download: 'ruleforge-test-' + run.id + '.json' });
  link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function demo() {
  action('Preparing worked test…', async () => {
    const sample = { name: 'Worked example · Windows logons', filename: 'example.json',
      format: 'json', text: JSON.stringify(exampleEvents) };
    const parsed = await api.importPreview(sample);
    const existing = state.cache.datasets.find(d => d.source_type === 'file:' + parsed.source_hash);
    dataset = existing ? await api.dataset(existing.id) : await api.importSave(sample);
    state.cache.datasets = (await api.datasets('')).datasets;
    Object.assign(draft, structuredClone(initial), { rule: exampleRule, label_field: 'expected',
      source_confirmed: true });
    fileData = preview = run = comparison = null;
    step = 1;
  });
}
