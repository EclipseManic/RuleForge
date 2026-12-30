import { h } from '../ui/dom.js';
import { btn } from '../ui/components.js';
import { state } from '../core/state.js';
import { go } from '../core/router.js';
import { exampleRule, exampleEvents } from '../core/example.js';

const launch = () => go('testbench', { id: 'new' });
const tryExample = () => go('testbench', { id: 'example' });

export function render() {
  const ready = state.cache.dialects.filter(d => d.status === 'ready');
  return h('div', { class: 'home' },
    h('section', { class: 'home-hero' },
      h('span', { class: 'hero-orb hero-orb--a', 'aria-hidden': 'true' }),
      h('span', { class: 'hero-orb hero-orb--b', 'aria-hidden': 'true' }),
      h('div', { class: 'hero-copy' },
        h('span', { class: 'eyebrow hero-eyebrow' },
          h('span', { class: 'hero-dot', 'aria-hidden': 'true' }), 'Detection rule validation'),
        h('h1', { class: 'hero-title' }, 'Replay logs.', h('br'), h('em', {}, 'Verify rules.')),
        h('p', { class: 'hero-lead' }, 'Test a detection rule against your own logs. Trace each match, find missed detections and compare the results after a change.'),
        h('div', { class: 'hero-actions' },
          btn('New validation', { kind: 'primary', id: 'new-validation', onClick: launch }),
          btn('Try an example', { id: 'try-example', onClick: tryExample })),
        h('div', { class: 'hero-signals' },
          ...['Local replay', 'Event traces', 'Saved reports'].map(label =>
            h('span', {}, h('i', { 'aria-hidden': 'true' }), label)))),
      h('div', { class: 'hero-visual' }, exampleCard())),
    h('section', { class: 'stats', 'aria-label': 'Validation capabilities' },
      ...[[ready.length || '—','Rule languages'],['50,000','Events per import'],['10 MB','File limit'],['2','Replay modes']]
        .map(([value,label]) => h('div', { class: 'stat' }, h('strong', { text: String(value) }), h('span', { text: label })))),
    workflow(),
    h('section', { class: 'home-section home-section--quiet' },
      h('div', { class: 'home-inner' },
        h('span', { class: 'eyebrow', text: 'Reading a report' }),
        h('h2', { class: 'section-title', text: 'What the evidence can tell you' }),
        h('div', { class: 'claims' },
          h('div', { class: 'claim' }, h('h3', {}, 'Did the rule trigger?'),
            h('p', {}, 'A missing field can leave a condition undecided. The report separates those events from confirmed non-matches.')),
          h('div', { class: 'claim' }, h('h3', {}, 'Was the alert expected?'),
            h('p', {}, 'Label the events that should trigger an alert. Precision and recall use only labelled events with a definite result.')),
          h('div', { class: 'claim' }, h('h3', {}, 'Which rules can I test?'),
            h('p', {}, 'Each language supports a subset of vendor features. RuleForge flags unsupported operations during local replay.'),
            h('div', { class: 'claim-langs', id:'home-dialects' },
              ...ready.map(d => h('span', { class: 'badge', text: d.label }))))))),
    h('section', { class: 'home-cta' },
      h('div', { class: 'home-cta-copy' }, h('h3', {}, 'Check a rule change'),
        h('p', {}, 'Reopen a saved validation and run the revised rule against the same evidence.')),
      h('div', { class: 'home-cta-actions' },
        btn('View reports', { kind: 'primary', onClick: () => go('receipts') }),
        btn('Browse datasets', { onClick: () => go('datasets') }))),
    h('footer', { class: 'home-foot' }, 'RuleForge', h('span', { class: 'home-foot-sep' }, '·'),
      h('a', { href: '#/studio/health' }, 'Engine health')));
}

let selected = 0;
function exampleCard() {
  const tabs = [
    ['Sigma rule', exampleRule],
    ['Log events', exampleEvents.map(({EventID, Computer}) => JSON.stringify({EventID, Computer}, null, 2)).join('\n\n')],
    ['Expectations', exampleEvents.map(e => 'EventID: ' + e.EventID + '\nExpected: ' + e.expected).join('\n\n') +
      '\n\n# 4625 records a failed logon.\n# 4624 records a successful logon.']
  ];
  const body = h('pre', { class: 'code-body', id: 'home-code' }, highlight(tabs[selected][1]));
  const buttons = tabs.map(([label,text], i) => h('button', {
    type: 'button', class: 'code-tab' + (selected === i ? ' is-active' : ''),
    'aria-pressed': String(selected === i), on: { click: () => {
      selected = i;
      buttons.forEach((button,j) => {
        button.classList.toggle('is-active', i === j);
        button.setAttribute('aria-pressed', String(i === j));
      });
      body.replaceChildren(highlight(text));
    } }
  }, label));
  return h('aside', { class: 'code-card', 'aria-label': 'Sample validation' },
    h('div', { class: 'code-card-head' },
      h('span', { class: 'traffic', 'aria-hidden': 'true' }, h('i'),h('i'),h('i')),
      h('span', { class: 'code-name' }, 'windows-logon.yml'),
      h('span', { class: 'code-flag' }, h('span', { class: 'pulse' }), 'Sample')),
    h('div', { class: 'code-tabs' }, buttons), body,
    h('div', { class: 'code-foot' }, '2 labelled events', h('span', { class: 'grow' }),
      h('button', { class: 'link-btn', type: 'button', on: { click: tryExample } }, 'Open in Testbench →')));
}

const WORKFLOWS = [
  { title:'Inspect the logs', body:'Preview fields, types and rejected records before saving your evidence.', action:'Import logs', open:launch },
  { title:'Replay a rule', body:'Check each event individually or test a threshold across the whole dataset.', action:'Use saved logs', open:() => go('datasets') },
  { title:'Trace a result', body:'Inspect the original event and the comparisons that led to its verdict.', action:'Try a replay', open:tryExample },
  { title:'Compare runs', body:'Find events that changed from passing to failing after a rule revision.', action:'View reports', open:() => go('receipts') }
];

function workflow() {
  return h('section', { class: 'home-section' },
    h('div', { class: 'home-inner' },
      h('span', { class: 'eyebrow', text: 'The workflow' }),
      h('h2', { class: 'section-title', text: 'From raw logs to a tested rule' }),
      h('div', { class: 'workflow' },
        ...WORKFLOWS.map((item, index) => h('div', { class: 'workflow-card' },
          h('div', { class: 'workflow-head' },
            h('span', { class: 'workflow-num', text: String(index + 1).padStart(2, '0') }),
            h('strong', { text: item.title })),
          h('p', { text: item.body }),
          h('button', {
            class: 'link-btn',
            type: 'button',
            on: { click: () => item.open() },
          }, item.action, ' \u2192'))))));
}

const KEYWORDS = new Set((
  'and or not where project extend summarize sort order by take top limit ' +
  'select from like group having union all as on join let search eval stats ' +
  'table head fields rename dedup chart timechart count distinct index ' +
  'sourcetype earliest latest contains contains_cs startswith endswith matches ' +
  'has has_any has_all in is null true false match regex field rule events ' +
  'keys emit condition detection logsource selection timeframe product ' +
  'category level title id author description severity meta outcome ' +
  'if_sid if_matched_sid program_name same_source_ip if_group'
).split(' '));

const COMMENT_START = /^(\/\/|#|--|\/\*|\*|```|<!--)/;
const TOKEN = /("[^"]*"|'[^']*')|([A-Za-z_$][\w.$-]*)|(<\/?[A-Za-z_:][\w:.-]*)/g;

function highlight(text) {
  const frag = document.createDocumentFragment();
  const lines = String(text).split('\n');
  lines.forEach((line, index) => {
    frag.appendChild(highlightLine(line));
    if (index < lines.length - 1) frag.appendChild(document.createTextNode('\n'));
  });
  return frag;
}

function highlightLine(line) {
  if (COMMENT_START.test(line.trim())) {
    return h('span', { class: 't-comment' }, line || ' ');
  }
  const parts = [];
  let at = 0;
  TOKEN.lastIndex = 0;
  let match = TOKEN.exec(line);
  while (match) {
    if (match.index > at) parts.push(document.createTextNode(line.slice(at, match.index)));
    const value = match[0];
    if (match[1]) {
      parts.push(h('span', { class: 't-str' }, value));
    } else if (match[3]) {
      parts.push(h('span', { class: 't-key' }, value));
    } else {
      const rest = line.slice(match.index + value.length);
      const isKey = /^\s*(?:==|!=|<=|>=|:|=|>|<)/.test(rest);
      parts.push(isKey || KEYWORDS.has(value.toLowerCase())
        ? h('span', { class: 't-key' }, value)
        : document.createTextNode(value));
    }
    at = match.index + value.length;
    match = TOKEN.exec(line);
  }
  if (at < line.length) parts.push(document.createTextNode(line.slice(at)));
  return h('span', {}, ...parts);
}

