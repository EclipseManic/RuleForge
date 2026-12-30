<div align="center">
  <h1>RuleForge</h1>
  <p><strong>Replay logs. Verify rules.</strong><br/>
  Test detection rules against recorded events, inspect missed detections, and replay the same evidence after a rule change. Processing runs locally.</p>
  <p>
    <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3.10 or newer"/>
    <img src="https://img.shields.io/badge/dialects-8-6A4C93?style=for-the-badge" alt="Eight supported dialects"/>
    <img src="https://img.shields.io/badge/dependencies-standard%20library-0A9EDC?style=for-the-badge" alt="Standard library only"/>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="MIT License"/></a>
  </p>
</div>


<div align="center">
  <img src="docs/home.png" alt="RuleForge Home with the Windows logon example" width="900"/>
</div>

[First validation](#first-validation) · [Log formats](#log-formats) · [Results](#reading-results) · [Saved runs](#saved-runs-and-reports) · [Troubleshooting](#troubleshooting)

## Start RuleForge

For a first run, start the server below and choose **Try an example** on Home. If you use the Seclyst bundle, open **RuleForge → Validate** from the console instead.

The engine uses Python 3.10 or newer and the standard library. Run these commands
from the directory containing this README. No Python packages or frontend build
are required for the RuleForge interface itself.

```console
python run.py
```

The standalone server tries `http://127.0.0.1:8765/` first. Use the address
printed in the terminal if that port is busy. To choose a port without launching
a browser, run `python run.py serve --port 9000 --no-browser`. Press Ctrl+C to stop it.

## First validation

On **Home**, select **Try an example**, then **Run validation**. The sample
pairs a Sigma rule with two synthetic Windows Security events.

| Event ID | Expected result | Reason |
| --- | --- | --- |
| 4625 | `matched` | The rule selects failed logons. |
| 4624 | `no_match` | A successful logon falls outside the selection. |

The report should show **two passed checks and one match**. A correct non-match
counts as a passed check. To see a regression, choose **Edit & rerun**, change
4625 to 4624, reconfirm the sample source and rerun. Choose the original run
under **Compare a previous run** and select **Compare outcomes**. Both checks
should now fail. The first event is a missed detection and the second a false
positive.

## Test your own logs

1. Choose **Home → New validation**. Drop a file or paste records, then select
   **Preview records**. Inspect the detected format, field types and rejected
   lines. Correct rejected rows before choosing **Save evidence & continue**.
2. Choose the rule language. Import a UTF-8 rule file up to 1 MB or paste the
   rule. For a walkthrough, pair [logons.csv](examples/testbench/logons.csv)
   with [failed-logon.yml](examples/testbench/failed-logon.yml).
3. For that CSV, expand **Field mappings & types**. Add a mapping from
   `event_code` to `EventID` with type **number**. Enter `expected` as the
   per-event expectation field. The original evidence stays unchanged.
4. Choose the evaluation mode. Confirm the source only if the dataset already
   satisfies the rule’s source or index filters. The example represents a
   prefiltered Windows Security export. Recheck this choice after editing a rule.
5. Select **Run validation**. Expand an observed outcome to inspect its input,
   executed comparisons, stage counts and caveats.

| Evaluation mode | Use it for | What to check |
| --- | --- | --- |
| Each event independently | Row-level filters and projections | A uniform expectation or one label per event |
| Whole dataset | Counts, sequences, joins and time windows | A scenario verdict, exact output row count, or both |

A rule that depends on multiple records requires scenario mode. Include the
timestamps, grouping fields and related records it needs. Source confirmation
applies only to a single input stream. A local replay cannot reproduce a SIEM’s
index selection, ingestion pipeline or scheduling.

## Log formats

Testbench accepts **one file per import, up to 10 MB and 50,000 records**.
Archives are not unpacked. UTF-8 and BOM-marked UTF-16 are detected automatically.
Select Windows-1252 explicitly if needed.

| Input | How RuleForge reads it |
| --- | --- |
| JSON | One object or an array of objects. For wrapped exports, set a dotted record path such as `data.events`. |
| JSONL / NDJSON | One JSON object per nonempty line. |
| CSV / TSV | Unique headers, quoted fields and multiline values. Set a custom delimiter when needed. Values start as text. |
| Key=value | Extracts named pairs. Review the preview for text outside those pairs. |
| Syslog | Recognizes RFC 3164 and 5424 headers and preserves message content. |
| Plain text | Each nonempty line becomes a `message` field. Multiline stack traces are separate records. |
| Windows event XML | Reads Windows event structure and named event data. Generic XML requires conversion. |
| EVTX | Uses the Windows event reader with a 30-second timeout. On other systems use an XML or JSON export. |

Automatic detection uses the content and filename. If the preview shows only
`message`, select the appropriate parser or provide structured data. A rule
that tests `EventID` cannot infer that field from a sentence.

## Rule languages

| Engine key | Supported input |
| --- | --- |
| `sigma` | Sigma YAML |
| `sentinel` | Microsoft Sentinel KQL |
| `splunk` | Splunk SPL |
| `qradar` | IBM QRadar AQL |
| `elastic` | Elastic EQL |
| `wazuh` | Wazuh XML |
| `chronicle` | Google SecOps YARA-L 2.0 |
| `crowdstrike` | CrowdStrike Falcon FQL |

Each parser and evaluator covers a subset of its language. Review diagnostics
for unsupported syntax, vendor-only functions and regex semantics. The
[complex rule pack](examples/industry_complex_siem_rules.md) includes positive
and negative fixtures for all eight languages.

## Reading results

| Observed verdict | Meaning |
| --- | --- |
| `matched` | The evaluated rule produced output. |
| `no_match` | The engine could determine that no output survived. |
| `not_evaluated` | The engine could not settle the outcome. Inspect missing fields, unsupported operations and source caveats. |

A missing field differs from an explicit null, an empty string or a false value.
For example, negating an undecided comparison can still leave it undecided.
Read the caveats even when the scenario produced a match.

**Run status** summarizes declared checks. A failed check yields **failed**.
Otherwise an unevaluated case yields **inconclusive**. If every declared check
passes, the result is **passed** when all cases were labelled or **partial**
when some were unlabelled. A fully evaluated run with no checks is **observed**.

**Detection quality** uses only decisive events with analyst expectations.
The per-event field overrides a uniform expectation. Use `matched` or
`no_match` and leave unknowns blank. Precision is true positives divided by
all scored matches. Recall is true positives divided by all scored expected
positives. A dash means the denominator is zero. These rates describe the
supplied sample.

### Compare with recorded SIEM outcomes

Use a separate column for the same rule’s recorded outcome on each event.
Enter its name in **Recorded SIEM outcome field**. Accepted values are
`matched`, `no_match`, `not_evaluated` and blank. Leave missing evidence blank.
An alert-only export cannot establish which events were evaluated and rejected.

Try [comparison.csv](examples/testbench/comparison.csv) with the same mapping
and rule as above. Set the expectation field to `expected` and the SIEM field to
`siem_result`. The synthetic example deliberately produces **two passed checks,
one agreement and one disagreement**. Select **SIEM disagreements** to inspect
the difference. RuleForge removes both answer fields before mapping and replay.
The comparison is independent of detection scores and does not contact a SIEM.

<div align="center">
  <img src="docs/validation.png" alt="Example validation with an intentional SIEM disagreement" width="900"/>
</div>

## Saved runs and reports

- **Validate → Datasets** reuses saved evidence. **Validate → Reports** opens
  previous validations by run number. Older entries load in batches.
- Identical imports reuse the first saved dataset. The raw input, parsed records
  and metadata must all match. Changes create a separate snapshot. Older exact
  duplicates appear once in the library and their original report links still work.
- **Reports → Clear history** asks before deleting all Testbench reports across
  all pages. Export any reports you need first. Saved datasets, rule versions
  and files already exported stay in place.
- **Compare outcomes** requires the same dataset fingerprint and validation
  settings. Review the engine fingerprint if it changed between runs. Filter
  regressions or improvements and select a record number to open its trace.
- **Print / Save PDF** prints the current filtered page. **Export report JSON**
  includes all cases and the selected comparison. Keep the source dataset
  separately for replay. A report alone does not reconstruct the input.
- Event traces retain up to 64 comparisons per event and 100,000 per run.
  Expression text is capped at 512 characters. The per-event view indicates
  omitted comparisons. Replay timing excludes upload and worker startup.

### Storage and privacy

The standalone database defaults to `data/history.sqlite3`. Set `RULEFORGE_HOME`
to a directory before startup to choose another location. Seclyst supplies its
own runtime directory or the configured RuleForge storage path. The two copies
can therefore have different histories.

Saved datasets, rule text and reports may contain sensitive values. Limit access
to the storage directory and review exports before sharing. Stop the server
before copying the storage directory for a backup. Keep the standalone server
on loopback.

## Command line

Run these commands from the RuleForge directory.

```console
python run.py dialects
python run.py check sigma examples/testbench/failed-logon.yml
python run.py explain sigma examples/testbench/failed-logon.yml
python run.py test sigma examples/testbench/failed-logon.yml examples/testbench/logons.jsonl
```

The last command uses [numeric JSONL events](examples/testbench/logons.jsonl).
Expect one output row from two events and a source-filter caveat. The CLI
`test` command evaluates a sample as a whole. Use Testbench for labelled checks,
mapping, recorded SIEM comparison and saved reports. A decisive non-match can
exit successfully. Check the printed verdict.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No matching field | Compare spelling, nested paths and data types in the preview. Map numeric text explicitly. |
| Rejected records | Check the first reported line, delimiter, encoding and JSON shape. A partial preview cannot be saved. |
| EVTX access denied | Use a Windows session permitted to read the file or export Windows event XML or JSON. |
| Scenario required | Replay the complete dataset and specify the expected output count. |
| Validation timed out | The worker has a 30-second deadline. Narrow the sample while preserving complete sequences and time windows. |
| Baseline unavailable | Reopen the original report, use **Edit & rerun** and keep the evidence, mappings and expectations identical. |
| History appears empty | Check the running copy and its configured storage directory. |

## Development and verification

```console
python run.py verify
```

This runs the Python tests and the cross-dialect corpus sweep. A clean sweep
checks the included fixtures and expected refusals. It does not certify live
vendor equivalence. For a browser check, repeat the first validation, inspect
both regression records, reopen a saved report and export JSON.

| Area | Source |
| --- | --- |
| Import and field profiling | [engine/log_import.py](engine/log_import.py) |
| Replay, scores and comparison | [engine/testbench.py](engine/testbench.py) |
| Evaluation and stage behavior | [engine/pipeline.py](engine/pipeline.py) |
| Local persistence | [engine/store.py](engine/store.py) |
| HTTP endpoints | [web/api.py](web/api.py) |
| Validation interface | [Testbench](web/static/js/screens/testbench.js) and [saved evidence](web/static/js/screens/library.js) |
| Regression tests | [tests/test_testbench.py](tests/test_testbench.py) |

Keep the core dependency-free. Add a positive, negative and undecidable case
when changing evaluation semantics. Add a corpus fixture for new dialect syntax
and document unsupported cases.

## License

[MIT License](LICENSE)

