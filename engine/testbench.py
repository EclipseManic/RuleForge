"""Evidence-scoped validation and replayable expectations."""
from __future__ import annotations

import time
import hashlib
import json
import multiprocessing
import copy
from dataclasses import fields, is_dataclass, replace
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from pathlib import Path

from .evaluate import Budget
from .ir import render_expr, FieldRef, Read, Filter, Project, Derive, Emit
from .log_import import field_value, profile
from .pipeline import evaluate
from .values import ABSENT, Capability, Refusal


def refuse(code, message):
    raise Refusal("TESTBENCH_" + code, message, "testbench")


@lru_cache(maxsize=1)
def engine_version():
    digest = hashlib.sha256()
    root = Path(__file__).parent
    for path in sorted(root.rglob("*.py")):
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(path.read_bytes())
    return "testbench-1:" + digest.hexdigest()[:20]


def _walk(value):
    yield value
    if is_dataclass(value):
        for item in fields(value):
            yield from _walk(getattr(value, item.name))
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from _walk(item)


def event_mode_supported(rule):
    # Only row-independent stages. Never pretend a count/sequence is an event predicate.
    return not rule.bindings and all(isinstance(node, (Read, Filter, Project, Derive, Emit))
                                     and not (isinstance(node, Emit) and node.dedupe_by)
                                     for node in rule.pipeline)


def _convert(value, kind):
    if value is None or kind == "preserve":
        return value
    if kind == "string":
        if isinstance(value, (dict, list)):
            raise ValueError("object/array cannot be converted to a scalar string")
        return str(value)
    if kind == "number":
        if isinstance(value, bool):
            raise ValueError("boolean is not a number")
        number = Decimal(str(value))
        if not number.is_finite():
            raise ValueError("number must be finite")
        return number
    if kind == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in ("true", "false"):
            return value.lower() == "true"
        raise ValueError("expected true or false")
    raise ValueError("unknown conversion")


def map_events(events, mappings):
    if not isinstance(mappings, list) or len(mappings) > 100:
        refuse("MAPPINGS", "Provide at most 100 field mappings.")
    seen = set()
    for item in mappings:
        if not isinstance(item, dict) or any(not isinstance(item.get(key), str) or not item[key].strip()
                                             for key in ("source", "target")):
            refuse("MAPPINGS", "Each mapping needs a source and target field.")
        if item["target"] in seen or item.get("type", "preserve") not in ("preserve", "number", "string", "boolean"):
            refuse("MAPPINGS", "Mapping targets must be unique and use a supported conversion.")
        seen.add(item["target"])
    mapped = []
    for index, event in enumerate(events, 1):
        output = copy.deepcopy(event)
        for item in mappings:
            value = field_value(event, item["source"], ABSENT)
            if value is ABSENT:
                continue
            existing = field_value(event, item["target"], ABSENT)
            if item["source"] != item["target"] and existing is not ABSENT:
                refuse("COLLISION", f"Record {index}: target {item['target']} already exists. Use an unused target.")
            try:
                converted = _convert(value, item.get("type", "preserve"))
                if item["source"] == item["target"] and item["target"] not in event:
                    nested = output
                    parts = item["target"].split(".")
                    for part in parts[:-1]:
                        nested = nested[part]
                    nested[parts[-1]] = converted
                else:
                    output[item["target"]] = converted
            except (ValueError, InvalidOperation):
                refuse("CONVERSION", f"Record {index}: cannot convert {item['source']} to {item.get('type')}.")
        mapped.append(output)
    return mapped


def _result(result):
    return {"verdict": result.verdict, "output_count": len(result.rows),
            "caveats": [{"code": c.code, "message": c.message} for c in result.caveats],
            "trace": [{"stage": t.stage, "kind": t.kind, "rows_in": t.rows_in,
                       "rows_out": t.rows_out, "undecided": t.undecided} for t in result.trace],
            "refusal": result.refusal.as_dict() if result.refusal else None}


def event_scores(rows):
    """Only decisive, labelled events contribute to the confusion matrix."""
    counts = dict(true_positive=0, true_negative=0, false_positive=0, false_negative=0)
    for row in rows:
        if row["agrees"] is None:
            continue
        category = ("true_" if row["agrees"] else "false_") + (
            "positive" if row["verdict"] == "matched" else "negative")
        row["classification"] = category
        counts[category] += 1
    tp = counts["true_positive"]
    predicted = tp + counts["false_positive"]
    actual = tp + counts["false_negative"]
    return dict(counts, scored=sum(counts.values()),
                precision=tp / predicted if predicted else None,
                recall=tp / actual if actual else None)


def run_validation(rule, events, options):
    started = time.perf_counter()
    cpu = time.process_time()
    if not events:
        refuse("EMPTY", "Provide at least one event.")
    mode = options.get("mode", "events")
    if mode not in ("events", "scenario"):
        refuse("MODE", "Choose event tests or a whole-dataset scenario.")
    if mode == "events" and not event_mode_supported(rule):
        refuse("SCENARIO_REQUIRED", "This rule combines or reorders records. Use a whole-dataset scenario with an expected output count.")
    mappings = options.get("mappings", [])
    expected = options.get("expected", "")
    if expected not in ("", "matched", "no_match"):
        refuse("EXPECTATION", "Expected outcome must be matched, no_match, or unspecified.")
    label_field = options.get("label_field", "")
    if not isinstance(label_field, str):
        refuse("LABEL", "Expectation field must be text.")
    if mode == "scenario" and label_field:
        refuse("LABEL", "Per-event labels apply only to event tests.")
    vendor_field = options.get("vendor_field", "")
    if not isinstance(vendor_field, str) or (vendor_field and mode != "events"):
        refuse("VENDOR", "Recorded SIEM outcomes require a field name and event mode.")
    if vendor_field and vendor_field == label_field:
        refuse("VENDOR", "Choose separate fields for recorded SIEM outcomes and expectations.")
    # Keep answer fields out of both the rule and mapping inputs.
    held_out = [key for key in (label_field, vendor_field) if key]
    inputs = events
    if held_out:
        inputs = copy.deepcopy(events)
        for event in inputs:
            for key in held_out:
                if key in event:
                    event.pop(key)
                    continue
                parts = key.split(".")
                parent = event
                for part in parts[:-1]:
                    if not isinstance(parent, dict):
                        break
                    parent = parent.get(part)
                if isinstance(parent, dict):
                    parent.pop(parts[-1], None)
    mapped = map_events(inputs, mappings) if mappings != [] else inputs
    vendor = dict(agree=0, disagree=0, missing=0, undecided=0)
    expected_count = options.get("expected_count")
    if expected_count is not None and (type(expected_count) is not int or expected_count < 0 or mode != "scenario"):
        refuse("COUNT", "Expected output count must be a nonnegative integer in scenario mode.")
    confirmed = options.get("source_confirmed", False)
    if not isinstance(confirmed, bool):
        refuse("SOURCE", "Source confirmation must be true or false.")
    source_filters = [{"table": node.table, "selector": node.selector}
                      for node in _walk(rule) if isinstance(node, Read)]
    local_rule = rule
    if confirmed:
        if rule.bindings or len([n for n in rule.pipeline if isinstance(n, Read)]) != 1:
            refuse("SOURCE", "Source confirmation only applies to a single input stream. Multiple-source rules need separate source handling.")
        local_rule = replace(rule, pipeline=tuple(replace(n, selector="") if isinstance(n, Read) else n for n in rule.pipeline))
    referenced = sorted({node.full for node in _walk(rule) if isinstance(node, FieldRef)})
    observed = {item["name"]: item for item in profile(mapped)}
    telemetry = [dict(observed.get(name, {"name": name, "present": 0, "missing": len(mapped), "null": 0, "types": {}, "sample": None}))
                 for name in referenced]
    # Referenced fields can be derived columns. This is an observation, not a missing-source verdict.
    budget = Budget()
    # Observe the original execution, including short-circuit decisions.
    # Intern expressions once and bound the number of stored decisions.
    expressions = {}
    decisions = []
    omitted = 0
    remaining = 100000

    def observe(expr, answer):
        nonlocal omitted, remaining
        if not remaining or len(decisions) >= 64:
            omitted += 1
            return
        key = id(expr)
        if key not in expressions:
            expressions[key] = (len(expressions), render_expr(expr)[:512])
        decisions.append((expressions[key][0], answer if type(answer) is bool else None))
        remaining -= 1

    if mode == "events":
        budget.comparison_observer = observe
    results = []
    for index, event in enumerate(mapped if mode == "events" else [mapped], 1):
        expectation = expected
        if label_field:
            label = field_value(events[index - 1], label_field, ABSENT)
            if label is ABSENT or label is None or label == "":
                expectation = ""
            elif label in ("matched", "no_match"):
                expectation = label
            else:
                refuse("LABEL", f"Record {index}: expectation field must contain matched, no_match, or be empty.")
        decisions = []
        omitted = 0
        result = evaluate(local_rule, [event] if mode == "events" else event, budget=budget)
        row = dict(_result(result), record=index, expected=expectation, agrees=None)
        if result.verdict != "not_evaluated" and (expectation or expected_count is not None):
            row["agrees"] = (not expectation or result.verdict == expectation) and (expected_count is None or len(result.rows) == expected_count)
        if mode == "events":
            row["comparisons"] = decisions
            row["omitted_comparisons"] = omitted
        if vendor_field:
            recorded = field_value(events[index - 1], vendor_field, None)
            if recorded in ("", None):
                category = "missing"
            elif recorded not in ("matched", "no_match", "not_evaluated"):
                refuse("VENDOR", f"Record {index}: use matched, no_match, not_evaluated or an empty SIEM outcome.")
            elif "not_evaluated" in (recorded, result.verdict):
                category = "undecided"
            else:
                category = "agree" if recorded == result.verdict else "disagree"
            row.update(vendor_verdict=recorded or None, vendor_comparison=category)
            vendor[category] += 1
        results.append(row)
    counts = {key: sum(row["verdict"] == key for row in results) for key in ("matched", "no_match", "not_evaluated")}
    counts.update(passed=sum(row["agrees"] is True for row in results), failed=sum(row["agrees"] is False for row in results),
                  unlabelled=sum(not row["expected"] and expected_count is None for row in results), total=len(results))
    if counts["failed"]:
        status = "failed"
    elif counts["not_evaluated"]:
        status = "inconclusive"
    elif counts["passed"] and not counts["unlabelled"]:
        status = "passed"
    elif counts["passed"]:
        status = "partial"
    else:
        status = "observed"
    opts = {"mode": mode, "mappings": mappings, "expected": expected, "label_field": label_field,
            "expected_count": expected_count, "source_confirmed": confirmed}
    if vendor_field:
        opts["vendor_field"] = vendor_field
        if vendor["missing"] == len(results):
            refuse("VENDOR", "No recorded outcomes found. Check the SIEM field name.")
    caveats = {c["code"]: c for row in results for c in row["caveats"]}
    return {"schema": 3, "vendor_comparison": vendor if vendor_field else None,
            "scores": event_scores(results) if mode == "events" else None,
            "expressions": [text for _, text in expressions.values()],
            "performance": {"elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
                            "cpu_ms": round((time.process_time() - cpu) * 1000, 2),
                            "operations": budget.spent, "records": len(events)}, "status": status, "counts": counts, "cases": results,
            "telemetry": telemetry, "source_filters": source_filters,
            "stages": [{"kind": type(n).__name__, "id": n.id,
                        "support": "declared_only" if n.capability == Capability.DECLARED_ONLY else "modeled; see execution results"}
                       for n in rule.pipeline],
            "caveats": list(caveats.values()), "options": opts,
            "config_hash": hashlib.sha256(json.dumps(opts, sort_keys=True).encode()).hexdigest(),
            "evaluator_version": engine_version(),
            "scope": "Local evaluation on the supplied dataset; source membership is analyst-confirmed." if confirmed else
                     "Local evaluation on the supplied dataset; source filters are not executed.",
            "limitations": ["No vendor-runtime or production-readiness claim.",
                            "Expectations are analyst declarations, not independent malicious/benign labels.",
                            "Field observations describe input data; some referenced fields may be derived by the rule."]}


def _worker(pipe, rule, events, options):
    try:
        pipe.send(("ok", run_validation(rule, events, options)))
    except Refusal as exc:
        pipe.send(("refusal", exc))
    except Exception:
        pipe.send(("error", "Validation failed unexpectedly."))
    finally:
        pipe.close()


def validate_isolated(rule, events, options, seconds=30):
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe(duplex=False)
    process = context.Process(target=_worker, args=(child, rule, events, options), daemon=True)
    process.start()
    child.close()
    try:
        if not parent.poll(seconds):
            refuse("TIMEOUT", "Validation exceeded 30 seconds. Use a smaller sample or simpler rule.")
        kind, result = parent.recv()
    except EOFError:
        refuse("WORKER", "The validation worker exited without a result.")
    finally:
        if process.is_alive():
            process.terminate()
        process.join(timeout=2)
        parent.close()
    if kind == "refusal":
        raise result
    if kind != "ok":
        refuse("WORKER", result)
    return result


def compare_runs(before, after):
    a, b = before["testbench"], after["testbench"]
    if before["dataset_hash"] != after["dataset_hash"] or a["config_hash"] != b["config_hash"]:
        refuse("COMPARE", "Compare runs with the same dataset, mappings and expectations.")
    changes = [{"before_rows": old.get("output_count"), "after_rows": new.get("output_count"),
                "record": old["record"], "before": old["verdict"], "after": new["verdict"],
                "before_agrees": old["agrees"], "after_agrees": new["agrees"]}
               for old, new in zip(a["cases"], b["cases"])
               if any(old.get(k) != new.get(k) for k in ("verdict", "agrees", "output_count"))]
    return {"changes": changes, "engine_changed": a["evaluator_version"] != b["evaluator_version"],
            "regressions": sum(c["before_agrees"] is True and c["after_agrees"] is not True for c in changes),
            "improvements": sum(c["before_agrees"] is not True and c["after_agrees"] is True for c in changes)}
