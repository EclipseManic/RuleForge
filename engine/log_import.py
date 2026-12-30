"""Bounded, local log ingestion. Parsing failures are evidence, never hidden."""
from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
import math
import os
import re
import subprocess
import tempfile
from collections import Counter
from itertools import chain
from pathlib import Path
from xml.etree import ElementTree as ET

from .values import Refusal

MAX_BYTES = 10 * 1024 * 1024
MAX_EVENTS = 50_000
FORMATS = ("auto", "json", "jsonl", "csv", "tsv", "kv", "syslog", "text", "windows_xml", "evtx")
_KV = re.compile(r'''([\w.\-]+)=(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'|([^\s]+))''')
_SYS5424 = re.compile(r"^<(\d{1,3})>(\d+) (\S+) (\S+) (\S+) (\S+) (\S+) (.*)$")
_SYS3164 = re.compile(r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")


def refuse(code, message):
    raise Refusal("IMPORT_" + code, message, "import")


def field_value(event, path, default=None):
    if path in event:
        return event[path]
    value = event
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return default
        value = value[key]
    return value


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON field {key}")
        value[key] = item
    return value


def _validate_values(value, depth=0):
    if depth > 32:
        refuse("DEPTH", "Values nest more than 32 levels.")
    if isinstance(value, float) and not math.isfinite(value):
        refuse("NUMBER", "JSON numbers must be finite; this number overflows the parser.")
    if isinstance(value, dict):
        for item in value.values():
            _validate_values(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate_values(item, depth + 1)


def flatten(event, prefix="", depth=0):
    if depth > 32:
        refuse("DEPTH", "Fields nest more than 32 levels.")
    out = {}
    for key, value in event.items():
        path = prefix + str(key)
        if isinstance(value, dict) and value:
            nested = flatten(value, path + ".", depth + 1)
            if out.keys() & nested.keys():
                refuse("FIELD_COLLISION", f"Ambiguous nested field below {path}.")
            out.update(nested)
        else:
            if path in out:
                refuse("FIELD_COLLISION", f"Ambiguous nested field: {path}.")
            out[path] = value
        if len(out) > 1000:
            refuse("FIELDS", "A record has more than 1,000 fields.")
    return out


def profile(events):
    fields = {}
    for event in events:
        for name, value in flatten(event).items():
            item = fields.setdefault(name, {"name": name, "present": 0, "null": 0, "types": Counter(), "sample": None})
            item["present"] += 1
            item["null"] += value is None
            item["types"][type(value).__name__] += 1
            if item["sample"] is None and value is not None:
                item["sample"] = str(value)[:160]
        if len(fields) > 2000:
            refuse("FIELDS", "This dataset has more than 2,000 distinct fields.")
    return [dict(item, missing=len(events) - item["present"], types=dict(item["types"]))
            for _, item in sorted(fields.items())]


def _pairs(line):
    event = {}
    for match in _KV.finditer(line):
        key = match.group(1)
        if key in event:
            raise ValueError(f"duplicate field {key}")
        # Keep text as text; numeric coercion is an explicit mapping choice.
        event[key] = next(value for value in match.groups()[1:] if value is not None)
    if not event:
        raise ValueError("no key=value fields")
    return event


def _syslog(line):
    match = _SYS5424.match(line)
    if match:
        pri, version, timestamp, host, app, proc, msgid, rest = match.groups()
        # Preserve the complete structured-data/message tail without guessing.
        return {"priority": int(pri), "version": int(version), "timestamp": timestamp,
                "host": host, "app": app, "process_id": proc, "message_id": msgid, "message": rest}
    match = _SYS3164.match(line)
    if match:
        pri, timestamp, host, message = match.groups()
        return {"priority": int(pri) if pri else None, "timestamp_text": timestamp,
                "host": host, "message": message}
    raise ValueError("not a supported RFC 3164/5424 syslog header")


def _windows_xml(text):
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        refuse("XML_ENTITIES", "XML document types and entities are not accepted.")
    text = re.sub(r"<\?xml[^?]*\?>", "", text).strip()
    try:
        root = ET.fromstring("<Import>" + text + "</Import>")
    except ET.ParseError as exc:
        refuse("XML", f"Invalid Windows event XML: {exc}.")
    events = []
    for node in root.iter():
        if node.tag.split("}")[-1] != "Event":
            continue
        event = {}
        for child in node:
            section = child.tag.split("}")[-1]
            if section == "System":
                for value in child:
                    name = value.tag.split("}")[-1]
                    if value.text and value.text.strip():
                        raw = value.text.strip()
                        event[name] = int(raw) if name in ("EventID", "Level", "EventRecordID") and raw.isdigit() else raw
                    for key, raw in value.attrib.items():
                        event[name + "_" + key] = raw
                        if name == "TimeCreated" and key == "SystemTime":
                            event["timestamp"] = raw
            elif section == "EventData":
                for index, value in enumerate(child):
                    name = value.attrib.get("Name", f"Data{index}")
                    if name in event:
                        refuse("XML_DUPLICATE", f"Duplicate Windows event field {name}.")
                    event[name] = value.text or ""
            elif section == "UserData":
                event["UserDataXml"] = ET.tostring(child, encoding="unicode")
        if not event:
            refuse("XML_EMPTY_EVENT", "An Event element has no supported System or EventData fields.")
        events.append(event)
        if len(events) > MAX_EVENTS:
            refuse("LIMIT", f"Limit is {MAX_EVENTS:,} events per file.")
    if not events:
        refuse("XML", "No Windows Event elements found. Choose plain text for other XML logs.")
    return events


def _evtx(data):
    if not data.startswith(b"ElfFile\x00"):
        refuse("EVTX_HEADER", "This file does not have an EVTX header.")
    if os.name != "nt":
        refuse("EVTX_PLATFORM", "EVTX reading requires Windows. Export Windows event XML or JSON on this platform.")
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wevtutil.exe"
    with tempfile.TemporaryDirectory(prefix="ruleforge-import-") as folder:
        path = Path(folder) / "sample.evtx"
        path.write_bytes(data)
        try:
            result = subprocess.run([str(executable), "qe", str(path), "/lf:true", "/f:xml",
                                     f"/c:{MAX_EVENTS + 1}", "/uni:true"],
                                    capture_output=True, timeout=30, creationflags=0x08000000)
        except (OSError, subprocess.TimeoutExpired):
            refuse("EVTX_READER", "Windows could not read this EVTX within 30 seconds.")
        if result.returncode == 5:
            refuse("EVTX_ACCESS", "Windows denied access to its event reader. Open RuleForge in a Windows session allowed to read event files, or import a Windows event XML/JSON export instead.")
        if result.returncode:
            refuse("EVTX_READER", "Windows rejected this EVTX file. It may be damaged or unsupported.")
        if len(result.stdout) > 64 * 1024 * 1024:
            refuse("LIMIT", "Expanded EVTX is larger than 64 MB. Export a smaller time range.")
        try:
            xml = result.stdout.decode("utf-16").lstrip("\ufeff")
        except UnicodeError:
            refuse("EVTX_ENCODING", "The Windows reader returned an invalid Unicode stream. Export Windows event XML instead.")
        return _windows_xml(xml)


def import_logs(body):
    """Return all normalized records plus bounded preview and rejected lines."""
    fmt = body.get("format", "auto")
    if fmt not in FORMATS:
        refuse("FORMAT", "Choose a supported log format.")
    filename = body.get("filename", "pasted-logs")
    if not isinstance(filename, str):
        refuse("FILENAME", "Filename must be text.")
    encoded = body.get("content_base64")
    if encoded is not None:
        if not isinstance(encoded, str) or len(encoded) > (MAX_BYTES * 4 // 3 + 8):
            refuse("LIMIT", "Upload a file of 10 MB or less.")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            refuse("ENCODING", "The uploaded file could not be decoded.")
    else:
        text = body.get("text", "")
        if not isinstance(text, str):
            refuse("TEXT", "Log content must be text.")
        data = text.encode("utf-8")
    if not data or len(data) > MAX_BYTES:
        refuse("LIMIT", "Provide a nonempty file of 10 MB or less.")
    source_hash = hashlib.sha256(data).hexdigest()
    errors, warnings, records, lines = [], [], [], []
    encoding = body.get("encoding", "auto")
    if fmt == "evtx" or (fmt == "auto" and data.startswith(b"ElfFile\x00")):
        fmt = "evtx"
        records = _evtx(data)
        text = ""
    else:
        if encoding not in ("auto", "utf-8", "utf-16", "cp1252"):
            refuse("ENCODING", "Choose UTF-8, UTF-16 or Windows-1252.")
        codec = ("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig") if encoding == "auto" else encoding
        try:
            text = data.decode(codec)
        except UnicodeError:
            refuse("ENCODING", "Cannot decode this file. Select its encoding explicitly; binary files need their own parser.")
        if "\x00" in text:
            refuse("BINARY", "This appears to be binary data or an incorrect encoding.")
        # Avoid materialising every line for arrays, XML and quoted CSV.
        lines = ((number, line.rstrip("\r\n")) for number, line in
                 enumerate(io.StringIO(text, newline=None), 1) if line.strip())
        first_line = next(lines, None)
        if first_line is None:
            refuse("EMPTY", "No records found.")
        if fmt == "auto":
            first = first_line[1].lstrip()
            suffix = Path(filename).suffix.lower()
            if first.startswith(("[", "{")):
                try:
                    json.loads(text)
                    fmt = "json"
                except (ValueError, RecursionError):
                    fmt = "jsonl"
            elif first.startswith("<") and ("<Event" in text[:2000] or "<Events" in text[:2000]):
                fmt = "windows_xml"
            elif suffix in (".csv", ".tsv"):
                fmt = suffix[1:]
            elif _SYS5424.match(first) or _SYS3164.match(first):
                fmt = "syslog"
            elif _KV.search(first):
                fmt = "kv"
            else:
                fmt = "text"
        if fmt == "json":
            try:
                value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=lambda x: refuse("JSON", f"Nonfinite JSON value {x}."))
                path = body.get("records_path", "")
                if not isinstance(path, str):
                    refuse("PATH", "JSON record path must be text.")
                if path:
                    value = field_value(value, path) if isinstance(value, dict) else None
                records = value if isinstance(value, list) else [value]
                if not all(isinstance(item, dict) for item in records):
                    refuse("JSON_SHAPE", "Expected objects or an array of objects. Set the JSON record path for a wrapped export.")
            except (ValueError, RecursionError) as exc:
                refuse("JSON", f"Invalid JSON: {str(exc)[:160]}.")
        elif fmt == "windows_xml":
            records = _windows_xml(text)
        elif fmt in ("csv", "tsv"):
            delimiter = body.get("delimiter") or ("\t" if fmt == "tsv" else ",")
            if not isinstance(delimiter, str) or len(delimiter) != 1 or delimiter in "\r\n\x00":
                refuse("DELIMITER", "Delimiter must be one non-newline character.")
            reader = csv.reader(io.StringIO(text), delimiter=delimiter, strict=True)
            try:
                headers = next(reader)
                if not headers or any(not name.strip() for name in headers) or len(set(headers)) != len(headers):
                    refuse("HEADERS", "Column names must be nonempty and unique.")
                for row in reader:
                    if not row:
                        continue
                    if len(row) != len(headers):
                        errors.append({"line": reader.line_num, "reason": "column count differs from header"})
                    else:
                        records.append(dict(zip(headers, row)))
                    if len(records) + len(errors) > MAX_EVENTS:
                        refuse("LIMIT", f"Limit is {MAX_EVENTS:,} records.")
            except (csv.Error, StopIteration) as exc:
                refuse("CSV", f"Cannot parse this delimited file: {exc}.")
        else:
            for number, line in chain((first_line,), lines):
                if len(records) + len(errors) >= MAX_EVENTS:
                    refuse("LIMIT", f"Limit is {MAX_EVENTS:,} records.")
                try:
                    if fmt == "jsonl":
                        event = json.loads(line, object_pairs_hook=_unique_object, parse_constant=lambda x: refuse("JSON", f"Nonfinite value {x}."))
                        if not isinstance(event, dict):
                            raise ValueError("record must be a JSON object")
                    elif fmt == "kv":
                        event = _pairs(line)
                    elif fmt == "syslog":
                        event = _syslog(line)
                    else:
                        event = {"message": line}
                    records.append(event)
                except (ValueError, RecursionError) as exc:
                    errors.append({"line": number, "reason": str(exc)[:180]})
        if fmt in ("csv", "tsv", "kv"):
            warnings.append("Text field types are preserved. Use explicit numeric mappings where the rule expects numbers.")
        if fmt == "kv":
            warnings.append("Only key=value fields are extracted; other text remains in the original file.")
        if fmt == "text":
            warnings.append("One message field per nonempty line. No timestamp, severity or other structure has been inferred.")
    if len(records) > MAX_EVENTS:
        refuse("LIMIT", f"Limit is {MAX_EVENTS:,} events per file.")
    if not records and not errors:
        refuse("EMPTY", "No records found.")
    for event in records:
        _validate_values(event)
    return {"format": fmt, "filename": filename, "source_hash": source_hash,
            "events": records, "event_count": len(records), "rejected_count": len(errors),
            "errors": errors[:100], "warnings": warnings, "fields": profile(records),
            "preview": records[:20], "raw_text": text}
