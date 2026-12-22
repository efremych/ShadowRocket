# Shadowrocket rules: validated dry-run

The workflow on `test/shadowrocket-rules-actions` is read-only. It uses
one snapshot of Stash's `rule-providers` and resolves the keys configured
in `scripts/rules-map.yaml`. The current five workflows remain active.
No scheduled publication is enabled in this prototype.

Run locally (with Python 3.11+ and a verified compatible Mihomo binary):

```sh
python3 -m pip install -r scripts/requirements.txt
python3 -m unittest discover -s tests -v
python3 -m scripts.build_rules --baseline rules --out candidate --mihomo /path/to/mihomo
```

The output path must be fresh. Candidate rules, per-source counts and
the diagnostic report are placed in that directory only after all inputs
have been validated. Build failure leaves baseline rules untouched.
A source URL change in Stash follows automatically if its key, behavior
and format remain supported. Unsupported patterns and invalid lists stop
the build. Adding or renaming providers requires editing the mapping.
Source-count thresholds default to 25%; until a verified
`source-counts.json` exists beside the baseline rules directory, the
report marks the source baseline as unverified, and remains dry-run.
The report also highlights output drops, even for first runs.
`--allow-drop` is an explicit dry-run-only override, recorded in the report.

The full ad list is `adlist_full.list`, the existing `adlist.list`
stays compatible with older configurations by excluding intersecting
rules conservatively, and `exclude_ads.list` is the separate exception
set. Wide suffixes may be removed from the compatibility list because
a narrower exception cannot be represented faithfully in a flat list;
the report names those suffixes. The proposed full-list AND NOT rule is
a separate Shadowrocket config change, not part of this test workflow.

After real-source and on-device tests, obtain approval for production
cutover and persist the verified count snapshot; enable a single
scheduled workflow/publish mode and disable the five legacy triggers
atomically. Until then no publication to main is permitted.
