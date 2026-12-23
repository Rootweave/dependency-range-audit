# Comparison with OSV-Scanner

1. `node scripts/corpus/run.mjs 300 0 corpus.json` (the Requires-Dist of the 300 most downloaded PyPI projects).
2. `python3 -I scripts/compare-osv-scanner/write-requirements.py corpus.json proj/` writes each project's
   declarations as `proj/<project>/requirements.txt`, unchanged.
3. `osv-scanner scan source -r --format json proj > osv.json` (OSV-Scanner 2.8.1, built from source with
   `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest` on 2026-12-23).
4. `python3 -I scripts/compare-osv-scanner/compare.py corpus.json osv.json`.

OSV-Scanner reads the lower bound of a `>=X` requirement as the version (`Brotli>=1.2` is checked as 1.2) and reports
nothing for requirements with `<`, `,`, `!=` or `*`, or without a specifier.
