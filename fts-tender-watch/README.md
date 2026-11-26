# UK Find a Tender watch

Runs daily on GitHub Actions. It pulls every tender-stage notice updated in the
last 5 days from the official Find a Tender OCDS API, then filters them by
software, OSINT and data CPV codes and keywords. New matches go to
`data/latest.json`, and IDs already seen are kept in `data/seen.json`.

- API: https://www.find-tender.service.gov.uk/api/1.0/ocdsReleasePackages
- Docs: https://www.find-tender.service.gov.uk/apidocumentation/1.0/GET-ocdsReleasePackages
- Data licence: Open Government Licence v3.0

## Tuning
Edit the top of `fetch_tenders.py`:
- `CPV_PREFIXES` / `CPV_EXACT`: CPV filter. Prefixes match the code and everything below it.
- `KEYWORDS`: case-insensitive phrases matched against the tender and lot titles and descriptions.
- `STAGES`: `"tender"`, or `"planning,tender"` to also catch pipeline and early market engagement notices.
- `LOOKBACK_DAYS`: how many days back each run looks.
