# War Crimes OSINT Dashboard

Independent evidence workspace for open-source investigations.
Follows the [Berkeley Protocol on Digital Open Source Investigations](https://www.ohchr.org/sites/default/files/2024-01/OHCHR_BerkeleyProtocol.pdf).

Isolated from the sibling `osint_dashboard/` (pentest) module — no shared imports.

## Running

```bash
cd redteam/warcrimes_dashboard
pip install -r requirements.txt
python app.py                 # http://0.0.0.0:5100
```

Headers:
- `X-Investigator: <name>` — recorded in chain_of_custody for every action.

Environment:
- `WARCRIMES_SIGNING_KEY_FPR` — GPG fingerprint for detach-signing export manifests.

## Current scope

- Case CRUD (`case_ref` required)
- Evidence ingest: file upload or URL snapshot (wget --warc, then urllib fallback)
- SHA-256 + SHA-512 on ingest; original bytes locked read-only at `storage/<sha[:2]>/<sha>`
- EXIF sidecars via `exiftool` when available
- Hash-chained append-only `chain_of_custody`
- Persons of interest + signal linkage; connections graph (vis-network)
- Sealed ZIP export with manifest, optional PGP signature
- Integrity verification endpoint

## Tools

- **face**: InsightFace detect + embed, case-wide cluster, FaceCheck.ID, Yandex reverse (flagged)
- **geo**: EXIF, ffmpeg keyframes, PyEphem sun position, Mapillary nearby
- **social**: archive.today, Telegram (Telethon), VK post preservation
- **crossref**: InformNapalm, Wikidata

## Verification cookbook

```bash
curl -s -X POST localhost:5100/api/cases \
  -H 'Content-Type: application/json' -H 'X-Investigator: test' \
  -d '{"case_ref":"42/2025","title":"smoke test"}'

curl -s -X POST localhost:5100/api/cases/<case_id>/evidence \
  -H 'X-Investigator: test' -F 'kind=image' -F 'file=@sample.jpg'

curl -s -X POST localhost:5100/api/cases/<case_id>/verify -H 'X-Investigator: test'

curl -s -X POST localhost:5100/api/cases/<case_id>/export \
  -H 'X-Investigator: test' -o case.zip
```

## Ethical exclusions (hard-coded out of scope)

- No Myrotvorets integration
- No PimEyes / Clearview
- No phishing/credential code from sibling pentest module
