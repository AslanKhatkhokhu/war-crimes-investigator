"""
Evidence ingest, integrity verification, and case export.

Every byte that enters the system goes through `ingest()`:
- original bytes land in storage/<sha256[:2]>/<sha256>, never mutated
- SHA-256 and SHA-512 are computed at ingest time and locked in db
- EXIF and other metadata are extracted to a sidecar .meta.json
- chain_of_custody gets an append-only, hash-chained entry

Any tool output (analysis results, clustering, etc.) is stored in the db
or in analyses/, never inside the original file.
"""

import hashlib
import json
import mimetypes
import os
import shutil
import subprocess
import time
import uuid
import zipfile

import db

STORAGE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "storage")
EXPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exports")


def _hash_bytes(data: bytes) -> tuple[str, str]:
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def _hash_file(path: str) -> tuple[str, str, int]:
    s256, s512 = hashlib.sha256(), hashlib.sha512()
    size = 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            s256.update(chunk)
            s512.update(chunk)
            size += len(chunk)
    return s256.hexdigest(), s512.hexdigest(), size


def _store_path(sha256: str) -> str:
    sub = os.path.join(STORAGE_DIR, sha256[:2])
    os.makedirs(sub, exist_ok=True)
    return os.path.join(sub, sha256)


def _extract_exif(path: str) -> dict:
    """Best-effort EXIF/metadata extraction via exiftool. Returns {} on failure."""
    try:
        out = subprocess.run(
            ["exiftool", "-json", "-n", path],
            capture_output=True, text=True, timeout=30,
        )
        if out.returncode == 0 and out.stdout.strip():
            arr = json.loads(out.stdout)
            return arr[0] if arr else {}
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
        pass
    return {}


def ingest_bytes(case_id: str, data: bytes, kind: str, original_source: str,
                 actor: str, mime: str = "") -> str:
    """Ingest raw bytes. Returns evidence_id."""
    sha256, sha512 = _hash_bytes(data)
    stored = _store_path(sha256)

    if not os.path.exists(stored):
        with open(stored, "wb") as f:
            f.write(data)
        os.chmod(stored, 0o444)

    if not mime and original_source:
        mime = mimetypes.guess_type(original_source)[0] or ""

    ev_id = str(uuid.uuid4())
    db.save_evidence({
        "id": ev_id,
        "case_id": case_id,
        "kind": kind,
        "original_source": original_source,
        "ingested_at": time.time(),
        "sha256": sha256,
        "sha512": sha512,
        "size_bytes": len(data),
        "mime": mime,
        "stored_path": stored,
        "meta": {},
    })

    exif = _extract_exif(stored)
    if exif:
        with open(stored + ".meta.json", "w") as f:
            json.dump(exif, f, indent=2, sort_keys=True, default=str)

    db.append_custody(
        case_id, ev_id, actor, "ingest",
        note=f"{kind} from {original_source}",
        payload={"sha256": sha256, "size": len(data), "mime": mime,
                 "has_exif": bool(exif)},
    )
    return ev_id


def ingest_file(case_id: str, src_path: str, kind: str, actor: str,
                original_source: str = "") -> str:
    with open(src_path, "rb") as f:
        data = f.read()
    return ingest_bytes(case_id, data, kind, original_source or src_path, actor)


def snapshot_url(case_id: str, url: str, actor: str) -> str:
    """Archive a live URL using wget --warc (if available) or a plain GET fallback."""
    tmpdir = os.path.join(STORAGE_DIR, "_tmp")
    os.makedirs(tmpdir, exist_ok=True)
    warc_base = os.path.join(tmpdir, f"snapshot_{uuid.uuid4().hex}")

    try:
        subprocess.run(
            ["wget", "--warc-file=" + warc_base, "--warc-cdx",
             "-O", "/dev/null", "-q", url],
            check=True, timeout=120,
        )
        warc_file = warc_base + ".warc.gz"
        if os.path.exists(warc_file):
            with open(warc_file, "rb") as f:
                data = f.read()
            os.remove(warc_file)
            cdx = warc_base + ".cdx"
            if os.path.exists(cdx):
                os.remove(cdx)
            return ingest_bytes(case_id, data, "url_warc",
                                original_source=url, actor=actor,
                                mime="application/warc")
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        pass

    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "warcrimes-dashboard/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
        mime = resp.headers.get("Content-Type", "").split(";")[0]
    return ingest_bytes(case_id, data, "url_raw",
                        original_source=url, actor=actor, mime=mime)


def verify_case(case_id: str) -> dict:
    """Re-hash every evidence item and walk the custody chain."""
    report = {"case_id": case_id, "evidence": [], "custody": None, "ok": True}
    for ev in db.list_evidence(case_id):
        status = {"id": ev["id"], "sha256": ev["sha256"]}
        if not os.path.exists(ev["stored_path"]):
            status["ok"] = False
            status["reason"] = "file missing"
        else:
            s256, s512, size = _hash_file(ev["stored_path"])
            if s256 != ev["sha256"] or s512 != ev["sha512"] or size != ev["size_bytes"]:
                status["ok"] = False
                status["reason"] = "hash mismatch"
                status["recomputed_sha256"] = s256
            else:
                status["ok"] = True
        report["evidence"].append(status)
        if not status["ok"]:
            report["ok"] = False

    report["custody"] = db.verify_custody(case_id)
    if not report["custody"]["ok"]:
        report["ok"] = False
    return report


def export_case(case_id: str, actor: str, signing_key_fpr: str | None = None) -> str:
    """Produce a sealed case-export ZIP. Returns path to the zip."""
    case = db.get_case(case_id)
    if not case:
        raise ValueError(f"unknown case {case_id}")

    os.makedirs(EXPORT_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    zip_path = os.path.join(
        EXPORT_DIR,
        f"case_{case['case_ref']}_{stamp}.zip".replace("/", "_"),
    )

    evidence = db.list_evidence(case_id)
    custody = db.list_custody(case_id)
    persons = db.list_persons(case_id)
    signals_by_person = {p["id"]: db.list_signals_for_person(p["id"]) for p in persons}

    manifest = {
        "case": case,
        "exported_at": time.time(),
        "exported_by": actor,
        "berkeley_protocol_version": "2022",
        "evidence_count": len(evidence),
        "custody_chain_length": len(custody),
        "evidence": [
            {k: v for k, v in ev.items() if k != "stored_path"} for ev in evidence
        ],
        "chain_of_custody": custody,
        "persons": persons,
        "signals": signals_by_person,
        "integrity_check": verify_case(case_id),
    }

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True, default=str))
        for ev in evidence:
            if os.path.exists(ev["stored_path"]):
                arc = f"originals/{ev['sha256']}"
                z.write(ev["stored_path"], arc)
                sidecar = ev["stored_path"] + ".meta.json"
                if os.path.exists(sidecar):
                    z.write(sidecar, arc + ".meta.json")
        z.writestr("README.txt", _export_readme(case, len(evidence), len(custody)))

    if signing_key_fpr:
        try:
            subprocess.run(
                ["gpg", "--batch", "--yes", "-u", signing_key_fpr,
                 "--detach-sign", "--armor", zip_path],
                check=True, timeout=30,
            )
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            db.append_custody(case_id, None, actor, "export_sign_failed",
                              note=str(e), payload={"zip": zip_path})

    db.append_custody(case_id, None, actor, "export",
                      note=f"exported {len(evidence)} items",
                      payload={"zip": os.path.basename(zip_path),
                               "signed": bool(signing_key_fpr)})
    return zip_path


def _export_readme(case: dict, ev_count: int, custody_len: int) -> str:
    return (
        f"Case export: {case['case_ref']} - {case['title']}\n"
        f"Exported: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}\n\n"
        f"Evidence items: {ev_count}\n"
        f"Custody chain entries: {custody_len}\n\n"
        "Layout:\n"
        "  manifest.json           - full case metadata, hashes, custody chain\n"
        "  manifest.json.asc       - PGP signature (if signing key configured)\n"
        "  originals/<sha256>      - untouched original bytes\n"
        "  originals/<sha256>.meta.json - EXIF/metadata sidecar (if available)\n\n"
        "Verify on a clean machine:\n"
        "  sha256sum originals/*   # compare against manifest.json evidence[].sha256\n"
        "  gpg --verify manifest.json.asc manifest.json\n"
    )
