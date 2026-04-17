"""
Geolocation & chronolocation tools.

- EXIF (GPS, capture time) via exiftool
- Video keyframe extraction via ffmpeg -> child evidence_items
- Sun-position solver (PyEphem) for chronolocation
- Mapillary nearby-imagery lookup
"""

import json
import math
import os
import subprocess
import tempfile
import glob

import db
import evidence as ev_module
from tools.base import ToolRunner


def _run(cmd: list[str], timeout: int = 60) -> tuple[str, int]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.returncode
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return "", -1


class GeoTools(ToolRunner):

    def run_exif(self, evidence_id: str):
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("geo.exif", f"unknown evidence {evidence_id}")
            return
        out, rc = _run(["exiftool", "-json", "-n", ev["stored_path"]])
        if rc != 0 or not out.strip():
            self._error("geo.exif", "exiftool unavailable or no metadata")
            return
        data = json.loads(out)[0] if out else {}
        lat, lon = data.get("GPSLatitude"), data.get("GPSLongitude")
        when = data.get("DateTimeOriginal") or data.get("CreateDate")
        self._result("geo.exif",
                     {"lat": lat, "lon": lon, "captured_at": when,
                      "camera": f"{data.get('Make','')} {data.get('Model','')}".strip(),
                      "has_gps": lat is not None and lon is not None,
                      "raw_keys": sorted(data.keys()),
                      "summary": (f"GPS: {lat:.5f}, {lon:.5f}") if lat and lon else "no GPS in EXIF"},
                     evidence_id=evidence_id)

    def run_video_keyframes(self, evidence_id: str, fps: float = 1.0):
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("geo.keyframes", f"unknown evidence {evidence_id}")
            return
        if not self._is_installed("ffmpeg"):
            self._error("geo.keyframes", "ffmpeg not installed")
            return
        with tempfile.TemporaryDirectory() as tmp:
            pattern = os.path.join(tmp, "kf_%05d.jpg")
            rc = subprocess.run(
                ["ffmpeg", "-y", "-i", ev["stored_path"], "-vf", f"fps={fps}",
                 "-q:v", "2", pattern],
                capture_output=True, timeout=600,
            ).returncode
            if rc != 0:
                self._error("geo.keyframes", "ffmpeg failed")
                return
            created = []
            for path in sorted(glob.glob(os.path.join(tmp, "kf_*.jpg"))):
                with open(path, "rb") as f:
                    child = ev_module.ingest_bytes(
                        ev["case_id"], f.read(), "image",
                        original_source=f"{ev['original_source']}#{os.path.basename(path)}",
                        actor=self.actor, mime="image/jpeg",
                    )
                db._conn().execute(
                    "UPDATE evidence_items SET parent_id = ? WHERE id = ?",
                    (evidence_id, child),
                )
                db._conn().commit()
                created.append(child)
        self._result("geo.keyframes",
                     {"count": len(created), "children": created,
                      "summary": f"extracted {len(created)} keyframes"},
                     evidence_id=evidence_id)

    def run_suncalc(self, evidence_id: str, lat: float, lon: float, when_iso: str):
        try:
            import ephem
            import datetime as dt
        except ImportError:
            self._error("geo.suncalc", "pyephem not installed")
            return
        obs = ephem.Observer()
        obs.lat, obs.lon = str(lat), str(lon)
        obs.date = dt.datetime.fromisoformat(when_iso.replace("Z", "+00:00"))
        sun = ephem.Sun(obs)
        az = math.degrees(float(sun.az))
        alt = math.degrees(float(sun.alt))
        self._result("geo.suncalc",
                     {"lat": lat, "lon": lon, "when": when_iso,
                      "sun_azimuth_deg": az, "sun_altitude_deg": alt,
                      "summary": f"sun at {az:.1f}° az, {alt:.1f}° alt"},
                     evidence_id=evidence_id)

    def run_mapillary_nearby(self, lat: float, lon: float, radius_m: int = 50):
        token = os.environ.get("MAPILLARY_TOKEN")
        if not token:
            self._error("geo.mapillary", "MAPILLARY_TOKEN not set")
            return
        try:
            import requests
            dlat = radius_m / 111_000
            dlon = radius_m / (111_000 * max(math.cos(math.radians(lat)), 0.01))
            bbox = [lon - dlon, lat - dlat, lon + dlon, lat + dlat]
            r = requests.get(
                "https://graph.mapillary.com/images",
                params={"access_token": token, "bbox": ",".join(map(str, bbox)),
                        "limit": 20, "fields": "id,geometry,captured_at,thumb_1024_url"},
                timeout=30,
            )
            r.raise_for_status()
            images = r.json().get("data", [])
            self._result("geo.mapillary",
                         {"images": images, "center": [lat, lon], "radius_m": radius_m,
                          "summary": f"{len(images)} Mapillary images nearby"})
        except Exception as e:
            self._error("geo.mapillary", str(e))
