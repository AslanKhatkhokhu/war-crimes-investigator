"""
Reverse-image search by uploading an image (from evidence_items) to search engines.

- Bing Visual Search: free-ish via insightsToken (no key needed for single request)
- TinEye: via TinEye API if key present, else generates manual-upload URL
- Google Lens / Images: generates an upload URL the operator opens in a browser
  (automating Lens reliably requires a headless browser, out of scope for now)
"""

import os

import db
from tools.base import ToolRunner


class ReverseImageTools(ToolRunner):

    def run_google_lens(self, evidence_id: str):
        """
        Google Lens doesn't expose a public REST API for image upload.
        We generate a paste-and-go URL the operator opens manually.
        The image bytes can be served from /evidence/<id>/raw if dashboard is
        reachable from the operator's browser over HTTPS with a public host.
        """
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("reverseimage.google_lens", f"unknown evidence {evidence_id}")
            return
        external_base = os.environ.get("EXTERNAL_BASE_URL", "").rstrip("/")
        if external_base:
            lens_url = f"https://lens.google.com/uploadbyurl?url={external_base}/evidence/{evidence_id}/raw"
        else:
            lens_url = "https://lens.google.com/  (set EXTERNAL_BASE_URL and reopen)"
        self._result("reverseimage.google_lens",
                     {"lens_url": lens_url, "sent_sha256": ev["sha256"],
                      "summary": "open this URL in a browser to run Google Lens"},
                     evidence_id=evidence_id)

    def run_bing_visual(self, evidence_id: str):
        """Bing Visual Search — uploads image and returns similar-image hits."""
        key = os.environ.get("BING_SEARCH_KEY")
        if not key:
            self._error("reverseimage.bing", "BING_SEARCH_KEY not set")
            return
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("reverseimage.bing", f"unknown evidence {evidence_id}")
            return
        try:
            import requests
            with open(ev["stored_path"], "rb") as f:
                r = requests.post(
                    "https://api.bing.microsoft.com/v7.0/images/visualsearch",
                    headers={"Ocp-Apim-Subscription-Key": key},
                    files={"image": (ev["original_source"] or "image", f,
                                     ev.get("mime") or "image/jpeg")},
                    timeout=60,
                )
            r.raise_for_status()
            tags = r.json().get("tags", [])
            hits = []
            for tag in tags:
                for action in tag.get("actions", []):
                    if action.get("actionType") in ("PagesIncluding", "VisualSearch"):
                        for v in action.get("data", {}).get("value", [])[:20]:
                            hits.append({
                                "url": v.get("hostPageUrl") or v.get("contentUrl"),
                                "name": v.get("name", ""),
                                "thumbnail": v.get("thumbnailUrl", ""),
                            })
            self._result("reverseimage.bing",
                         {"hits": hits[:40], "sent_sha256": ev["sha256"],
                          "summary": f"{len(hits)} Bing Visual hits"},
                         evidence_id=evidence_id)
        except Exception as e:
            self._error("reverseimage.bing", str(e))

    def run_tineye(self, evidence_id: str):
        """TinEye reverse search. Uses API if TINEYE_USER/SECRET present, else manual URL."""
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("reverseimage.tineye", f"unknown evidence {evidence_id}")
            return
        user = os.environ.get("TINEYE_API_USER")
        secret = os.environ.get("TINEYE_API_SECRET")
        if not user or not secret:
            external_base = os.environ.get("EXTERNAL_BASE_URL", "").rstrip("/")
            manual_url = (f"https://tineye.com/search/?url={external_base}/evidence/{evidence_id}/raw"
                          if external_base else "https://tineye.com/  (upload manually)")
            self._result("reverseimage.tineye",
                         {"manual_url": manual_url, "sent_sha256": ev["sha256"],
                          "summary": "no TinEye API key — open URL manually"},
                         evidence_id=evidence_id)
            return
        try:
            from pytineye.api import TinEyeAPIRequest
            api = TinEyeAPIRequest("https://api.tineye.com/rest/", user, secret)
            with open(ev["stored_path"], "rb") as f:
                resp = api.search_data(f.read())
            hits = [{"url": m.backlinks[0].url if m.backlinks else "",
                     "domain": m.domain, "score": m.score}
                    for m in resp.matches[:40]]
            self._result("reverseimage.tineye",
                         {"hits": hits, "sent_sha256": ev["sha256"],
                          "summary": f"{len(hits)} TinEye matches"},
                         evidence_id=evidence_id)
        except Exception as e:
            self._error("reverseimage.tineye", str(e))
