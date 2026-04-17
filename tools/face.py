"""
Face identification tools.

- Local InsightFace for detection + 512-d embeddings (no network, cleanest admissibility)
- In-corpus cosine clustering across all embeddings in a case
- Operator-triggered external lookups (FaceCheck.ID, Yandex reverse image)

Every external call logs the outbound image sha256 to chain_of_custody.
"""

import json
import os

import db
from tools.base import ToolRunner

_EMB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "storage", "_embeddings")
os.makedirs(_EMB_DIR, exist_ok=True)


def _load_insightface():
    try:
        from insightface.app import FaceAnalysis
        app = FaceAnalysis(name="buffalo_l")
        app.prepare(ctx_id=-1, det_size=(640, 640))
        return app
    except Exception:
        return None


def _embedding_path(sha256: str) -> str:
    return os.path.join(_EMB_DIR, sha256 + ".json")


class FaceTools(ToolRunner):

    def run_detect_and_embed(self, evidence_id: str) -> list[dict]:
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("face.detect", f"unknown evidence {evidence_id}")
            return []
        cached = _embedding_path(ev["sha256"])
        if os.path.exists(cached):
            with open(cached) as f:
                faces = json.load(f)
            self._result("face.detect",
                         {"faces": [{k: v for k, v in fc.items() if k != "embedding"} for fc in faces],
                          "summary": f"{len(faces)} faces (cached)"},
                         evidence_id=evidence_id)
            return faces

        app = _load_insightface()
        if app is None:
            self._error("face.detect",
                        "insightface not installed — pip install insightface onnxruntime opencv-python-headless")
            return []
        try:
            import cv2
            img = cv2.imread(ev["stored_path"])
            if img is None:
                self._error("face.detect", "could not decode image")
                return []
            detections = app.get(img)
            faces = []
            for i, d in enumerate(detections):
                faces.append({
                    "index": i,
                    "bbox": [float(x) for x in d.bbox],
                    "det_score": float(d.det_score),
                    "embedding": [float(x) for x in d.normed_embedding],
                })
            with open(cached, "w") as f:
                json.dump(faces, f)
            self._result("face.detect",
                         {"faces": [{k: v for k, v in fc.items() if k != "embedding"} for fc in faces],
                          "summary": f"{len(faces)} faces"},
                         evidence_id=evidence_id)
            return faces
        except Exception as e:
            self._error("face.detect", str(e))
            return []

    def run_cluster_case(self, case_id: str, threshold: float = 0.40):
        try:
            import numpy as np
        except ImportError:
            self._error("face.cluster", "numpy required")
            return
        all_faces = []
        for ev in db.list_evidence(case_id):
            cached = _embedding_path(ev["sha256"])
            if os.path.exists(cached):
                with open(cached) as f:
                    for face in json.load(f):
                        face["evidence_id"] = ev["id"]
                        all_faces.append(face)
        if not all_faces:
            self._log("face.cluster", "no cached embeddings — run detect first")
            return

        embs = np.array([f["embedding"] for f in all_faces])
        clusters, assigned = [], [-1] * len(all_faces)
        for i in range(len(all_faces)):
            if assigned[i] >= 0:
                continue
            cid = len(clusters)
            clusters.append([i])
            assigned[i] = cid
            for j in range(i + 1, len(all_faces)):
                if assigned[j] >= 0:
                    continue
                if 1 - float(embs[i] @ embs[j]) <= threshold:
                    clusters[cid].append(j)
                    assigned[j] = cid

        out = [{
            "cluster_id": cid, "size": len(members),
            "evidence_ids": sorted({all_faces[m]["evidence_id"] for m in members}),
        } for cid, members in enumerate(clusters)]
        out.sort(key=lambda c: -c["size"])
        self._result("face.cluster",
                     {"clusters": out, "total_faces": len(all_faces),
                      "summary": f"{len(out)} clusters across {len(all_faces)} faces"})

    def run_facecheck(self, evidence_id: str):
        api_key = os.environ.get("FACECHECK_API_KEY")
        if not api_key:
            self._error("face.facecheck", "FACECHECK_API_KEY not set")
            return
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("face.facecheck", f"unknown evidence {evidence_id}")
            return
        try:
            import requests
            with open(ev["stored_path"], "rb") as f:
                r = requests.post(
                    "https://facecheck.id/api/upload_pic",
                    headers={"Authorization": api_key},
                    files={"images": f}, timeout=60,
                )
            r.raise_for_status()
            job = r.json()
            self._result("face.facecheck",
                         {"id_search": job.get("id_search"), "message": job.get("message"),
                          "summary": "submitted to FaceCheck.ID", "sent_sha256": ev["sha256"]},
                         evidence_id=evidence_id)
        except Exception as e:
            self._error("face.facecheck", str(e))

    def run_yandex_reverse(self, evidence_id: str):
        ev = db.get_evidence(evidence_id)
        if not ev:
            self._error("face.yandex", f"unknown evidence {evidence_id}")
            return
        try:
            import requests
            with open(ev["stored_path"], "rb") as f:
                r = requests.post(
                    "https://yandex.com/images-apphost/image-download",
                    files={"upfile": ("image", f, ev.get("mime") or "image/jpeg")},
                    data={"cbird": "111", "images_avatar_size": "preview"},
                    timeout=60,
                )
            if r.status_code == 200:
                data = r.json()
                cbir_id = data.get("cbir_id", "")
                self._result("face.yandex",
                             {"url": f"https://yandex.com/images/search?cbir_id={cbir_id}&rpt=imageview",
                              "cbir_id": cbir_id,
                              "caveat": "Russian-origin service — counterintel risk",
                              "summary": "Yandex reverse search URL generated",
                              "sent_sha256": ev["sha256"]},
                             evidence_id=evidence_id)
            else:
                self._error("face.yandex", f"HTTP {r.status_code}")
        except Exception as e:
            self._error("face.yandex", str(e))
