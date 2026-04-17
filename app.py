"""
War Crimes OSINT Dashboard — Flask app.

Routes:
- /                                       case list
- /cases/<case_id>                        case workspace (evidence, persons, custody)
- /cases/<case_id>/persons/<pid>          person profile
- /cases/<case_id>/graph                  connections graph (person ↔ evidence)
- /api/cases                              POST: create case
- /api/cases/<id>/evidence                POST: ingest file or URL
- /api/cases/<id>/verify                  POST: integrity check
- /api/cases/<id>/export                  POST: sealed ZIP
- /api/cases/<id>/persons                 POST: add person
- /api/cases/<id>/persons/<pid>/link      POST: link evidence ↔ person (signal)
- /api/cases/<id>/graph                   GET: JSON graph data
- /api/cases/<id>/tools/<tool>            POST: SSE stream of tool output
- /evidence/<id>/raw                      GET: serve raw bytes (logs view)
- /health
"""

import json
import os
import queue
import threading
import uuid

from flask import (Flask, Response, abort, jsonify, render_template,
                   request, send_file, stream_with_context)

import db
import evidence
from tools.base import ToolRunner
from tools.face import FaceTools
from tools.geo import GeoTools
from tools.social import SocialTools
from tools.crossref import CrossrefTools
from tools.websearch import WebSearchTools
from tools.reverseimage import ReverseImageTools

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024 * 1024

db.init()


def _actor() -> str:
    return request.headers.get("X-Investigator", "unknown")


# ───────────────────────────────────────────────── pages
@app.route("/")
def index():
    return render_template("index.html", cases=db.list_cases())


@app.route("/cases/<case_id>")
def case_view(case_id):
    case = db.get_case(case_id)
    if not case:
        abort(404)
    return render_template(
        "case.html",
        case=case,
        evidence=db.list_evidence(case_id),
        custody=db.list_custody(case_id),
        persons=db.list_persons(case_id),
    )


@app.route("/cases/<case_id>/persons/<person_id>")
def person_view(case_id, person_id):
    case = db.get_case(case_id)
    if not case:
        abort(404)
    persons = {p["id"]: p for p in db.list_persons(case_id)}
    person = persons.get(person_id)
    if not person:
        abort(404)
    signals = db.list_signals_for_person(person_id)
    evidence_by_id = {e["id"]: e for e in db.list_evidence(case_id)}
    for s in signals:
        s["evidence"] = evidence_by_id.get(s["evidence_id"])
    return render_template("person.html", case=case, person=person, signals=signals)


@app.route("/cases/<case_id>/graph")
def graph_view(case_id):
    case = db.get_case(case_id)
    if not case:
        abort(404)
    return render_template("graph.html", case=case)


# ───────────────────────────────────────────────── case CRUD
@app.route("/api/cases", methods=["POST"])
def create_case():
    data = request.get_json(silent=True) or request.form
    file_no = (data.get("case_ref") or "").strip()
    title = (data.get("title") or "").strip()
    if not file_no or not title:
        return jsonify({"error": "case_ref and title are required"}), 400
    return jsonify({"id": db.create_case(file_no, title, _actor())}), 201


# ───────────────────────────────────────────────── evidence
@app.route("/api/cases/<case_id>/evidence", methods=["POST"])
def ingest_evidence(case_id):
    if not db.get_case(case_id):
        abort(404)
    kind = request.form.get("kind", "document")

    if "file" in request.files:
        f = request.files["file"]
        ev_id = evidence.ingest_bytes(
            case_id, f.read(), kind,
            original_source=f.filename or "upload",
            actor=_actor(), mime=f.mimetype or "",
        )
        return jsonify({"evidence_id": ev_id}), 201

    url = request.form.get("url") or (request.get_json(silent=True) or {}).get("url")
    if url:
        try:
            return jsonify({"evidence_id": evidence.snapshot_url(case_id, url, _actor())}), 201
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    return jsonify({"error": "provide file or url"}), 400


@app.route("/api/cases/<case_id>/verify", methods=["POST"])
def verify_case(case_id):
    if not db.get_case(case_id):
        abort(404)
    report = evidence.verify_case(case_id)
    db.append_custody(
        case_id, None, _actor(), "verify",
        note=f"integrity check ok={report['ok']}",
        payload={"evidence_ok": sum(1 for e in report["evidence"] if e.get("ok")),
                 "custody_ok": report["custody"]["ok"]},
    )
    return jsonify(report)


@app.route("/api/cases/<case_id>/export", methods=["POST"])
def export_case(case_id):
    if not db.get_case(case_id):
        abort(404)
    fpr = os.environ.get("WARCRIMES_SIGNING_KEY_FPR") or None
    return send_file(evidence.export_case(case_id, _actor(), signing_key_fpr=fpr),
                     as_attachment=True)


@app.route("/evidence/<evidence_id>/raw")
def raw_evidence(evidence_id):
    ev = db.get_evidence(evidence_id)
    if not ev or not os.path.exists(ev["stored_path"]):
        abort(404)
    db.append_custody(ev["case_id"], evidence_id, _actor(), "view_raw",
                      note="raw bytes served")
    return send_file(ev["stored_path"],
                     mimetype=ev.get("mime") or "application/octet-stream")


# ───────────────────────────────────────────────── persons & signals
@app.route("/api/cases/<case_id>/persons", methods=["POST"])
def add_person(case_id):
    if not db.get_case(case_id):
        abort(404)
    data = request.get_json(silent=True) or request.form
    name = (data.get("display_name") or "").strip()
    if not name:
        return jsonify({"error": "display_name required"}), 400
    aliases = data.get("aliases") or []
    if isinstance(aliases, str):
        aliases = [a.strip() for a in aliases.split(",") if a.strip()]
    pid = db.create_person(case_id, name, aliases, data.get("notes", ""))
    db.append_custody(case_id, None, _actor(), "person_added",
                      note=name, payload={"person_id": pid, "aliases": aliases})
    return jsonify({"id": pid}), 201


@app.route("/api/cases/<case_id>/persons/<person_id>/link", methods=["POST"])
def link_person_evidence(case_id, person_id):
    if not db.get_case(case_id):
        abort(404)
    data = request.get_json(silent=True) or request.form
    ev_id = data.get("evidence_id")
    signal_type = data.get("signal_type", "manual")
    confidence = float(data.get("confidence") or 0)
    note = data.get("note", "")
    if not ev_id or not db.get_evidence(ev_id):
        return jsonify({"error": "evidence_id required and must exist"}), 400
    sid = db.add_signal(person_id, ev_id, signal_type, confidence,
                        {"note": note, "actor": _actor()})
    db.append_custody(case_id, ev_id, _actor(), "link_signal",
                      note=f"{signal_type} -> person {person_id}",
                      payload={"signal_id": sid, "person_id": person_id,
                               "confidence": confidence})
    return jsonify({"signal_id": sid}), 201


# ───────────────────────────────────────────────── graph
@app.route("/api/cases/<case_id>/graph")
def graph_data(case_id):
    if not db.get_case(case_id):
        abort(404)
    persons = db.list_persons(case_id)
    ev_list = db.list_evidence(case_id)

    nodes = []
    for p in persons:
        nodes.append({"id": f"p:{p['id']}", "label": p["display_name"],
                      "group": "person", "url": f"/cases/{case_id}/persons/{p['id']}"})
    for e in ev_list:
        nodes.append({
            "id": f"e:{e['id']}",
            "label": f"{e['kind']}\n{e['sha256'][:8]}",
            "title": e["original_source"],
            "group": "evidence",
            "url": f"/evidence/{e['id']}/raw",
        })

    edges = []
    # person ↔ evidence (signal)
    for p in persons:
        for s in db.list_signals_for_person(p["id"]):
            edges.append({
                "from": f"p:{p['id']}", "to": f"e:{s['evidence_id']}",
                "label": s["signal_type"],
                "value": max(1, int(s["confidence"] * 5)),
            })
    # evidence ↔ evidence (parent-child, e.g. video → keyframes)
    for e in ev_list:
        if e.get("parent_id"):
            edges.append({"from": f"e:{e['parent_id']}", "to": f"e:{e['id']}",
                          "label": "derived", "dashes": True})
    # person ↔ person (co-occurrence on same evidence)
    ev_to_persons: dict[str, set] = {}
    for p in persons:
        for s in db.list_signals_for_person(p["id"]):
            ev_to_persons.setdefault(s["evidence_id"], set()).add(p["id"])
    seen = set()
    for pids in ev_to_persons.values():
        pids = list(pids)
        for i in range(len(pids)):
            for j in range(i + 1, len(pids)):
                key = tuple(sorted([pids[i], pids[j]]))
                if key in seen:
                    continue
                seen.add(key)
                edges.append({"from": f"p:{key[0]}", "to": f"p:{key[1]}",
                              "label": "co-appears", "color": {"color": "#e84057"}})
    return jsonify({"nodes": nodes, "edges": edges})


# ───────────────────────────────────────────────── tools (SSE)
def _runner_for(tool: str, scan_id: str, q: queue.Queue, case_id: str, actor: str):
    mapping = {
        "face": FaceTools, "geo": GeoTools,
        "social": SocialTools, "crossref": CrossrefTools,
        "websearch": WebSearchTools, "reverseimage": ReverseImageTools,
    }
    family = tool.split(".", 1)[0]
    cls = mapping.get(family, ToolRunner)
    return cls(scan_id, q, case_id=case_id, actor=actor)


def _dispatch(runner, tool: str, args: dict):
    method_map = {
        "face.detect": lambda: runner.run_detect_and_embed(args["evidence_id"]),
        "face.cluster": lambda: runner.run_cluster_case(args["case_id"],
                                                       float(args.get("threshold", 0.40))),
        "face.facecheck": lambda: runner.run_facecheck(args["evidence_id"]),
        "face.yandex": lambda: runner.run_yandex_reverse(args["evidence_id"]),
        "geo.exif": lambda: runner.run_exif(args["evidence_id"]),
        "geo.keyframes": lambda: runner.run_video_keyframes(
            args["evidence_id"], float(args.get("fps", 1.0))),
        "geo.suncalc": lambda: runner.run_suncalc(
            args["evidence_id"], float(args["lat"]), float(args["lon"]), args["when"]),
        "geo.mapillary": lambda: runner.run_mapillary_nearby(
            float(args["lat"]), float(args["lon"]), int(args.get("radius_m", 50))),
        "social.archive_today": lambda: runner.run_archive_today(args["case_id"], args["url"]),
        "social.telegram": lambda: runner.run_telegram_fetch(
            args["case_id"], args["channel"], int(args.get("limit", 50))),
        "social.vk": lambda: runner.run_vk_post(args["case_id"], args["url"]),
        "crossref.informnapalm": lambda: runner.run_informnapalm(args["query"]),
        "crossref.wikidata": lambda: runner.run_wikidata(args["query"]),
        "websearch.duckduckgo": lambda: runner.run_duckduckgo(
            args["query"], max_results=int(args.get("max_results", 30))),
        "websearch.google": lambda: runner.run_google(
            args["query"], max_results=int(args.get("max_results", 30))),
        "websearch.bing": lambda: runner.run_bing(
            args["query"], max_results=int(args.get("max_results", 30))),
        "reverseimage.google_lens": lambda: runner.run_google_lens(args["evidence_id"]),
        "reverseimage.bing": lambda: runner.run_bing_visual(args["evidence_id"]),
        "reverseimage.tineye": lambda: runner.run_tineye(args["evidence_id"]),
        "social.nitter": lambda: runner.run_nitter_twitter(
            args["case_id"], args["query"],
            instance=args.get("instance", "https://nitter.net"),
            max_results=int(args.get("max_results", 30))),
        "social.instagram": lambda: runner.run_instagram_snscrape(
            args["case_id"], args["username"],
            max_posts=int(args.get("max_posts", 20))),
    }
    fn = method_map.get(tool)
    if not fn:
        runner._error(tool, f"unknown tool: {tool}")
        return
    try:
        fn()
    except KeyError as e:
        runner._error(tool, f"missing argument: {e}")
    except Exception as e:
        runner._error(tool, str(e))


@app.route("/api/cases/<case_id>/tools/<path:tool>", methods=["POST"])
def run_tool(case_id, tool):
    if not db.get_case(case_id):
        abort(404)
    args = request.get_json(silent=True) or dict(request.form)
    args["case_id"] = case_id
    actor = _actor()
    scan_id = str(uuid.uuid4())
    q: queue.Queue = queue.Queue()

    def worker():
        runner = _runner_for(tool, scan_id, q, case_id, actor)
        _dispatch(runner, tool, args)
        q.put({"type": "done", "scan_id": scan_id})

    threading.Thread(target=worker, daemon=True).start()

    @stream_with_context
    def stream():
        while True:
            ev = q.get()
            yield f"data: {json.dumps(ev)}\n\n"
            if ev.get("type") == "done":
                return

    return Response(stream(), mimetype="text/event-stream")


@app.route("/health")
def health():
    return jsonify({"status": "ok", "module": "warcrimes_dashboard"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5100, debug=False)
