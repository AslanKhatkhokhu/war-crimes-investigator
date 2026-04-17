"""
Cross-reference against public databases. Lead generators, not identifications.
"""

import re

from tools.base import ToolRunner


class CrossrefTools(ToolRunner):

    def run_informnapalm(self, query: str, lang: str = "en"):
        try:
            import requests
            url = f"https://informnapalm.org/{lang}/?s={requests.utils.quote(query)}"
            r = requests.get(url, timeout=30,
                             headers={"User-Agent": "warcrimes-dashboard/1.0"})
            r.raise_for_status()
            matches = re.findall(
                r'<h2[^>]*class="entry-title"[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>([^<]+)</a>',
                r.text,
            )[:20]
            hits = [{"url": u, "title": t.strip()} for u, t in matches]
            self._result("crossref.informnapalm",
                         {"query": query, "hits": hits, "search_url": url,
                          "summary": f"{len(hits)} InformNapalm hits for '{query}'",
                          "caveat": "Lead generator only — human review required"})
        except Exception as e:
            self._error("crossref.informnapalm", str(e))

    def run_wikidata(self, query: str):
        try:
            import requests
            r = requests.get(
                "https://www.wikidata.org/w/api.php",
                params={"action": "wbsearchentities", "search": query,
                        "language": "en", "format": "json", "limit": 15},
                timeout=15,
            )
            r.raise_for_status()
            hits = [{"id": e["id"], "label": e.get("label", ""),
                     "description": e.get("description", ""),
                     "url": "https://www.wikidata.org/wiki/" + e["id"]}
                    for e in r.json().get("search", [])]
            self._result("crossref.wikidata",
                         {"query": query, "hits": hits,
                          "summary": f"{len(hits)} Wikidata entities for '{query}'"})
        except Exception as e:
            self._error("crossref.wikidata", str(e))
