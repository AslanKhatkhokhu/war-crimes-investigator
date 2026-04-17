"""
Public web search: DuckDuckGo (free), Google (SerpAPI), Bing (web search API).
Every result is returned as a list of {title, url, snippet} dicts.
Operator chooses which URLs to archive via social.archive_today or ingest.
"""

import os
import re
import urllib.parse

from tools.base import ToolRunner


class WebSearchTools(ToolRunner):

    def run_duckduckgo(self, query: str, region: str = "wt-wt", max_results: int = 30):
        """Free DuckDuckGo HTML endpoint. No API key required."""
        try:
            import requests
            from bs4 import BeautifulSoup
            r = requests.post(
                "https://html.duckduckgo.com/html/",
                data={"q": query, "kl": region},
                headers={"User-Agent": "Mozilla/5.0 warcrimes-dashboard"},
                timeout=30,
            )
            r.raise_for_status()
            soup = BeautifulSoup(r.text, "lxml")
            hits = []
            for res in soup.select("div.result")[:max_results]:
                a = res.select_one("a.result__a")
                snippet = res.select_one(".result__snippet")
                if not a:
                    continue
                href = a.get("href", "")
                # DDG wraps real URLs in /l/?uddg=...
                m = re.search(r"uddg=([^&]+)", href)
                if m:
                    href = urllib.parse.unquote(m.group(1))
                hits.append({
                    "title": a.get_text(strip=True),
                    "url": href,
                    "snippet": snippet.get_text(strip=True) if snippet else "",
                })
            self._result("websearch.duckduckgo",
                         {"query": query, "hits": hits,
                          "summary": f"{len(hits)} DuckDuckGo hits for '{query}'"})
        except Exception as e:
            self._error("websearch.duckduckgo", str(e))

    def run_google(self, query: str, max_results: int = 30):
        """Google via SerpAPI. Falls back to DuckDuckGo if no key."""
        key = os.environ.get("SERPAPI_KEY")
        if not key:
            self._log("websearch.google", "SERPAPI_KEY not set — falling back to DuckDuckGo")
            return self.run_duckduckgo(query, max_results=max_results)
        try:
            import requests
            r = requests.get(
                "https://serpapi.com/search",
                params={"q": query, "engine": "google", "api_key": key,
                        "num": max_results},
                timeout=30,
            )
            r.raise_for_status()
            data = r.json()
            hits = [{"title": x.get("title", ""), "url": x.get("link", ""),
                     "snippet": x.get("snippet", "")}
                    for x in data.get("organic_results", [])[:max_results]]
            self._result("websearch.google",
                         {"query": query, "hits": hits,
                          "summary": f"{len(hits)} Google hits via SerpAPI"})
        except Exception as e:
            self._error("websearch.google", str(e))

    def run_bing(self, query: str, max_results: int = 30):
        """Bing Web Search via API key."""
        key = os.environ.get("BING_SEARCH_KEY")
        if not key:
            self._error("websearch.bing", "BING_SEARCH_KEY not set")
            return
        try:
            import requests
            r = requests.get(
                "https://api.bing.microsoft.com/v7.0/search",
                params={"q": query, "count": max_results, "responseFilter": "Webpages"},
                headers={"Ocp-Apim-Subscription-Key": key},
                timeout=30,
            )
            r.raise_for_status()
            pages = r.json().get("webPages", {}).get("value", [])
            hits = [{"title": p["name"], "url": p["url"], "snippet": p.get("snippet", "")}
                    for p in pages]
            self._result("websearch.bing",
                         {"query": query, "hits": hits,
                          "summary": f"{len(hits)} Bing hits for '{query}'"})
        except Exception as e:
            self._error("websearch.bing", str(e))
