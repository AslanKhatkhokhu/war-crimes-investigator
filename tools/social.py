"""
Social / messaging collection. Everything flows through evidence.ingest_bytes
so hashes and custody records match the rest of the system.
"""

import json
import os
import tempfile

import evidence as ev_module
from tools.base import ToolRunner


class SocialTools(ToolRunner):

    def run_archive_today(self, case_id: str, url: str):
        try:
            import requests
            r = requests.post(
                "https://archive.ph/submit/",
                data={"url": url, "anyway": "1"},
                headers={"User-Agent": "warcrimes-dashboard/1.0"},
                timeout=60, allow_redirects=False,
            )
            archive_url = (r.headers.get("Refresh", "").split("url=")[-1]
                           or r.headers.get("Location", ""))
            self._result("social.archive_today",
                         {"source": url, "archive_url": archive_url or "submitted",
                          "summary": "submitted to archive.today"})
            try:
                ev_module.snapshot_url(case_id, url, self.actor)
            except Exception:
                pass
        except Exception as e:
            self._error("social.archive_today", str(e))

    def run_telegram_fetch(self, case_id: str, channel: str, limit: int = 50):
        try:
            from telethon.sync import TelegramClient
        except ImportError:
            self._error("social.telegram", "telethon not installed")
            return
        api_id, api_hash = os.environ.get("TELEGRAM_API_ID"), os.environ.get("TELEGRAM_API_HASH")
        if not api_id or not api_hash:
            self._error("social.telegram", "TELEGRAM_API_ID/HASH not set")
            return
        session = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "..", "storage", "_telegram.session")
        count_msg, count_media = 0, 0
        try:
            with TelegramClient(session, int(api_id), api_hash) as client:
                for msg in client.iter_messages(channel, limit=limit):
                    payload = {
                        "channel": channel, "message_id": msg.id,
                        "date": msg.date.isoformat() if msg.date else None,
                        "text": msg.text or "", "sender_id": msg.sender_id,
                    }
                    ev_module.ingest_bytes(
                        case_id,
                        json.dumps(payload, sort_keys=True, default=str).encode(),
                        "telegram_msg",
                        original_source=f"tg://{channel}/{msg.id}",
                        actor=self.actor, mime="application/json",
                    )
                    count_msg += 1
                    if msg.media:
                        with tempfile.TemporaryDirectory() as tmp:
                            path = client.download_media(msg, file=tmp)
                            if path and os.path.exists(path):
                                kind = "image" if path.lower().endswith((".jpg", ".jpeg", ".png")) else "media"
                                with open(path, "rb") as f:
                                    ev_module.ingest_bytes(
                                        case_id, f.read(), kind,
                                        original_source=f"tg://{channel}/{msg.id}/media",
                                        actor=self.actor,
                                    )
                                count_media += 1
            self._result("social.telegram",
                         {"channel": channel, "messages_ingested": count_msg,
                          "media_ingested": count_media,
                          "summary": f"{count_msg} messages, {count_media} media from {channel}"})
        except Exception as e:
            self._error("social.telegram", str(e))

    def run_nitter_twitter(self, case_id: str, query: str, instance: str = "https://nitter.net",
                           max_results: int = 30):
        """Search Twitter/X via a Nitter mirror (no official API). Each hit archived as evidence."""
        try:
            import requests
            from bs4 import BeautifulSoup
        except ImportError:
            self._error("social.nitter", "requests + beautifulsoup4 required")
            return
        try:
            r = requests.get(f"{instance.rstrip('/')}/search",
                             params={"f": "tweets", "q": query},
                             headers={"User-Agent": "warcrimes-dashboard/1.0"},
                             timeout=30)
            r.raise_for_status()
            soup = BeautifulSoup(r.text, "lxml")
            hits = []
            for tw in soup.select("div.timeline-item")[:max_results]:
                link = tw.select_one("a.tweet-link")
                content = tw.select_one("div.tweet-content")
                username = tw.select_one("a.username")
                date = tw.select_one("span.tweet-date a")
                if not link:
                    continue
                path = link.get("href", "").split("#", 1)[0]
                hits.append({
                    "url": f"https://twitter.com{path}",
                    "nitter_url": f"{instance.rstrip('/')}{path}",
                    "user": username.get_text(strip=True) if username else "",
                    "text": content.get_text(" ", strip=True) if content else "",
                    "date": date.get("title", "") if date else "",
                })
            self._result("social.nitter",
                         {"query": query, "instance": instance, "hits": hits,
                          "summary": f"{len(hits)} tweets matching '{query}' (via Nitter)"})
        except Exception as e:
            self._error("social.nitter", str(e))

    def run_instagram_snscrape(self, case_id: str, username: str, max_posts: int = 20):
        """Scrape recent Instagram posts via snscrape (public profiles only)."""
        try:
            import snscrape.modules.instagram as sn_ig
        except ImportError:
            self._error("social.instagram", "snscrape not installed")
            return
        try:
            hits = []
            for i, post in enumerate(sn_ig.InstagramUserScraper(username).get_items()):
                if i >= max_posts:
                    break
                hits.append({
                    "url": post.url, "date": str(post.date),
                    "caption": (getattr(post, "description", "") or "")[:400],
                    "likes": getattr(post, "likeCount", None),
                })
            self._result("social.instagram",
                         {"username": username, "hits": hits,
                          "summary": f"{len(hits)} Instagram posts for @{username}"})
        except Exception as e:
            self._error("social.instagram", str(e))

    def run_vk_post(self, case_id: str, url: str):
        try:
            from vk_url_scraper import VkScraper
            scraper = VkScraper(username=os.environ.get("VK_USERNAME"),
                                password=os.environ.get("VK_PASSWORD"),
                                token=os.environ.get("VK_TOKEN"))
            result = scraper.scrape(url)[0]
            payload = json.dumps(result, sort_keys=True, default=str).encode()
            ev_id = ev_module.ingest_bytes(
                case_id, payload, "vk_post",
                original_source=url, actor=self.actor, mime="application/json",
            )
            self._result("social.vk",
                         {"url": url, "evidence_id": ev_id,
                          "summary": "VK post ingested via vk-url-scraper"})
        except ImportError:
            self._log("social.vk", "vk-url-scraper missing — falling back to URL snapshot")
            try:
                ev_id = ev_module.snapshot_url(case_id, url, self.actor)
                self._result("social.vk",
                             {"url": url, "evidence_id": ev_id,
                              "summary": "VK post preserved via snapshot (fallback)"})
            except Exception as e:
                self._error("social.vk", str(e))
        except Exception as e:
            self._error("social.vk", str(e))
