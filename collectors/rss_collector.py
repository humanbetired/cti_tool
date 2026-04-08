import feedparser
import sqlite3
import os
import sys
from datetime import datetime
import ssl
import urllib.request

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from database import get_connection

RSS_FEEDS = {
    "The Hacker News":  "https://feeds.feedburner.com/TheHackersNews",
    "CISA Alerts":      "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "Dark Reading":     "https://www.darkreading.com/rss.xml",
    "Krebs on Security":"https://krebsonsecurity.com/feed/",
    "Bleeping Computer":"https://www.bleepingcomputer.com/feed/",
}

def init_rss_table():
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rss_feed (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            source      TEXT NOT NULL,
            title       TEXT NOT NULL,
            link        TEXT NOT NULL UNIQUE,
            summary     TEXT,
            published   TEXT,
            collected_at TEXT
        )
    """)
    conn.commit()
    conn.close()


def collect():
    init_rss_table()
    conn = get_connection()
    total = 0

    for source, url in RSS_FEEDS.items():
        print(f"[RSS] Fetching {source}...")
        try:
            if source == "NCSC-NL":
                ssl_context = ssl.create_default_context()
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
                request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                response = urllib.request.urlopen(request, context=ssl_context)
                feed = feedparser.parse(response.read())
            else:
                feed = feedparser.parse(url)

            for entry in feed.entries[:20]:
                title     = entry.get("title", "")
                link      = entry.get("link", "")
                summary   = entry.get("summary", "")[:500]
                published = entry.get("published", "")

                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO rss_feed
                        (source, title, link, summary, published, collected_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (source, title, link, summary, published,
                          datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
                    total += 1
                except Exception:
                    pass

            conn.commit()
            print(f"[RSS] {source} — done")

        except Exception as e:
            print(f"[RSS] Error fetching {source}: {e}")

    conn.close()
    print(f"[RSS] Total articles collected: {total}")

if __name__ == "__main__":
    collect()