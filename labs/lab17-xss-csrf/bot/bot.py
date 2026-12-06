#!/usr/bin/env python3
"""The 'admin' victim: a real headless Chromium that logs in and reviews reported links.
It makes XSS/CSRF actually execute in an authenticated browser (Lab 17)."""
import time, re, urllib.parse
from playwright.sync_api import sync_playwright

WEB = "http://web"
COLL = "http://collector"
ADMIN_USER = "admin"
ADMIN_PASS = "S3cureAdmin!"

def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        ctx = browser.new_context()
        page = ctx.new_page()

        def login():
            page.goto(WEB + "/login", wait_until="domcontentloaded", timeout=20000)
            page.fill("input[name=username]", ADMIN_USER)
            page.fill("input[name=password]", ADMIN_PASS)
            page.click("button[type=submit]")
            page.wait_for_timeout(600)

        login()
        print("[bot] logged in, reviewing reported links...", flush=True)

        while True:
            # 1) pull and visit reported URLs (reflected XSS, DOM XSS, hosted CSRF pages)
            try:
                r = ctx.request.get(WEB + "/admin/queue", timeout=10000)
                if r.status in (401, 403):
                    login()
                    r = ctx.request.get(WEB + "/admin/queue", timeout=10000)
                urls = r.json() if r.ok else []
            except Exception as e:
                urls = []
            for u in urls:
                try:
                    print(f"[bot] visiting {u}", flush=True)
                    page.goto(u, wait_until="networkidle", timeout=20000)
                    page.wait_for_timeout(1800)   # let img/onerror beacons fire
                except Exception as e:
                    print(f"[bot] visit error: {e}", flush=True)

            # 2) always browse the dashboard so stored XSS in comments fires
            try:
                page.goto(WEB + "/dashboard", wait_until="networkidle", timeout=20000)
                page.wait_for_timeout(1200)
            except Exception:
                pass

            # 3) if a CSRF changed the email, relay the proof flag to the collector
            try:
                page.goto(WEB + "/profile", wait_until="domcontentloaded", timeout=20000)
                m = re.search(r"FLAG\{csrf_[0-9a-f]+\}", page.content())
                if m:
                    ctx.request.get(COLL + "/?csrf=" + urllib.parse.quote(m.group(0)), timeout=10000)
            except Exception:
                pass

            time.sleep(3)

if __name__ == "__main__":
    main()
