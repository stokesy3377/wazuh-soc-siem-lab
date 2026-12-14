#!/usr/bin/env python3
"""Playwright screenshot helper for the Wazuh dashboard (1920x1080)."""
import argparse, sys, os, json
from playwright.sync_api import sync_playwright

BASE = "https://127.0.0.1"
STATE = os.path.expanduser("~/soc-lab/.auth.json")

USER_SELECTORS = [
    "#userInput", "input#userInput", "[data-test-subj=user-name]",
    "input[name=username]", "input[type=text]", "input[type=email]",
]
PASS_SELECTORS = [
    "#passwordInput", "input#passwordInput", "[data-test-subj=password]",
    "input[name=password]", "input[type=password]",
]

def first_visible(page, selectors, timeout=2500):
    for sel in selectors:
        try:
            el = page.locator(sel).first
            el.wait_for(state="visible", timeout=timeout)
            return el
        except Exception:
            continue
    return None

def login(page, user, password, shots_dir):
    page.goto(BASE + "/", wait_until="domcontentloaded", timeout=90000)
    page.wait_for_timeout(3000)
    if "/app/" in page.url and "login" not in page.url:
        return
    u = first_visible(page, USER_SELECTORS)
    p = first_visible(page, PASS_SELECTORS)
    if u is None or p is None:
        page.screenshot(path=os.path.join(shots_dir, "debug_login.png"))
        raise SystemExit("Could not locate login fields; see debug_login.png (url=%s)" % page.url)
    u.fill(user)
    p.fill(password)
    try:
        page.keyboard.press("Enter")
    except Exception:
        pass
    page.wait_for_timeout(2000)
    if "login" in page.url:
        btn = first_visible(page, ["[data-test-subj=submit]", "button[type=submit]", "button:has-text('Log in')"], 3000)
        if btn:
            btn.click()
    page.wait_for_function("() => location.pathname.startsWith('/app')", timeout=90000)
    page.wait_for_timeout(4000)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=False)
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--wait-text", default=None)
    ap.add_argument("--wait-selector", default=None)
    ap.add_argument("--settle", type=int, default=9000)
    ap.add_argument("--full", action="store_true")
    a = ap.parse_args()
    shots = os.path.expanduser("~/soc-lab/screenshots")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        ctx = browser.new_context(viewport={"width": 1920, "height": 1080},
                                  ignore_https_errors=True,
                                  device_scale_factor=1,
                                  storage_state=STATE if os.path.exists(STATE) else None)
        page = ctx.new_page()
        page.set_default_timeout(60000)
        login(page, a.user, a.password or "", shots)
        ctx.storage_state(path=STATE)
        page.goto(BASE + a.url, wait_until="domcontentloaded", timeout=90000)
        page.wait_for_timeout(4000)
        if a.wait_text:
            page.get_by_text(a.wait_text, exact=False).first.wait_for(state="visible", timeout=90000)
        if a.wait_selector:
            page.locator(a.wait_selector).first.wait_for(state="visible", timeout=90000)
        page.wait_for_timeout(a.settle)
        page.screenshot(path=a.out, full_page=a.full)
        print("saved", a.out, "url:", page.url, "title:", page.title())
        browser.close()

if __name__ == "__main__":
    main()
