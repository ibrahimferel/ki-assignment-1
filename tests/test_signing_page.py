"""The /signing page (Assignment 3, Member 4): the HTML shell for signing.js.

The page itself carries no data; the JSON API is tested in
``test_signing_routes.py``. These tests check what the browser code relies
on: login is required, the CSRF token and API addresses are on the page, and
the page follows the content security policy.
"""

import re
from pathlib import Path

import pytest

from sharing_fixtures import TOKEN_PATTERN

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


def signed_in_page(web, user, login_as, path="/signing"):
    client = web.test_client()
    login_as(client, user)
    response = client.get(path)
    assert response.status_code == 200
    return response.get_data(as_text=True)


def test_signing_page_requires_login(web):
    response = web.test_client().get("/signing")
    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]


def test_signing_page_has_what_signing_js_needs(web_trio, web, login_as):
    html = signed_in_page(web, web_trio.a, login_as)
    assert TOKEN_PATTERN.search(html)
    assert 'data-documents-url="/signing/documents"' in html
    assert 'data-verify-url="/signing/verify"' in html
    assert 'data-storage-url="/storage/"' in html
    assert f'data-username="{web_trio.a.username}"' in html
    assert "/static/js/signing.js" in html
    assert "/static/css/signing.css" in html
    assert re.search(r'<input id="sign-password" type="password"', html)


def test_signing_page_splits_signing_and_verifying(web_trio, web, login_as):
    html = signed_in_page(web, web_trio.a, login_as)
    assert 'role="tablist"' in html
    assert 'aria-controls="panel-sign"' in html
    assert 'aria-controls="panel-verify"' in html
    # The drop zone is a label for the real file input, so clicking it and
    # keyboard use keep working without JavaScript tricks.
    assert re.search(r'<label class="dropzone" id="dropzone" for="verify-file">', html)
    assert re.search(r'<input id="verify-file"[^>]*type="file"', html)


def test_signing_page_has_no_inline_script_or_style(web_trio, web, login_as):
    html = signed_in_page(web, web_trio.a, login_as)
    for attributes, body in re.findall(
            r"<script\b([^>]*)>(.*?)</script>", html, re.S):
        assert "src=" in attributes
        assert not body.strip()
    assert not re.search(r"\sstyle=", html)
    assert not re.search(r"\son[a-z]+=", html)


def test_vault_page_links_to_signing(web_trio, web, login_as):
    html = signed_in_page(web, web_trio.a, login_as, "/")
    assert 'href="/signing"' in html


def test_every_signed_in_page_has_the_same_navigation(web_trio, web, login_as):
    links = ['href="/"', 'href="/sharing"', 'href="/signing"']
    for path in ("/", "/sharing", "/signing"):
        html = signed_in_page(web, web_trio.a, login_as, path)
        nav = re.search(r'<nav aria-label="Main">(.*?)</nav>', html, re.S).group(1)
        for link in links:
            assert link in nav, (path, link)
        assert f'href="{path}" aria-current="page"' in nav
        assert nav.count('aria-current') == 1


def test_every_signed_in_page_loads_the_motion_layer(web_trio, web, login_as):
    for path in ("/", "/sharing", "/signing"):
        html = signed_in_page(web, web_trio.a, login_as, path)
        assert "/static/css/motion.css" in html, path
        assert "/static/js/motion.js" in html, path


def test_every_signed_in_page_has_the_theme_switch(web_trio, web, login_as):
    for path in ("/", "/sharing", "/signing"):
        html = signed_in_page(web, web_trio.a, login_as, path)
        # theme.js must run before the first paint, so it is not deferred
        # and comes before the stylesheets.
        script = re.search(r'<script src="/static/js/theme\.js"([^>]*)>', html)
        assert script and "defer" not in script.group(1), path
        assert html.index("/static/js/theme.js") < html.index("/static/css/storage.css"), path
        assert "/static/css/theme.css" in html, path
        assert 'id="theme-toggle"' in html, path


@pytest.mark.parametrize("path", ["/", "/auth/login", "/auth/register"])
def test_public_pages_have_the_theme_switch(web, path):
    html = web.test_client().get(path).get_data(as_text=True)
    script = re.search(r'<script src="/static/js/theme\.js"([^>]*)>', html)
    assert script and "defer" not in script.group(1), path
    assert "/static/css/theme.css" in html, path
    assert 'id="theme-toggle"' in html, path


# Colours that stay the same in both themes: the dark overlays on the medical
# photos, the inset light on teal buttons, the green "online" dot and the
# fixed teal promo card on the landing page.
FIXED_COLOURS = {
    "#ffffff55", "#08151530", "#071211dd", "#071515aa", "#b3fff477", "#0f766e22",
    "#122b29", "#174644", "#102322", "#101918", "#080c0d", "#142d2b", "#153533",
    "#4ade80", "#4ade8099",
}


def test_page_styles_take_every_colour_from_the_theme():
    # Hard-coded colours would not change in light mode.
    hex_colour = re.compile(r"#[0-9a-fA-F]{3,8}(?![0-9a-zA-Z_-])")
    for name in ("storage.css", "storage-refinements.css", "sharing.css",
                 "signing.css", "motion.css", "register.css", "landing.css",
                 "credits.css"):
        css = (STATIC / "css" / name).read_text(encoding="utf-8")
        leftovers = set()
        for selector, body in re.findall(r"([^{}]*)(\{[^{}]*\})", css):
            if ".option-accent" in selector:
                continue  # the teal promo card is the same in both themes
            leftovers |= set(hex_colour.findall(body))
        assert not leftovers - FIXED_COLOURS, (name, leftovers - FIXED_COLOURS)


def test_motion_css_respects_reduced_motion():
    css = (STATIC / "css" / "motion.css").read_text(encoding="utf-8")
    assert "@media (prefers-reduced-motion: reduce)" in css


@pytest.mark.parametrize("script", ["signing.js", "motion.js"])
def test_page_scripts_build_no_html_and_store_nothing(script):
    source = (STATIC / "js" / script).read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML",
                      "localStorage", "sessionStorage", "document.cookie",
                      "eval(", "setAttribute('style'"):
        assert forbidden not in source
