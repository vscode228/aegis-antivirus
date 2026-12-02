"""Tests for the URL and phishing shield."""

from __future__ import annotations

import unittest

from aegis.web import (
    UrlVerdict,
    _online_hits,
    check_url,
    evaluate_url,
    normalize_url,
)


class UrlScoringTests(unittest.TestCase):
    def test_clean_url(self) -> None:
        verdict = evaluate_url("https://example.com/articles/security")
        self.assertIn(verdict.verdict, ("clean", "suspicious"))
        self.assertNotIn(
            "WEB-BAD-TLD", [hit.rule_id for hit in verdict.hits]
        )

    def test_normalize_bare_domain(self) -> None:
        self.assertEqual(normalize_url("example.com"), "http://example.com")
        self.assertEqual(normalize_url(""), "")

    def test_javascript_scheme_is_malicious(self) -> None:
        verdict = evaluate_url("javascript:alert(document.cookie)")
        self.assertEqual(verdict.verdict, "malicious")
        self.assertIn("WEB-DANGEROUS-SCHEME", [h.rule_id for h in verdict.hits])

    def test_ip_host(self) -> None:
        verdict = evaluate_url("http://185.220.101.5/login")
        self.assertIn("WEB-IP-HOST", [hit.rule_id for hit in verdict.hits])

    def test_punycode(self) -> None:
        verdict = evaluate_url("https://xn--80ak6aa92e.com/login")
        self.assertIn("WEB-PUNYCODE", [hit.rule_id for hit in verdict.hits])

    def test_suspicious_tld_and_keywords(self) -> None:
        verdict = evaluate_url("http://secure-login-verify.top/account")
        self.assertIn("WEB-BAD-TLD", [hit.rule_id for hit in verdict.hits])
        self.assertIn("WEB-PHISH-KEYWORDS", [hit.rule_id for hit in verdict.hits])
        self.assertTrue(verdict.suspicious)

    def test_shortener(self) -> None:
        verdict = evaluate_url("https://bit.ly/abc123")
        self.assertIn("WEB-SHORTENER", [hit.rule_id for hit in verdict.hits])

    def test_brand_impersonation(self) -> None:
        verdict = evaluate_url("http://paypal.com.secure-login.xyz/verify")
        rules = [hit.rule_id for hit in verdict.hits]
        self.assertIn("WEB-BRAND-IMPERSONATION", rules)
        self.assertEqual(verdict.verdict, "malicious")

    def test_homoglyph_brand(self) -> None:
        verdict = evaluate_url("http://micros0ft-support.top/account")
        self.assertIn("WEB-BRAND-HOMOGLYPH", [hit.rule_id for hit in verdict.hits])

    def test_executable_download(self) -> None:
        verdict = evaluate_url("https://example.com/files/invoice.pdf.exe")
        rules = [hit.rule_id for hit in verdict.hits]
        self.assertIn("WEB-RISKY-DOWNLOAD", rules)
        self.assertIn("WEB-DOUBLE-EXT", rules)

    def test_userinfo(self) -> None:
        verdict = evaluate_url("https://paypal.com@evil.example/login")
        self.assertIn("WEB-USERINFO", [hit.rule_id for hit in verdict.hits])
        self.assertEqual(verdict.host, "evil.example")

    def test_empty_url_error(self) -> None:
        verdict = check_url("   ")
        self.assertEqual(verdict.verdict, "error")

    def test_json_strips_page_text(self) -> None:
        verdict = UrlVerdict(url="https://example.com")
        verdict.info = {"title": "Example", "_text": "secret body"}
        data = verdict.to_dict()
        self.assertNotIn("_text", data["info"])

    def test_online_binary_content(self) -> None:
        import urllib.parse

        parsed = urllib.parse.urlsplit("https://example.com/file")
        hits = _online_hits(
            parsed,
            {
                "final_url": "https://example.com/file",
                "content_type": "application/octet-stream",
                "title": "",
                "password_inputs": 0,
                "_text": "",
                "error": "",
            },
        )
        self.assertIn("WEB-BINARY-CONTENT", [hit.rule_id for hit in hits])

    def test_online_redirect_to_ip(self) -> None:
        import urllib.parse

        parsed = urllib.parse.urlsplit("https://example.com/go")
        hits = _online_hits(
            parsed,
            {
                "final_url": "http://10.0.0.5/payload",
                "content_type": "text/html",
                "title": "",
                "password_inputs": 0,
                "_text": "",
                "error": "",
            },
        )
        rules = [hit.rule_id for hit in hits]
        self.assertIn("WEB-REDIRECT", rules)
        self.assertIn("WEB-REDIRECT-IP", rules)


if __name__ == "__main__":
    unittest.main()
