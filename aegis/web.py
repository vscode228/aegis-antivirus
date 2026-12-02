"""Offline URL and phishing shield.

The analyser is deterministic and works without network access: it combines
lexical signals (punycode, raw IPs, suspicious TLDs, shorteners, brand names in
the wrong domain) with optional live page inspection. Nothing is ever executed;
the online mode only fetches headers and a bounded HTML prefix.

Scores use the same bands as file scans: ``malicious`` >= 70, ``suspicious``
>= 40, everything else is ``clean``.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf",
    "work", "support", "rest", "cam", "sbs", "icu", "buzz", "monster", "quest",
}
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "clck.ru",
    "vk.cc", "u.to", "qps.ru",
}
DYNAMIC_DNS = {
    "duckdns.org", "no-ip.org", "no-ip.com", "hopto.org", "ddns.net",
    "zapto.org", "sytes.net", "dyndns.org", "servebeer.com", "myftp.org",
}
RISKY_SUFFIXES = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".msi", ".msp", ".iso", ".img", ".lnk",
    ".apk", ".jar", ".docm", ".xlsm", ".pptm", ".reg", ".cpl", ".dll",
}
OFFICIAL = {
    "paypal": ("paypal.com", "paypal.me", "paypalobjects.com"),
    "microsoft": (
        "microsoft.com",
        "microsoftonline.com",
        "live.com",
        "office.com",
        "office365.com",
        "windows.com",
        "windowsupdate.com",
        "msn.com",
        "bing.com",
        "azure.com",
        "xbox.com",
    ),
    "apple": ("apple.com", "icloud.com", "itunes.com"),
    "google": ("google.com", "google.ru", "gmail.com", "youtube.com", "googleapis.com"),
    "amazon": ("amazon.com", "amazon.ru", "amazon.co.uk", "amazonaws.com", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "messenger.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "wa.me"),
    "telegram": ("telegram.org", "t.me", "telegram.me"),
    "steam": ("steampowered.com", "steamcommunity.com", "steamstatic.com"),
    "discord": ("discord.com", "discord.gg", "discordapp.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "sberbank": ("sberbank.ru", "sberbank.com", "sber.ru"),
    "vtb": ("vtb.ru", "vtb.com"),
    "alfabank": ("alfabank.ru", "alfabank.com"),
    "gosuslugi": ("gosuslugi.ru", "esia.gosuslugi.ru"),
    "tinkoff": ("tinkoff.ru", "tbank.ru"),
    "yandex": ("yandex.ru", "yandex.com", "ya.ru"),
    "vk": ("vk.com", "vk.ru", "userapi.com"),
    "mail": ("mail.ru", "list.ru", "bk.ru", "inbox.ru"),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
}
CREDENTIAL_WORDS = {
    "login", "signin", "sign-in", "verify", "verification", "account", "secure",
    "security", "update", "password", "wallet", "seed", "recovery", "unlock",
    "confirm", "authorize", "billing", "payment", "invoice", "refund", "claim",
}
LURE_WORDS = {
    "bonus", "prize", "gift", "free", "winner", "crypto", "airdrop", "giveaway",
    "limited", "urgent", "suspended", "blocked", "expired", "lottery", "casino",
}
_IP_LIKE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HYPHEN_RUN = re.compile(r"-{2,}")
_TITLE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
_PASSWORD_INPUT = re.compile(r"(?is)<input[^>]+type\s*=\s*[\"']?password")
_FORM = re.compile(r"(?is)<form\b")
_META_REFRESH = re.compile(
    r"(?is)<meta[^>]+http-equiv\s*=\s*[\"']?refresh[^>]+content\s*=\s*"
    r"[\"']?\s*\d+\s*;\s*url=([^\"'>\s]+)"
)
_OBFUSCATED_JS = re.compile(
    r"(?i)(?:eval\s*\(|atob\s*\(|unescape\s*\(|fromcharcode|activexobject|"
    r"wscript\.shell|powershell|mshta)"
)


@dataclass(frozen=True)
class UrlHit:
    rule_id: str
    name: str
    severity: str
    score: int
    description: str = ""
    evidence: str = ""
    technique: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "score": self.score,
            "description": self.description,
            "evidence": self.evidence[:200],
            "technique": self.technique,
        }


@dataclass
class UrlVerdict:
    url: str
    normalized: str = ""
    host: str = ""
    score: int = 0
    verdict: str = "clean"
    hits: list[UrlHit] = field(default_factory=list)
    info: dict[str, Any] | None = None
    error: str = ""

    @property
    def malicious(self) -> bool:
        return self.verdict == "malicious"

    @property
    def suspicious(self) -> bool:
        return self.verdict in ("malicious", "suspicious")

    def to_dict(self) -> dict[str, Any]:
        info = None
        if self.info is not None:
            info = {key: value for key, value in self.info.items() if not key.startswith("_")}
        return {
            "url": self.url,
            "normalized": self.normalized,
            "host": self.host,
            "score": self.score,
            "verdict": self.verdict,
            "hits": [hit.to_dict() for hit in self.hits],
            "info": info,
            "error": self.error,
        }


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.forms = 0
        self.password_inputs = 0
        self.scripts = 0
        self.iframes = 0
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        values = {key.lower(): (value or "") for key, value in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self.forms += 1
        elif tag == "input" and values.get("type", "").lower() == "password":
            self.password_inputs += 1
        elif tag == "script":
            self.scripts += 1
        elif tag == "iframe":
            self.iframes += 1
        elif tag == "a" and values.get("href"):
            self.links.append(values["href"])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def _hit(
    rule_id: str,
    name: str,
    severity: str,
    score: int,
    description: str,
    evidence: str,
    technique: str = "",
) -> UrlHit:
    return UrlHit(rule_id, name, severity, score, description, evidence, technique)


def _combine(scores: list[int]) -> int:
    values = sorted((score for score in scores if score > 0), reverse=True)
    if not values:
        return 0
    head = values[0]
    strong = [score for score in values[1:] if score >= 15]
    weak = [score for score in values[1:] if score < 15]
    bonus = sum(strong) * 0.3 + min(10.0, sum(weak) * 0.2)
    return min(100, int(round(head + min(30.0, bonus))))


def normalize_url(url: str) -> str:
    text = (url or "").strip()
    if not text:
        return ""
    if "://" not in text and not text.lower().startswith(("javascript:", "data:", "file:")):
        text = "http://" + text
    return text


def _official(host: str, brand: str) -> bool:
    return any(
        host == domain or host.endswith("." + domain)
        for domain in OFFICIAL.get(brand, ())
    )


def _host_from_parsed(parsed: urllib.parse.SplitResult) -> str:
    return (parsed.hostname or "").strip().lower().rstrip(".")


def evaluate_url(url: str, *, online: bool = False, timeout: float = 8.0) -> UrlVerdict:
    """Score a URL, optionally enriching it with a live fetch."""
    raw = (url or "").strip()
    normalized = normalize_url(raw)
    if not normalized:
        return UrlVerdict(url=raw, verdict="error", error="Пустой URL")
    parsed = urllib.parse.urlsplit(normalized)
    host = _host_from_parsed(parsed)
    scheme = (parsed.scheme or "").lower()
    verdict = UrlVerdict(url=raw, normalized=normalized, host=host)
    hits: list[UrlHit] = []

    if scheme in {"javascript", "data", "vbscript", "file"}:
        hits.append(
            _hit(
                "WEB-DANGEROUS-SCHEME",
                f"Опасная схема {scheme}:",
                "critical",
                80,
                "Ссылка не является обычным HTTP/HTTPS-адресом.",
                normalized[:180],
                "T1204.001",
            )
        )
    elif scheme not in {"http", "https"}:
        hits.append(
            _hit(
                "WEB-UNKNOWN-SCHEME",
                "Неизвестная схема URL",
                "medium",
                20,
                "Схема не относится к веб-страницам.",
                scheme or "(нет)",
                "",
            )
        )

    if parsed.username or parsed.password:
        hits.append(
            _hit(
                "WEB-USERINFO",
                "Учётные данные в URL",
                "high",
                40,
                "Адрес маскирует настоящий домен логином или паролем.",
                parsed.netloc[:180],
                "T1566.002",
            )
        )

    if not host:
        if scheme in {"http", "https"}:
            hits.append(
                _hit(
                    "WEB-NO-HOST",
                    "URL без домена",
                    "medium",
                    20,
                    "Не удалось выделить имя хоста.",
                    normalized[:180],
                    "",
                )
            )
    else:
        hits.extend(_host_hits(host, parsed, scheme))

    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()
    full = f"{path}?{query}" if query else path
    tld = host.rsplit(".", 1)[-1] if host else ""
    keyword_text = full
    if tld in SUSPICIOUS_TLDS or any(brand in host for brand in OFFICIAL):
        keyword_text = f"{host}{full}"
    keywords = CREDENTIAL_WORDS | LURE_WORDS
    found = sorted({word for word in keywords if word in keyword_text})
    risky = next((suffix for suffix in RISKY_SUFFIXES if full.endswith(suffix)), "")
    if risky:
        hits.append(
            _hit(
                "WEB-RISKY-DOWNLOAD",
                "Ссылка на исполняемый файл",
                "high",
                38,
                "URL ведёт на файл, который может запустить код.",
                f"{host}{parsed.path}"[:180],
                "T1204.002",
            )
        )
    if re.search(r"\.[a-z0-9]{2,5}\.(?:exe|scr|js|vbs|bat|cmd|ps1)$", full):
        hits.append(
            _hit(
                "WEB-DOUBLE-EXT",
                "Двойное расширение в URL",
                "high",
                40,
                "Файл маскируется под документ, но запускается как программа.",
                parsed.path[:180],
                "T1036.007",
            )
        )

    if len(found) >= 2:
        severity = "high" if len(found) >= 3 else "medium"
        score = 35 if len(found) >= 3 else 22
        hits.append(
            _hit(
                "WEB-PHISH-KEYWORDS",
                "Фишинговые слова в URL",
                severity,
                score,
                "Адрес имитирует вход, оплату или выигрыш.",
                ", ".join(found[:6]),
                "T1566.002",
            )
        )

    if scheme == "http" and found:
        hits.append(
            _hit(
                "WEB-NO-TLS",
                "Вход по HTTP без шифрования",
                "medium",
                20,
                "Данные формы передавались бы открытым текстом.",
                host,
                "T1040",
            )
        )

    if "%" in normalized and len(re.findall(r"%[0-9a-f]{2}", parsed.query or "", re.I)) >= 6:
        hits.append(
            _hit(
                "WEB-ENCODED",
                "Плотное URL-кодирование",
                "low",
                10,
                "Множество escape-последовательностей скрывает параметры.",
                parsed.query[:180],
                "T1027",
            )
        )

    if len(normalized) > 220:
        hits.append(
            _hit(
                "WEB-LONG-URL",
                "Очень длинный URL",
                "low",
                8,
                "Длинные адреса часто используются для обхода фильтров.",
                f"{len(normalized)} символов",
                "T1027",
            )
        )

    if online:
        info = fetch_url_info(normalized, timeout=timeout)
        verdict.info = info
        if info.get("error"):
            verdict.error = str(info["error"])
        hits.extend(_online_hits(parsed, info))

    unique: dict[str, UrlHit] = {}
    for hit in hits:
        unique.setdefault(hit.rule_id, hit)
    ordered = sorted(unique.values(), key=lambda item: (-item.score, item.rule_id))
    score = _combine([item.score for item in ordered])
    if any(item.severity == "critical" for item in ordered) or score >= 70:
        final = "malicious"
    elif score >= 40:
        final = "suspicious"
    else:
        final = "clean"
    verdict.hits = ordered
    verdict.score = score
    verdict.verdict = final
    return verdict


def _host_hits(
    host: str, parsed: urllib.parse.SplitResult, scheme: str
) -> list[UrlHit]:
    hits: list[UrlHit] = []
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        severity = "medium" if ip.is_private or ip.is_loopback else "high"
        hits.append(
            _hit(
                "WEB-IP-HOST",
                "IP-адрес вместо домена",
                severity,
                25 if severity == "medium" else 40,
                "Ссылка ведёт напрямую на IP, что типично для вредоносных хостов.",
                host,
                "T1566.002",
            )
        )

    if host.startswith("xn--") or ".xn--" in host:
        hits.append(
            _hit(
                "WEB-PUNYCODE",
                "Punycode-домен",
                "medium",
                28,
                "Домен содержит punycode — возможна подмена похожими буквами.",
                host,
                "T1036.005",
            )
        )

    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        hits.append(
            _hit(
                "WEB-IDN-HOST",
                "Национальные символы в домене",
                "high",
                45,
                "Кириллические или иные буквы маскируют латинский домен.",
                host,
                "T1036.005",
            )
        )

    labels = [label for label in host.split(".") if label]
    if len(labels) >= 5:
        hits.append(
            _hit(
                "WEB-MANY-SUBDOMAINS",
                "Слишком много поддоменов",
                "low",
                12,
                "Глубокие поддомены отвлекают от настоящего домена.",
                host,
                "T1036.005",
            )
        )
    if _HYPHEN_RUN.search(host) or host.count("-") >= 4:
        hits.append(
            _hit(
                "WEB-HYPHENS",
                "Много дефисов в домене",
                "low",
                10,
                "Домены фишинга часто собираются из слов через дефис.",
                host,
                "T1036.005",
            )
        )
    if len(host) > 45:
        hits.append(
            _hit(
                "WEB-LONG-HOST",
                "Очень длинный домен",
                "low",
                8,
                "Длинное имя скрывает настоящую зону.",
                host,
                "T1036.005",
            )
        )

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        hits.append(
            _hit(
                "WEB-BAD-TLD",
                f"Подозрительная зона .{tld}",
                "medium",
                25,
                "В этой зоне часто регистрируют одноразовые фишинговые домены.",
                host,
                "T1583.001",
            )
        )
    if host in SHORTENERS or any(host.endswith("." + item) for item in SHORTENERS):
        hits.append(
            _hit(
                "WEB-SHORTENER",
                "Сокращатель ссылок",
                "medium",
                22,
                "Конечный адрес скрыт за короткой ссылкой.",
                host,
                "T1204.001",
            )
        )
    if any(host == item or host.endswith("." + item) for item in DYNAMIC_DNS):
        hits.append(
            _hit(
                "WEB-DYNAMIC-DNS",
                "Бесплатный динамический DNS",
                "medium",
                25,
                "Домен легко создать и быстро сменить.",
                host,
                "T1583.001",
            )
        )
    if "_" in host:
        hits.append(
            _hit(
                "WEB-UNDERSCORE",
                "Подчёркивание в домене",
                "low",
                8,
                "Некорректный для обычных доменов символ.",
                host,
                "T1036",
            )
        )

    # "micros0ft" / "paypa1" style homoglyphs: normalise before brand check.
    homoglyph = host.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "$": "s", "@": "a"}))
    for brand in OFFICIAL:
        if brand in homoglyph and brand not in host and not _official(homoglyph, brand):
            hits.append(
                _hit(
                    "WEB-BRAND-HOMOGLYPH",
                    f"Подмена букв в бренде {brand}",
                    "high",
                    45,
                    "Цифры или похожие символы имитируют известный бренд.",
                    host,
                    "T1036.005",
                )
            )
            break

    for brand, domains in OFFICIAL.items():
        if brand not in host:
            continue
        if _official(host, brand):
            break
        severity = "critical" if tld in SUSPICIOUS_TLDS or brand in {
            "sberbank", "vtb", "alfabank", "tinkoff", "gosuslugi", "paypal",
        } else "high"
        hits.append(
            _hit(
                "WEB-BRAND-IMPERSONATION",
                f"Подделка бренда {brand}",
                severity,
                55 if severity == "critical" else 42,
                "Название бренда стоит в чужом домене — вероятен фишинг.",
                host,
                "T1566.002",
            )
        )
        break

    try:
        port = parsed.port
    except ValueError:
        port = None
    if port not in (None, 80, 443):
        hits.append(
            _hit(
                "WEB-ODD-PORT",
                "Нестандартный порт",
                "low",
                10,
                "Соединение идёт на необычный порт.",
                str(port),
                "",
            )
        )
    if scheme == "http":
        hits.append(
            _hit(
                "WEB-CLEAR-HTTP",
                "Соединение без HTTPS",
                "low",
                8,
                "Трафик не защищён шифрованием.",
                host,
                "T1040",
            )
        )
    return hits


def fetch_url_info(url: str, *, timeout: float = 8.0, limit: int = 512 * 1024) -> dict[str, Any]:
    """Fetch a bounded HTML prefix and describe the page. Never executes JS."""
    info: dict[str, Any] = {
        "final_url": url,
        "status": 0,
        "content_type": "",
        "title": "",
        "forms": 0,
        "password_inputs": 0,
        "scripts": 0,
        "iframes": 0,
        "redirected": False,
        "error": "",
    }
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Aegis/1.2",
            "Accept": "text/html,application/xhtml+xml",
        },
    )
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            info["status"] = int(getattr(response, "status", 0) or 0)
            info["final_url"] = response.geturl()
            info["redirected"] = info["final_url"] != url
            headers = response.headers
            info["content_type"] = headers.get("Content-Type", "") if headers else ""
            body = response.read(limit)
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ssl.SSLError) as exc:
        info["error"] = str(exc)[:200]
        return info
    charset = "utf-8"
    match = re.search(r"(?i)charset=([a-z0-9._-]+)", str(info["content_type"]))
    if match:
        charset = match.group(1)
    try:
        text = body.decode(charset, errors="replace")
    except LookupError:
        text = body.decode("utf-8", errors="replace")
    parser = _PageParser()
    try:
        parser.feed(text)
    except Exception:
        pass
    info["title"] = parser.title.strip()[:160]
    info["forms"] = parser.forms
    info["password_inputs"] = parser.password_inputs
    info["scripts"] = parser.scripts
    info["iframes"] = parser.iframes
    info["_text"] = text[:limit]
    return info


def _online_hits(parsed: urllib.parse.SplitResult, info: dict[str, Any]) -> list[UrlHit]:
    hits: list[UrlHit] = []
    if info.get("error"):
        return hits
    final = urllib.parse.urlsplit(str(info.get("final_url") or ""))
    final_host = _host_from_parsed(final)
    original_host = _host_from_parsed(parsed)
    if final_host and final_host != original_host:
        hits.append(
            _hit(
                "WEB-REDIRECT",
                "Перенаправление на другой домен",
                "medium",
                22,
                "Ссылка уводит на другой хост — часто через трекер.",
                f"{original_host} -> {final_host}",
                "T1204.001",
            )
        )
        if _IP_LIKE.match(final_host):
            hits.append(
                _hit(
                    "WEB-REDIRECT-IP",
                    "Редирект на IP-адрес",
                    "high",
                    40,
                    "Конечная страница размещена прямо на IP.",
                    final_host,
                    "T1566.002",
                )
            )
    content_type = str(info.get("content_type") or "").lower()
    if any(
        token in content_type
        for token in ("application/x-msdownload", "application/octet-stream", "application/x-msi")
    ):
        hits.append(
            _hit(
                "WEB-BINARY-CONTENT",
                "Сервер отдаёт файл как программу",
                "high",
                40,
                "Content-Type указывает на исполняемый файл.",
                content_type[:120],
                "T1204.002",
            )
        )
    title = str(info.get("title") or "").lower()
    for brand in OFFICIAL:
        if brand in title and not _official(original_host, brand):
            hits.append(
                _hit(
                    "WEB-TITLE-BRAND",
                    f"Страница выдаёт себя за {brand}",
                    "high",
                    38,
                    "Заголовок использует бренд на чужом домене.",
                    title[:140],
                    "T1566.002",
                )
            )
            break
    if info.get("password_inputs"):
        severity = "high" if parsed.scheme == "http" else "medium"
        hits.append(
            _hit(
                "WEB-PASSWORD-FORM",
                "Форма ввода пароля",
                severity,
                30 if severity == "medium" else 42,
                "Страница запрашивает пароль — проверь домен внимательно.",
                f"{info.get('password_inputs')} полей",
                "T1566.002",
            )
        )
    text = str(info.get("_text") or "")
    if _OBFUSCATED_JS.search(text):
        hits.append(
            _hit(
                "WEB-OBFUSCATED-JS",
                "Обфусцированный скрипт на странице",
                "medium",
                25,
                "Код использует eval/atob/ActiveX — типичная маскировка.",
                _OBFUSCATED_JS.search(text).group(0),
                "T1027",
            )
        )
    refresh = _META_REFRESH.search(text)
    if refresh:
        target = refresh.group(1)
        parsed_target = urllib.parse.urlsplit(target)
        target_host = _host_from_parsed(parsed_target)
        if target_host and target_host != original_host:
            hits.append(
                _hit(
                    "WEB-META-REFRESH",
                    "Автопереход на другой домен",
                    "medium",
                    22,
                    "Meta refresh уводит пользователя на чужой хост.",
                    target[:160],
                    "T1204.001",
                )
            )
    return hits


def check_url(url: str, *, online: bool = False, timeout: float = 8.0) -> UrlVerdict:
    """Public alias used by the CLI and the GUI."""
    result = evaluate_url(url, online=online, timeout=timeout)
    if online and not result.error:
        try:
            socket.getaddrinfo(result.host, None)
        except OSError as exc:
            result.error = f"DNS: {exc}"[:200]
    return result
