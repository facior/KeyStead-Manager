"""
Tłumaczenia panelu administratora, komunikatów API, e-maili i raportów PDF.

Teksty w kodzie i szablonach są po polsku (język źródłowy) i jednocześnie są kluczami tłumaczeń:

    _("Zapisano ustawienia.")                          → "Settings saved."
    _("Użytkownik {name} zablokowany.", name=login)
    _n(n, "{n} urządzenie", "{n} urządzenia", "{n} urządzeń")
    N_("do zmiany")   – tylko oznacza tekst (np. stałe modułu), tłumaczony dopiero przy wyświetleniu

W szablonach: {{ _("Tekst") }}, a dla tekstu ze znacznikami HTML {{ _h("Kliknij <b>{x}</b>", x=wartość) }}
(wartości są wtedy escapowane, a tłumaczenie traktowane jako bezpieczny HTML – pisze je wydawca).

Tłumaczenia: server/locales/<język>/*.json ({"tekst polski": "tłumaczenie"}, dla _n lista [pojedyncza, mnoga]).

Język jest ustalany dla każdego zapytania (panel: wybór administratora zapamiętany w ciasteczku, potem nagłówek
Accept-Language przeglądarki; API: Accept-Language aplikacji; na końcu język firmy z Ustawień). Poza zapytaniami
(e-maile, powiadomienia, zadania w tle) kod ustawia język firmy przez `with use_language(...)`.
"""

import contextvars
import glob
import json
import os
from typing import Dict, Optional, Union

from markupsafe import Markup, escape

SOURCE_LANGUAGE = "pl"
LANGUAGES = {"pl": "Polski", "en": "English"}
LANGUAGE_COOKIE = "ks_lang"
LOCALES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "locales")

_request_language: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("ks_language", default=None)
_catalogs: Dict[str, Dict[str, Union[str, list]]] = {}


def load_catalog(lang: str, directory: str = LOCALES_DIR) -> Dict[str, Union[str, list]]:
    catalog: Dict[str, Union[str, list]] = {}
    for path in sorted(glob.glob(os.path.join(directory, lang, "*.json"))):
        with open(path, encoding="utf-8") as f:
            catalog.update(json.load(f))
    return catalog


def _catalog(lang: str) -> Dict[str, Union[str, list]]:
    if lang not in _catalogs:
        _catalogs[lang] = load_catalog(lang) if lang != SOURCE_LANGUAGE else {}
    return _catalogs[lang]


def normalize(lang: Optional[str]) -> Optional[str]:
    lang = (lang or "").strip().lower()[:2]
    return lang if lang in LANGUAGES else None


def pick_language(cookie: Optional[str], accept_language: Optional[str], company: Optional[str]) -> str:
    """Wybór administratora (ciasteczko) → język przeglądarki/aplikacji → język firmy → polski."""
    return normalize(cookie) or from_accept_language(accept_language) or normalize(company) or SOURCE_LANGUAGE


def from_accept_language(header: Optional[str]) -> Optional[str]:
    """Pierwszy obsługiwany język z nagłówka Accept-Language (z uwzględnieniem wag q)."""
    choices = []
    for i, part in enumerate((header or "").split(",")[:20]):
        bits = part.strip().split(";")
        weight = 1.0
        for b in bits[1:]:
            if b.strip().startswith("q="):
                try:
                    weight = float(b.strip()[2:])
                except ValueError:
                    weight = 0.0
        lang = normalize(bits[0])
        if lang and weight > 0:
            choices.append((-weight, i, lang))
    return min(choices)[2] if choices else None


def set_request_language(lang: Optional[str]) -> contextvars.Token:
    return _request_language.set(normalize(lang))


def reset_request_language(token: contextvars.Token) -> None:
    _request_language.reset(token)


def current_language() -> str:
    return _request_language.get() or SOURCE_LANGUAGE


class use_language:
    """with use_language("en"): ... – np. PDF w języku firmy niezależnie od języka panelu."""

    def __init__(self, lang: Optional[str]):
        self.lang = lang

    def __enter__(self):
        self.token = set_request_language(self.lang)
        return self

    def __exit__(self, *exc):
        reset_request_language(self.token)


def _format(text: str, source: str, kw) -> str:
    if not kw:
        return text
    try:
        return text.format(**kw)
    except (KeyError, IndexError, ValueError):
        return source.format(**kw)


def _(text: str, /, **kw) -> str:
    lang = current_language()
    value = _catalog(lang).get(text) if lang != SOURCE_LANGUAGE else None
    return _format(value if isinstance(value, str) else text, text, kw)


def _n(n: int, one: str, few: str, many: str, /, **kw) -> str:
    """Liczba mnoga: polski ma trzy formy (1 urządzenie, 2 urządzenia, 5 urządzeń), angielski dwie. Klucz: forma `many`."""
    kw = {"n": n, **kw}
    lang = current_language()
    value = _catalog(lang).get(many) if lang != SOURCE_LANGUAGE else None
    if isinstance(value, list) and len(value) == 2:
        return _format(value[0] if n == 1 else value[1], many, kw)
    return _format(polish_plural(n, one, few, many), many, kw)


def _h(text: str, /, **kw) -> Markup:
    """Tłumaczenie zawierające znaczniki HTML; wartości wstawiane do tekstu są escapowane."""
    return Markup(_(text, **{k: escape(v) for k, v in kw.items()}))


def polish_plural(n: int, one: str, few: str, many: str) -> str:
    n = abs(int(n))
    if n == 1:
        return one
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return few
    return many


def N_(text: str) -> str:
    return text


def install_jinja(env) -> None:
    """Funkcje tłumaczeń w szablonach panelu."""
    env.globals.update({"_": _, "_n": _n, "_h": _h, "current_language": current_language, "LANGUAGES": LANGUAGES})
