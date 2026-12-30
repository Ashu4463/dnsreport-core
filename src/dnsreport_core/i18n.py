"""Report headings in English, Hindi and Marathi.

Check summaries are written in English in v0.1; full Hindi/Marathi
explanation packs are the February milestone. Headings/status words
already switch, so the report structure is language-ready.
"""

STRINGS = {
    "en": {
        "title": "DNS Report",
        "ok": "OK",
        "warning": "Warning",
        "broken": "Broken",
        "info": "Info",
        "fix": "Fix",
        "summary_line": "{broken} broken, {warning} warning(s), {ok} OK",
    },
    "hi": {
        "title": "DNS रिपोर्ट",
        "ok": "ठीक है",
        "warning": "चेतावनी",
        "broken": "समस्या",
        "info": "जानकारी",
        "fix": "समाधान",
        "summary_line": "{broken} समस्या, {warning} चेतावनी, {ok} ठीक",
    },
    "mr": {
        "title": "DNS अहवाल",
        "ok": "बरोबर",
        "warning": "इशारा",
        "broken": "समस्या",
        "info": "माहिती",
        "fix": "उपाय",
        "summary_line": "{broken} समस्या, {warning} इशारे, {ok} बरोबर",
    },
}


def strings(lang: str) -> dict:
    return STRINGS.get(lang, STRINGS["en"])
