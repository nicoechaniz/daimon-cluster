"""Turn one published HTML, Markdown or plain-text work into speakable sections.

Pure text work: no network, credentials, files or access decisions.
"""

from __future__ import annotations

from html.parser import HTMLParser
import re

# Part of every cache identity: raise it when the spoken text would change.
TEXT_VERSION = 1
FIRST_PIECE = 600      # A short opening piece starts playback sooner.
PIECE = 2000           # Below the speech model's input limit in any language.
MIN_CHARS = 900        # About a minute. Less is an interface, not a document.

_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
         "source", "track", "wbr"}
_SKIP = {"script", "style", "noscript", "template", "svg", "math", "canvas", "pre", "nav",
         "button", "select", "textarea", "iframe", "object", "audio", "video", "head", "dialog",
         "form"}
_BLOCK = {"p", "div", "li", "ul", "ol", "dl", "dt", "dd", "blockquote", "section", "article",
          "main", "header", "footer", "aside", "figure", "figcaption", "details", "summary",
          "address", "br", "hr", "body", "html"}
_HEADINGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}
_BADGE_CLASS = re.compile(r"(?:^|[\s_-])(?:badge|chip|pill|tag|label)(?:$|[\s_-])", re.I)
_BADGE = re.compile(r"\[(?:[A-ZÁÉÍÓÚ]{1,2}(?:-[a-z]{1,4})?|DECISIVA)\]")
_HASH = re.compile(r"(?:(?<=\w)-)?\b(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{7,64}\b")
_DATE = (r"(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}"
         r"|\d{1,2} de [a-zé]+(?: de \d{4})?)")
_DATE_LINE = re.compile(
    r"^(?:(?:fecha|date|actualizado|updated|última actualización|last updated)\s*:?\s*)?"
    + _DATE + r"(?:[\s,·|–—-]+\d{1,2}:\d{2}(?:\s*(?:hs?|UTC|ART))?)?\s*[.·|–—-]*\s*$", re.I)
_LABELLED_DATE = re.compile(r"\b(?:fecha|date)\s*:\s*" + _DATE + r"\s*[.,;·|]?\s*", re.I)
_NUMBER = re.compile(r"^\s*(?:§\s*)?(?:\d+(?:\.\d+)+\.?|\d+[.):])\s*[-–—:]?\s+")
_SYMBOLS = {
    "es": (("≠", " distinto de "), ("≈", " aproximadamente "), ("≤", " menor o igual que "),
           ("≥", " mayor o igual que "), ("×", " por "), ("↔", " y ")),
    "en": (("≠", " not equal to "), ("≈", " approximately "), ("≤", " at most "),
           ("≥", " at least "), ("×", " times "), ("↔", " and ")),
}
_WORDS = {
    "es": set("el la los las que de del y en un una por para con se no es como más pero su".split()),
    "en": set("the of and to in is that for it with as on are this be by not or from an".split()),
}


def language(text):
    """'es', 'en', or '' when neither is clearly the document's language."""
    words = re.findall(r"[a-záéíóúñü]+", text[:20000].lower())
    score = {k: sum(w in v for w in words) for k, v in _WORDS.items()}
    best = max(score, key=score.get)
    other = min(score.values())
    return best if words and score[best] >= max(3, len(words) * .08, other * 1.5) else ""


def clean(text, lang="", *, heading=False):
    """What a person would say aloud; drops identifiers that only help the eye."""
    text = re.sub(r"\s+", " ", text).strip()
    if _DATE_LINE.match(text):
        return ""
    if heading:
        text = _NUMBER.sub("", text)
    text = re.sub(r"(?:https?://|www\.)[^\s<>()]+", "", text)
    text = re.sub(r"\b[\w-]+(?:\.[\w-]+)*\.[a-z]{2,10}/[^\s<>()\[\],;]*", "", text)
    text = re.sub(r"(?<![\w/])(?:~|\.{1,2})?/(?:[\w.@%+-]+/)+[\w.@%+-]*", "", text)
    text = _LABELLED_DATE.sub("", text)
    text = _BADGE.sub("", text)
    text = _HASH.sub("", text)
    for symbol, words in _SYMBOLS.get(lang, ()):
        text = text.replace(symbol, words)
    text = re.sub(r"\s*(?:→|⇒|➜)\s*", ", ", text)
    text = re.sub(r"[↗↘↑↓←✓✔✗✘★☆●○■□▪►▶]+", " ", text)
    text = re.sub(r"\s+·\s+", ", ", text)
    text = re.sub(r"[\U0001F000-\U0001FAFF️​-‍]", "", text)
    text = re.sub(r"[(\[]\s*[,;:·\-–—\s]*[)\]]", "", text)
    text = re.sub(r"\s+([.,;:!?…])", r"\1", text)
    text = re.sub(r"([,;:])(?:\s*[,;:])+", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip(" ,;·|–—-")
    return text if re.search(r"\w", text) else ""


def _sentence(text):
    return text if re.search(r"[.!?…:;]$", text) else text + "."


class _Reader(HTMLParser):
    """Visible prose in order as (heading level or 0, text) and table rows."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks = []
        self.stack = []       # (tag, whether this element started a skip)
        self.skipping = 0
        self.level = 0
        self.text = []
        self.tables = []
        self.own_player = False

    def flush(self):
        text = "".join(self.text).strip()
        self.text = []
        if text:
            self.blocks.append((self.level, text))

    def handle_starttag(self, tag, attrs):
        attrs = {k: v or "" for k, v in attrs}
        classes = attrs.get("class", "")
        if attrs.get("id") == "tts-audio":
            self.own_player = True
        if tag in _VOID:
            if tag in ("br", "hr") and not self.skipping:
                self.text.append(" ") if self.tables or self.level else self.flush()
            return
        # Valid HTML may omit </head>; the first content element ends it.
        if tag not in ("head", "title", "style", "script", "noscript", "template") \
                and any(name == "head" for name, _ in self.stack):
            self.handle_endtag("head")
        # These close implicitly in ordinary hand-written HTML.
        if tag in ("li", "p", "dt", "dd", "option", "tr", "td", "th"):
            peers = {"td", "th"} if tag in ("td", "th") else {"dt", "dd"} if tag in ("dt", "dd") else {tag}
            scope = {"li": ("ul", "ol"), "dt": ("dl",), "dd": ("dl",), "tr": ("table",),
                     "td": ("tr", "table"), "th": ("tr", "table")}.get(tag, ("div", "td", "li", "section"))
            for name, _ in reversed(self.stack):
                if name in peers:
                    self.handle_endtag(name)
                    break
                if name in scope:
                    break
        style = re.sub(r"\s", "", attrs.get("style", "")).lower()
        skip = (tag in _SKIP or "hidden" in attrs or attrs.get("aria-hidden") == "true"
                or attrs.get("role") in ("navigation", "toolbar") or "display:none" in style
                or "tts-bar" in classes.split())
        if not skip and tag in ("span", "sup", "small", "b", "i", "em", "strong", "code") \
                and _BADGE_CLASS.search(classes):
            skip = True
        self.stack.append((tag, skip))
        if skip:
            self.skipping += 1
        if self.skipping:
            return
        if tag == "table":
            if not self.tables:
                self.flush()
            self.tables.append({"head": [], "row": None})
        elif self.tables:
            table = self.tables[-1]
            if tag == "tr":
                table["row"] = []
            elif tag in ("td", "th") and table["row"] is not None:
                self.text = []
                table["row"].append([tag, ""])
            elif tag in _BLOCK:
                self.text.append(" ")
        elif tag in _HEADINGS:
            self.flush()
            self.level = _HEADINGS[tag]
        elif tag in _BLOCK:
            self.flush()

    def handle_endtag(self, tag):
        if tag in _VOID or not any(name == tag for name, _ in self.stack):
            return
        while self.stack:
            name, skip = self.stack.pop()
            if not self.skipping:
                self.close_element(name)
            if skip:
                self.skipping -= 1
            if name == tag:
                return

    def close_element(self, tag):
        if self.tables:
            table = self.tables[-1]
            if tag in ("td", "th") and table["row"]:
                table["row"][-1][1] = "".join(self.text).strip()
                self.text = []
            elif tag == "tr" and table["row"] is not None:
                self.table_row(table)
                table["row"] = None
            elif tag == "table":
                self.tables.pop()
                self.text = []
            elif tag in _BLOCK:
                self.text.append(". " if "".join(self.text).strip() else " ")
        elif tag in _HEADINGS:
            self.flush()
            self.level = 0
        elif tag in _BLOCK:
            self.flush()

    def table_row(self, table):
        cells = table["row"]
        if cells and not table["head"] and all(kind == "th" for kind, _ in cells):
            table["head"] = [text for _, text in cells]
            return
        self.blocks.append(("row", (table["head"], [text for _, text in cells])))

    def handle_data(self, data):
        if not self.skipping:
            self.text.append(data)

    def close(self):
        super().close()
        self.flush()


def html_blocks(source):
    # Embedded media can be most of a self-contained work's bytes.
    source = re.sub(r"data:[\w.+-]+/[\w.+-]+;base64,[A-Za-z0-9+/=\s]+", "", source)
    reader = _Reader()
    reader.feed(source)
    reader.close()
    return reader.blocks, reader.own_player


def _inline(text):
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"(?<!\w)_+|_+(?!\w)", "", text)
    return re.sub(r"[*`~]+", "", text)


def markdown_blocks(source):
    blocks, paragraph, fence, head = [], [], None, None
    source = re.sub(r"\A---\n.*?\n---\n", "", source, flags=re.S)
    source = re.sub(r"<!--.*?-->", "", source, flags=re.S)

    def flush():
        if paragraph:
            blocks.append((0, _inline(" ".join(paragraph))))
            paragraph.clear()

    lines = source.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        marker = re.match(r"(```+|~~~+)", stripped)
        if fence:
            if marker and stripped.startswith(fence):
                fence = None
            continue
        if marker:
            flush()
            fence = marker[1]
            continue
        if stripped.startswith("|"):
            flush()
            cells = [_inline(c).strip() for c in re.split(r"(?<!\\)\|", stripped.strip("|"))]
            following = lines[index + 1].strip() if index + 1 < len(lines) else ""
            if re.fullmatch(r"\|?[\s:|-]*-[\s:|-]*", stripped):
                continue
            if head is None and re.fullmatch(r"\|?[\s:|-]*-[\s:|-]*", following):
                head = cells
            else:
                blocks.append(("row", (head or [], cells)))
            continue
        head = None
        title = re.match(r"(#{1,6})\s+(.*?)\s*#*$", stripped)
        if title:
            flush()
            blocks.append((len(title[1]), _inline(title[2])))
        elif not stripped or re.fullmatch(r"(?:[-*_]\s*){3,}", stripped):
            flush()
        else:
            item = re.match(r"(?:>\s*|[-*+]\s+(?:\[[ xX]\]\s+)?|\d+[.)]\s+)(.*)", stripped)
            if item:
                flush()
                stripped = item[1]
            paragraph.append(stripped)
    flush()
    return blocks, False


def _row(value, lang):
    head, cells = value
    parts = []
    for index, cell in enumerate(cells):
        spoken = clean(cell, lang)
        if not spoken:
            continue
        label = clean(head[index], lang, heading=True) if index < len(head) else ""
        parts.append(f"{label}: {spoken}" if label and index else spoken)
    return ". ".join(p.rstrip(".") for p in parts)


def _pieces(text, first):
    """Split on paragraphs, then sentences, then words; never drop text."""
    limit, current = first, ""
    for part in re.findall(r".+?(?:[.!?…]+(?=\s)|\n|$)\s*", text, flags=re.S):
        while len(part) > PIECE:
            cut = part.rfind(" ", 0, PIECE)
            cut = cut if cut > 0 else PIECE
            if current:
                yield current.strip()
                current, limit = "", PIECE
            yield part[:cut].strip()
            part = part[cut:]
        if current and len(current) + len(part) > limit:
            yield current.strip()
            current, limit = "", PIECE
        current += part
    if current.strip():
        yield current.strip()


def plan(source, kind):
    """{'language', 'own_player', 'sections': [{'title', 'pieces'}]}."""
    blocks, own_player = html_blocks(source) if kind == "html" else markdown_blocks(source)
    lang = language(" ".join(t for level, t in blocks if level != "row"))
    levels = [level for level, _ in blocks if level != "row" and level]
    split = 2 if sum(level <= 2 for level in levels) > 1 else 3
    sections = []
    title, lines, has_body = "", [], False
    for level, value in blocks:
        if level == "row":
            spoken = _row(value, lang)
        else:
            spoken = clean(value, lang, heading=bool(level))
        if not spoken:
            continue
        starts = level != "row" and 0 < level <= split
        # A heading directly followed by another one is spoken with its content.
        if starts and has_body:
            sections.append({"title": title, "lines": lines})
            lines, has_body = [], False
        if starts or (level and level != "row" and not title and not has_body):
            title = spoken
        else:
            has_body = True
        lines.append(_sentence(spoken))
    if lines:
        sections.append({"title": title, "lines": lines})
    result = []
    for section in sections:
        text = "\n".join(section["lines"])
        result.append({"title": section["title"][:120],
                       "pieces": list(_pieces(text, PIECE if result else FIRST_PIECE))})
    return {"language": lang, "own_player": own_player, "sections": result}
