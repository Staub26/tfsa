"""Extração dos elementos com atributos data-* do HTML gerado (stdlib), para comparar com o JSON."""
import re
from html.parser import HTMLParser


class Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows: list[tuple[str, dict, str]] = []  # (tag, attrs, texto)
        self.elems: list[tuple[str, dict, str]] = []
        self._stack: list[list] = []
        self.tags: list[tuple[str, dict]] = []
        self.limitations: list[str] = []
        self._in_lim = False
        self._li: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if tag == "ul" and a.get("id") == "limitations":
            self._in_lim = True
        if tag == "li" and self._in_lim:
            self._li = []
        if any(k.startswith("data-") for k in a):
            self._stack.append([tag, a, []])

    def handle_endtag(self, tag):
        if tag == "li" and self._li is not None:
            self.limitations.append(re.sub(r"\s+", " ", "".join(self._li)).strip())
            self._li = None
        if tag == "ul":
            self._in_lim = False
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                t, a, buf = self._stack.pop(i)
                (self.rows if t == "tr" else self.elems).append((t, a, re.sub(r"\s+", " ", "".join(buf)).strip()))
                break

    def handle_data(self, data):
        for item in self._stack:
            item[2].append(data)
        if self._li is not None:
            self._li.append(data)


def parse(html: str) -> Collector:
    c = Collector()
    c.feed(html)
    return c
