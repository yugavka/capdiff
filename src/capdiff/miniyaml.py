"""A small YAML reader for agent configs when PyYAML is not installed.

capdiff has no dependencies, but Continue (`.continue/config.yaml`, `.continue/mcpServers/*.yaml`)
and Docker Compose files are YAML. This reads the block-style subset those files use:
mappings, sequences (including `- key: value` items), plain/quoted scalars, flow
lists/maps of scalars (`[a, b]`, `{a: 1}`), `|`/`>` block scalars and comments. Anchors,
tags, multi-document streams and complex keys raise ``YAMLSubsetError``; install PyYAML
(`pip install capdiff[yaml]`) for those.
"""

from __future__ import annotations

import json
import re


class YAMLSubsetError(ValueError):
    pass


def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, c in enumerate(line):
        if quote:
            if c == quote and not (quote == '"' and i and line[i - 1] == "\\"):
                quote = None
        elif c in ("'", '"') and (i == 0 or line[i - 1] in " \t:-[{,"):
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(c)
    return "".join(out).rstrip()


def _split_flow(s: str) -> list[str]:
    parts, depth, quote, cur = [], 0, None, []
    for c in s:
        if quote:
            cur.append(c)
            if c == quote:
                quote = None
            continue
        if c in "'\"":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(c)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def scalar(s: str):
    s = s.strip()
    if s == "" or s == "~" or s.lower() == "null":
        return None
    if s.startswith(("&", "*", "!")):
        raise YAMLSubsetError(f"anchors, aliases and tags are not supported: {s[:40]}")
    if s[0] == '"':
        try:
            return json.loads(s)
        except json.JSONDecodeError as exc:
            raise YAMLSubsetError(f"bad double-quoted string: {s[:40]}") from exc
    if s[0] == "'":
        if not s.endswith("'") or len(s) < 2:
            raise YAMLSubsetError(f"bad single-quoted string: {s[:40]}")
        return s[1:-1].replace("''", "'")
    if s[0] == "[":
        if not s.endswith("]"):
            raise YAMLSubsetError(f"unterminated flow list: {s[:40]}")
        return [scalar(p) for p in _split_flow(s[1:-1])]
    if s[0] == "{":
        if not s.endswith("}"):
            raise YAMLSubsetError(f"unterminated flow map: {s[:40]}")
        out = {}
        for p in _split_flow(s[1:-1]):
            k, sep, v = p.partition(":")
            if not sep:
                raise YAMLSubsetError(f"bad flow map entry: {p[:40]}")
            out[str(scalar(k))] = scalar(v)
        return out
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if re.fullmatch(r"[-+]?\d+", s):
        return int(s)
    if re.fullmatch(r"[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?", s):
        return float(s)
    return s


_KEY = re.compile(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s'"#\-?:,\[\]{}][^:#]*?|-[^\s:][^:#]*?)\s*:(\s+|$)""")


def loads(text: str):
    lines = []
    for raw in text.replace("\t", "    ").splitlines():
        if raw.strip() in ("---",) and not lines:
            continue
        if raw.strip() in ("---", "..."):
            raise YAMLSubsetError("multi-document YAML is not supported")
        lines.append(raw)
    pos = [0]

    def indent(line):
        return len(line) - len(line.lstrip(" "))

    def next_content():
        while pos[0] < len(lines):
            stripped = _strip_comment(lines[pos[0]])
            if stripped.strip():
                return stripped
            pos[0] += 1
        return None

    def block_scalar(style: str, parent_indent: int) -> str:
        body, ind = [], None
        while pos[0] < len(lines):
            line = lines[pos[0]]
            if line.strip() and indent(line) <= parent_indent:
                break
            if line.strip():
                ind = indent(line) if ind is None else ind
                body.append(line[ind:])
            else:
                body.append("")
            pos[0] += 1
        while body and body[-1] == "":
            body.pop()
        text = "\n".join(body) if style.startswith("|") else " ".join(b for b in body if b)
        return text if style.endswith("-") else text + "\n"

    def value_after(rest: str, ind: int):
        rest = rest.strip()
        if rest in ("|", "|-", "|+", ">", ">-", ">+"):
            return block_scalar(rest, ind)
        if rest:
            return scalar(rest)
        line = next_content()
        if line is None:
            return None
        child = indent(line)
        if child > ind or (child == ind and line.strip().startswith("- ")):
            return parse_block(child)
        return None

    def parse_block(ind: int):
        line = next_content()
        if line is None:
            return None
        if line.strip().startswith("-") and (line.strip() == "-" or line.strip()[1] == " "):
            return parse_seq(ind)
        return parse_map(ind)

    def parse_seq(ind: int) -> list:
        out = []
        while True:
            line = next_content()
            if line is None or indent(line) != ind or not line.strip().startswith("-"):
                if line is not None and indent(line) > ind:
                    raise YAMLSubsetError(f"line {pos[0] + 1}: bad indentation")
                return out
            body = line.strip()[1:]
            if body and body[0] != " ":
                return out
            pos[0] += 1
            item = body.strip()
            if not item or item in ("|", "|-", "|+", ">", ">-", ">+"):
                out.append(value_after(item, ind))
            elif _KEY.match(item):
                # "- key: value" starts a mapping indented to where "key" is
                child = ind + 1 + (len(body) - len(body.lstrip(" ")))
                lines.insert(pos[0], " " * child + item)
                out.append(parse_map(child))
            else:
                out.append(scalar(item))

    def parse_map(ind: int) -> dict:
        out = {}
        while True:
            line = next_content()
            if line is None or indent(line) < ind:
                return out
            if indent(line) > ind:
                raise YAMLSubsetError(f"line {pos[0] + 1}: bad indentation")
            content = line.strip()
            if content.startswith("- "):
                return out
            m = _KEY.match(content)
            if not m:
                raise YAMLSubsetError(f"line {pos[0] + 1}: expected 'key: value', got {content[:40]!r}")
            key = scalar(m.group(1))
            pos[0] += 1
            if key == "<<":
                raise YAMLSubsetError("merge keys are not supported")
            out[str(key) if not isinstance(key, str) else key] = value_after(content[m.end():], ind)

    first = next_content()
    if first is None:
        return None
    if not first.strip().startswith(("-", "[", "{")) and not _KEY.match(first.strip()):
        return scalar(first)
    if first.strip().startswith(("[", "{")) and indent(first) == 0 and pos[0] == len(lines) - 1:
        return scalar(first)
    result = parse_block(indent(first))
    if next_content() is not None:
        raise YAMLSubsetError(f"line {pos[0] + 1}: unexpected content")
    return result
