"""Token-efficient output formatting utilities."""

import re

CRIT = "[!]"
WARN = "[W]"
INFO = "[i]"
OK = "[OK]"

_PAGINATE_FOOTER_RE = re.compile(
    r"\n\n(?:"
    r"\[Showing (?P<s_limit>\d+)/(?P<s_total>\d+) lines(?:, (?P<s_withheld>\d+) more withheld by the result ceiling)?\. Next: offset=(?P<s_next>\d+)\]"
    r"|"
    r"\[Showing \d+ lines, \d+ more withheld by the result ceiling\. Use offset for pagination\.\]"
    r"|"
    r"\[Displaying (?P<d_limit>\d+) lines\. (?P<d_rem>\d+) more lines available\. Use offset(?:_lines)?=(?P<d_next>\d+) to see more\.\]"
    r")\s*\Z"
)


def section(title: str) -> str:
    return f"### {title}"


def unquote_tsv_cell(cell: str) -> str:
    """Decode one TSV cell emitted by tshark (RFC-4180 doubled double-quotes under quote=d)."""
    s = cell.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].replace('""', '"')
    return s


def parse_tsv_rows(data: str, *, skip_header: bool = True, strip_quotes: bool = True) -> list[list[str]]:
    """Split tab-separated tshark field output into rows of cells.

    skip_header: drop the first data line (from tshark's ``-E header=y``).
    strip_quotes: unquote each cell (RFC-4180 doubled quotes or whitespace).
    Comment lines (starting with ``#``), blank lines, and trailing pagination footers are dropped.
    """
    body, _, _ = split_paginated_body(data)
    lines = [ln for ln in body.splitlines() if ln.strip() and not ln.startswith("#")]
    if skip_header and lines:
        lines = lines[1:]
    rows: list[list[str]] = []
    for line in lines:
        cells = line.split("\t")
        if strip_quotes:
            cells = [unquote_tsv_cell(c) for c in cells]
        rows.append(cells)
    return rows


def has_tsv_data_rows(data: object) -> bool:
    """Return True when TSV output contains at least one data row (or MockTSharkClient CMD echo)."""
    if not isinstance(data, str) or not data.strip():
        return False
    body, _, _ = split_paginated_body(data)
    lines = [ln for ln in body.splitlines() if ln.strip() and not ln.startswith("#")]
    if len(lines) >= 2:
        return True
    return len(lines) == 1 and lines[0].strip().startswith("CMD:")


def tsv_body_and_rows(
    data: str,
    *,
    header_hints: tuple[str, ...] = (),
) -> tuple[str, list[list[str]]]:
    """Strip any trailing pagination footer and return ``(clean_body, unquoted_data_rows)``."""
    body, _, _ = split_paginated_body(data)
    lines = [ln for ln in body.splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines or lines[0].strip().startswith("CMD:"):
        return body.strip(), []
    start_idx = 0
    if header_hints:
        if any(hint in lines[0] for hint in header_hints):
            start_idx = 1
    else:
        start_idx = 1
    rows = [[unquote_tsv_cell(cell) for cell in line.split("\t")] for line in lines[start_idx:]]
    return body.strip(), rows


def smart_truncate(text: str, max_chars: int = 4000) -> str:
    """Truncate long output preserving head and tail."""
    if len(text) <= max_chars:
        return text
    if max_chars <= 0:
        return ""

    # Compute the marker and content budgets together so very small limits never
    # produce a negative slice (which would retain almost the entire input).
    marker = f"\n\n[... {len(text)} chars omitted, use offset for pagination ...]\n\n"
    if len(marker) >= max_chars:
        return text[:max_chars]

    remaining = max_chars - len(marker)
    tail_budget = min(500, remaining // 4)
    head_budget = remaining - tail_budget
    omitted = len(text) - head_budget - tail_budget
    marker = f"\n\n[... {omitted} chars omitted, use offset for pagination ...]\n\n"

    # The number of digits in `omitted` can change the marker length.
    remaining = max_chars - len(marker)
    tail_budget = min(500, max(0, remaining // 4))
    head_budget = max(0, remaining - tail_budget)
    omitted = len(text) - head_budget - tail_budget
    marker = f"\n\n[... {omitted} chars omitted, use offset for pagination ...]\n\n"
    head_budget = max(0, max_chars - len(marker) - tail_budget)

    result = f"{text[:head_budget]}{marker}{text[-tail_budget:] if tail_budget else ''}"
    return result[:max_chars]


def split_paginated_body(text: str) -> tuple[str, int | None, int | None]:
    """Strip a trailing pagination footer and return ``(body, base_offset, total_lines)``."""
    tail_start = max(0, len(text) - 256)
    match = _PAGINATE_FOOTER_RE.search(text, tail_start)
    if not match:
        return text, None, None
    body = text[: match.start()]
    if match.group("s_limit") is not None:
        limit = int(match.group("s_limit"))
        total = int(match.group("s_total"))
        next_off = int(match.group("s_next"))
        return body, max(0, next_off - limit), total
    if match.group("d_limit") is not None:
        limit = int(match.group("d_limit"))
        rem = int(match.group("d_rem"))
        next_off = int(match.group("d_next"))
        return body, max(0, next_off - limit), next_off + rem
    return body, None, None


def format_leading_lines(
    prefix_lines: list[str],
    body_line_count: int,
    max_lines: int,
    *,
    base_offset: int | None = None,
    total_lines: int | None = None,
    full_text: str | None = None,
) -> str:
    """Format the first ``max_lines`` of pre-split ``prefix_lines`` with an honest footer."""
    if max_lines <= 0:
        return ""
    if max_lines >= body_line_count:
        return full_text if full_text is not None else "\n".join(prefix_lines[:body_line_count])
    kept = list(prefix_lines[:max_lines])
    withheld = body_line_count - max_lines
    if base_offset is not None and total_lines is not None:
        next_offset = base_offset + max_lines
        kept.append(
            f"[Showing {max_lines}/{total_lines} lines, {withheld} more withheld by the result ceiling. "
            f"Next: offset={next_offset}]"
        )
    else:
        kept.append(
            f"[Showing {max_lines} lines, {withheld} more withheld by the result ceiling. Use offset for pagination.]"
        )
    return "\n".join(kept)


def keep_leading_lines(text: str, max_lines: int) -> str:
    """Keep at most ``max_lines`` complete lines from the START of ``text``.

    Line-oriented results are paged with an offset/limit pair, so a capped page
    must stay a contiguous prefix: dropping lines from the middle would put the
    page's tail out of reach of every later page. Any pre-existing pagination
    footer is replaced so ``withheld`` and ``Next: offset=...`` stay exact.
    """
    if max_lines <= 0:
        return ""
    body, base_offset, total_lines = split_paginated_body(text)
    body_line_count = body.count("\n") + 1
    if max_lines >= body_line_count:
        return text
    prefix_lines = body.split("\n", max_lines)[:max_lines]
    return format_leading_lines(
        prefix_lines,
        body_line_count,
        max_lines,
        base_offset=base_offset,
        total_lines=total_lines,
        full_text=text,
    )


def summarize_tabular(data: str, max_rows: int = 50) -> str:
    """Truncate tabular data beyond max_rows with a hint."""
    lines = data.splitlines()
    if len(lines) <= max_rows + 1:
        return data
    header = lines[0]
    rows = lines[1 : max_rows + 1]
    remaining = len(lines) - max_rows - 1
    return "\n".join([header] + rows + [f"[{remaining} more lines omitted.]"])
