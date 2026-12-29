// Zero-dependency safe React Markdown renderer for agent chat messages.
// Renders strictly as React nodes (never dangerouslySetInnerHTML) so untrusted target output
// cannot inject HTML or scripts. Supports semantic H1-H4 headings, GFM tables, blockquotes,
// horizontal rules, nested bullet/numbered lists, bold, word-boundary italics, inline `code`,
// safe [label](url) & bare links (http:/https:/mailto: only), fenced ```lang blocks with Copy,
// and a live streaming caret.

import { Fragment, useEffect, useRef, useState, type ReactNode } from "react";

import { Icon } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";

const INLINE_RE = /(`[^`\n]+`|\[[^\]\n]+\]\([^\s)]+\)|\*\*[^*\n]+?\*\*|(?<!\w)_[^_\n]+?_(?!\w)|(?<!\*)\*[^*\n]+?\*(?!\*)|https?:\/\/[^\s<>()]+[^\s<>().,;:!?'"])/g;

function sanitizeHref(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("//")) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "mailto:") {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

function renderInline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(INLINE_RE)) {
    const idx = m.index ?? 0;
    if (idx > last) out.push(text.slice(last, idx));
    const tok = m[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      out.push(<code key={idx}>{tok.slice(1, -1)}</code>);
    } else if (tok.startsWith("[") && tok.endsWith(")")) {
      const splitAt = tok.indexOf("](");
      const label = tok.slice(1, splitAt);
      const rawUrl = tok.slice(splitAt + 2, -1);
      const safe = sanitizeHref(rawUrl);
      if (safe) {
        const isMail = safe.startsWith("mailto:");
        out.push(
          <a
            key={idx}
            href={safe}
            className="md-link"
            {...(isMail ? {} : { target: "_blank", rel: "noopener noreferrer" })}
          >
            {label}
          </a>,
        );
      } else {
        out.push(label);
      }
    } else if (tok.startsWith("**") && tok.endsWith("**")) {
      out.push(<strong key={idx}>{tok.slice(2, -2)}</strong>);
    } else if ((tok.startsWith("_") && tok.endsWith("_")) || (tok.startsWith("*") && tok.endsWith("*"))) {
      out.push(<em key={idx}>{tok.slice(1, -1)}</em>);
    } else if (tok.startsWith("http://") || tok.startsWith("https://")) {
      const safe = sanitizeHref(tok);
      if (safe) {
        out.push(
          <a key={idx} href={safe} target="_blank" rel="noopener noreferrer" className="md-link">{tok}</a>,
        );
      } else {
        out.push(tok);
      }
    } else {
      out.push(tok);
    }
    last = idx + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const LIST_ITEM_RE = /^([ \t]*)([-*]|\d+\.)\s+(.+)$/;
const HD_RE = /^(#{1,4})\s+(.+)$/;
const BQ_RE = /^\s*>\s?(.*)$/;
const HR_RE = /^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/;
const TABLE_SEP_RE = /^\s*\|?\s*:?-{3,}:?(?:\s*\|\s*:?-{3,}:?)+\s*\|?\s*$/;

interface ListItemNode {
  text: string;
  children: ListNode[];
}

interface ListNode {
  ordered: boolean;
  items: ListItemNode[];
}

function indentWidth(raw: string): number {
  let width = 0;
  for (const ch of raw) width += ch === "\t" ? 2 : 1;
  return width;
}

function parseList(
  lines: string[],
  startIdx: number,
  baseIndent: number,
): { node: ListNode; nextIdx: number } {
  const firstMatch = LIST_ITEM_RE.exec(lines[startIdx] ?? "");
  const ordered = firstMatch ? /^\d+\.$/.test(firstMatch[2] ?? "") : false;
  const items: ListItemNode[] = [];
  let i = startIdx;

  while (i < lines.length) {
    const m = LIST_ITEM_RE.exec(lines[i] ?? "");
    if (!m) break;
    const indent = indentWidth(m[1] ?? "");
    const itemOrdered = /^\d+\.$/.test(m[2] ?? "");

    if (indent < baseIndent) break;
    if (indent > baseIndent) {
      const lastItem = items[items.length - 1];
      if (!lastItem) break;
      const nested = parseList(lines, i, indent);
      lastItem.children.push(nested.node);
      i = nested.nextIdx;
      continue;
    }
    if (itemOrdered !== ordered) break;

    items.push({ text: m[3] ?? "", children: [] });
    i += 1;
  }

  return { node: { ordered, items }, nextIdx: i };
}

function renderListNode(node: ListNode, key: string): ReactNode {
  const Tag = node.ordered ? "ol" : "ul";
  return (
    <Tag key={key}>
      {node.items.map((item, idx) => (
        <li key={idx}>
          {renderInline(item.text)}
          {item.children.map((child, ci) => renderListNode(child, `${key}-${idx}-${ci}`))}
        </li>
      ))}
    </Tag>
  );
}

function renderHeading(level: number, text: string, key: string): ReactNode {
  const content = renderInline(text);
  if (level === 1) return <h1 key={key} className="md-h1">{content}</h1>;
  if (level === 2) return <h2 key={key} className="md-h2">{content}</h2>;
  if (level === 3) return <h3 key={key} className="md-h3">{content}</h3>;
  return <h4 key={key} className="md-h4">{content}</h4>;
}

function splitCells(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((c) => c.trim());
}

function isTableStart(lines: string[], idx: number): boolean {
  const head = lines[idx] ?? "";
  const sep = lines[idx + 1] ?? "";
  return head.includes("|") && TABLE_SEP_RE.test(sep);
}

function CodeBlock({ lang, code }: { lang: string; code: string }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | undefined>(undefined);

  useEffect(() => () => {
    if (timerRef.current !== undefined) window.clearTimeout(timerRef.current);
  }, []);

  const copy = (): void => {
    void navigator.clipboard?.writeText(code).then(() => {
      setCopied(true);
      if (timerRef.current !== undefined) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = undefined;
        setCopied(false);
      }, 1500);
    }).catch(() => undefined);
  };
  return (
    <div className="code-wrap">
      <div className="code-head row">
        <span className="code-lang s12 mono">{lang || "text"}</span>
        <span className="sp" />
        <button
          type="button"
          className={`code-cp row s12${copied ? " ok" : ""}`}
          style={{ gap: 4 }}
          onClick={copy}
          aria-label={copied ? "Copied code" : "Copy code"}
        >
          <Icon path={copied ? ICONS_EXTRA.check : ICONS_EXTRA.copy} size={12} />
          <span>{copied ? "Copied" : "Copy"}</span>
        </button>
      </div>
      <pre className="raw mono"><code>{code}</code></pre>
    </div>
  );
}

function renderBlocks(chunk: string, keyBase: number): ReactNode[] {
  const lines = chunk.split("\n");
  const out: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i] ?? "";
    if (!line.trim()) { i++; continue; }

    if (HR_RE.test(line)) {
      out.push(<hr key={`${keyBase}-hr-${i}`} className="md-hr" />);
      i++;
      continue;
    }

    const hd = HD_RE.exec(line);
    if (hd) {
      out.push(renderHeading((hd[1] ?? "#").length, hd[2] ?? "", `${keyBase}-h-${i}`));
      i++;
      continue;
    }

    if (isTableStart(lines, i)) {
      const start = i;
      const headers = splitCells(lines[i] ?? "");
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && (lines[i] ?? "").includes("|") && (lines[i] ?? "").trim()) {
        bodyRows.push(splitCells(lines[i] ?? ""));
        i++;
      }
      out.push(
        <div key={`${keyBase}-tbl-${start}`} className="md-table-wrap">
          <table className="md-table">
            <thead>
              <tr>{headers.map((h, ci) => <th key={ci}>{renderInline(h)}</th>)}</tr>
            </thead>
            <tbody>
              {bodyRows.map((row, ri) => (
                <tr key={ri}>
                  {headers.map((_, ci) => <td key={ci}>{renderInline(row[ci] ?? "")}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    if (BQ_RE.test(line)) {
      const start = i;
      const qLines: string[] = [];
      while (i < lines.length) {
        const m = BQ_RE.exec(lines[i] ?? "");
        if (!m) break;
        qLines.push(m[1] ?? "");
        i++;
      }
      out.push(<blockquote key={`${keyBase}-bq-${start}`}>{renderInline(qLines.join("\n"))}</blockquote>);
      continue;
    }

    const listMatch = LIST_ITEM_RE.exec(line);
    if (listMatch) {
      const parsed = parseList(lines, i, indentWidth(listMatch[1] ?? ""));
      out.push(renderListNode(parsed.node, `${keyBase}-list-${i}`));
      i = parsed.nextIdx;
      continue;
    }

    const para: string[] = [];
    const start = i;
    while (i < lines.length) {
      const cur = lines[i] ?? "";
      if (!cur.trim() || LIST_ITEM_RE.test(cur) || HD_RE.test(cur) || BQ_RE.test(cur) || HR_RE.test(cur) || isTableStart(lines, i)) break;
      para.push(cur);
      i++;
    }
    out.push(<p key={`${keyBase}-p-${start}`}>{renderInline(para.join("\n"))}</p>);
  }

  return out;
}

export function Markdown({ text, className = "", live = false }: {
  text: string;
  className?: string;
  live?: boolean;
}) {
  const normalized = text.replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const parts: ReactNode[] = [];
  let buf: string[] = [];
  let inFence = false;
  let fenceLang = "";
  let fenceLines: string[] = [];
  let idx = 0;

  const flushText = (): void => {
    if (buf.length === 0) return;
    parts.push(<Fragment key={`t-${idx++}`}>{renderBlocks(buf.join("\n"), idx)}</Fragment>);
    buf = [];
  };

  for (const line of lines) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith("```")) {
      if (!inFence) {
        flushText();
        inFence = true;
        fenceLang = trimmed.slice(3).trim().split(/\s+/)[0] ?? "";
        fenceLines = [];
      } else {
        parts.push(<CodeBlock key={`c-${idx++}`} lang={fenceLang} code={fenceLines.join("\n")} />);
        inFence = false;
        fenceLang = "";
        fenceLines = [];
      }
    } else if (inFence) {
      fenceLines.push(line);
    } else {
      buf.push(line);
    }
  }

  if (inFence) {
    parts.push(<CodeBlock key={`c-${idx++}`} lang={fenceLang} code={fenceLines.join("\n")} />);
  } else {
    flushText();
  }

  return (
    <div className={`md ${className}`.trim()} aria-live={live ? "polite" : undefined}>
      {parts}
      {live && <span className="stream-cur" aria-hidden="true" />}
    </div>
  );
}
