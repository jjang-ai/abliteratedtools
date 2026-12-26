// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown, ChevronRight, Code2, Copy, ExternalLink, FileCode, Terminal } from "lucide-react";
import { copyTextToClipboard } from "@/lib/agentSecurity";
import { ipc } from "@/lib/ipc";
import { parseFileReferenceToken } from "@/lib/chatFileLinks";
import {
  classifyDiffLine,
  isHorizontalRuleLine,
  splitMarkdownBlocks,
  splitMarkdownTableCells,
  tokenizeInlineMarkdown,
} from "@/lib/markdownBlocks";

const SHELL_LANGS = new Set(["sh", "bash", "zsh", "shell", "pwsh", "powershell", "curl", "console", "cmd"]);
const DIFF_LANGS = new Set(["diff", "patch"]);
const COLLAPSE_LINE_THRESHOLD = 28;

export type OpenFileRefHandler = (rawPath: string, line?: number, column?: number) => void;

const SAFE_HTTP_URL_RE = /^https?:\/\/[^\s<>"']+$/i;

const ExternalLinkChip: React.FC<{ label: string; target: string }> = ({ label, target }) => {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [opening, setOpening] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const wrapRef = useRef<HTMLSpanElement>(null);
  const dialogRef = useRef<HTMLSpanElement>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useLayoutEffect(() => {
    if (!open || !wrapRef.current) {
      setPos(null);
      return;
    }
    const updatePos = () => {
      const anchor = wrapRef.current;
      if (!anchor) return;
      const rect = anchor.getBoundingClientRect();
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const dialogW = Math.min(340, Math.max(220, vw - 16));
      const dialogH = dialogRef.current?.offsetHeight || 96;
      const left = Math.max(8, Math.min(rect.left, vw - dialogW - 8));
      const belowTop = rect.bottom + 4;
      const top = belowTop + dialogH > vh - 8 && rect.top - dialogH - 4 >= 8 ? rect.top - dialogH - 4 : Math.max(8, Math.min(belowTop, vh - dialogH - 8));
      setPos({ top, left });
    };
    updatePos();
    window.addEventListener("resize", updatePos);
    window.addEventListener("scroll", updatePos, true);
    return () => {
      window.removeEventListener("resize", updatePos);
      window.removeEventListener("scroll", updatePos, true);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const node = e.target as Node;
      if (!wrapRef.current?.contains(node) && !dialogRef.current?.contains(node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setOpen(false);
      }
    };
    const onDismiss = () => setOpen(false);
    document.addEventListener("mousedown", onDown, true);
    document.addEventListener("keydown", onKey, true);
    window.addEventListener("abliterated:dismiss-portals", onDismiss);
    return () => {
      document.removeEventListener("mousedown", onDown, true);
      document.removeEventListener("keydown", onKey, true);
      window.removeEventListener("abliterated:dismiss-portals", onDismiss);
    };
  }, [open]);

  return (
    <span ref={wrapRef} style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
      <button
        type="button"
        className="chat-file-link"
        aria-expanded={open}
        aria-haspopup="dialog"
        title={`External link: ${target} (click to copy or open)`}
        onClick={() => {
          setErrMsg(null);
          setOpen((v) => !v);
        }}
        style={{ color: "var(--accent-gold)" }}
      >
        <ExternalLink size={10} style={{ flexShrink: 0 }} aria-hidden="true" />
        <span>{label}</span>
      </button>
      {open &&
        typeof document !== "undefined" &&
        createPortal(
          <span
            ref={dialogRef}
            role="dialog"
            data-dropdown-portal="true"
            aria-label={`External link options for ${label}`}
            style={{
              position: "fixed",
              left: pos ? pos.left : 8,
              top: pos ? pos.top : 8,
              zIndex: 1450,
              minWidth: 220,
              maxWidth: "min(340px, calc(100vw - 16px))",
              padding: "8px 9px",
              borderRadius: 6,
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              boxShadow: "var(--shadow-popover)",
              display: "flex",
              flexDirection: "column",
              gap: 6,
              visibility: pos ? "visible" : "hidden",
            }}
          >
          <span
            className="mono"
            style={{
              fontSize: "var(--fs-2xs)",
              color: "var(--ink-secondary)",
              wordBreak: "break-all",
              lineHeight: 1.35,
            }}
          >
            {target}
          </span>
          {errMsg && (
            <span style={{ fontSize: "var(--fs-2xs)", color: "var(--sev-high)" }}>{errMsg}</span>
          )}
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <button
              type="button"
              className="code-action-btn"
              onClick={() => {
                void copyTextToClipboard(target).then((ok) => {
                  if (!mountedRef.current) return;
                  if (ok) {
                    setCopied(true);
                    setTimeout(() => {
                      if (mountedRef.current) setCopied(false);
                    }, 1200);
                  } else {
                    setErrMsg("Clipboard copy failed");
                  }
                });
              }}
            >
              {copied ? <Check size={10} aria-hidden="true" /> : <Copy size={10} aria-hidden="true" />}
              <span>{copied ? "Copied" : "Copy URL"}</span>
            </button>
            <button
              type="button"
              className="code-action-btn gold"
              disabled={opening}
              onClick={() => {
                setOpening(true);
                setErrMsg(null);
                void ipc
                  .openUserConfirmedUrl(target)
                  .then(() => {
                    if (mountedRef.current) {
                      setOpening(false);
                      setOpen(false);
                    }
                  })
                  .catch((err) => {
                    if (mountedRef.current) {
                      setOpening(false);
                      setErrMsg(String(err));
                    }
                  });
              }}
            >
              <ExternalLink size={10} aria-hidden="true" />
              <span>{opening ? "Opening…" : "Open in Browser"}</span>
            </button>
          </span>
          </span>,
          document.body
        )}
    </span>
  );
};

function renderInlineEmphasisBody(
  text: string,
  onOpenFileRef?: OpenFileRefHandler
): React.ReactNode {
  if (!text.includes("`") && !text.includes("[")) return text;
  const subTokens = tokenizeInlineMarkdown(text);
  return subTokens.map((tok, idx) => {
    if (tok.kind === "link") {
      const parsed = onOpenFileRef ? parseFileReferenceToken(tok.target) : null;
      if (parsed && onOpenFileRef) {
        const lineSuffix = parsed.line ? `:${parsed.line}` : "";
        return (
          <button
            key={idx}
            type="button"
            className="chat-file-link"
            title={`Open ${parsed.path}${lineSuffix}`}
            aria-label={`Open ${parsed.path}${parsed.line ? ` at line ${parsed.line}` : ""}`}
            onClick={() => onOpenFileRef(parsed.path, parsed.line, parsed.column)}
          >
            <FileCode size={10} style={{ flexShrink: 0 }} aria-hidden="true" />
            <span>{tok.label}</span>
          </button>
        );
      }
      if (SAFE_HTTP_URL_RE.test(tok.target.trim())) {
        return <ExternalLinkChip key={idx} label={tok.label} target={tok.target.trim()} />;
      }
      return (
        <span key={idx} title={tok.target} style={{ color: "var(--ink-secondary)" }}>
          {tok.label}
        </span>
      );
    }
    if (tok.kind === "code") {
      const parsed = onOpenFileRef ? parseFileReferenceToken(tok.text) : null;
      if (parsed && onOpenFileRef) {
        const lineSuffix = parsed.line ? `:${parsed.line}` : "";
        return (
          <button
            key={idx}
            type="button"
            className="chat-file-link"
            title={`Open ${parsed.path}${lineSuffix}`}
            aria-label={`Open ${parsed.path}${parsed.line ? ` at line ${parsed.line}` : ""}`}
            onClick={() => onOpenFileRef(parsed.path, parsed.line, parsed.column)}
          >
            <FileCode size={10} style={{ flexShrink: 0 }} aria-hidden="true" />
            <span>{tok.text}</span>
          </button>
        );
      }
      return (
        <code key={idx} className="inline-code">
          {tok.text}
        </code>
      );
    }
    return <React.Fragment key={idx}>{tok.text}</React.Fragment>;
  });
}

export function renderInlineMarkdown(
  text: string,
  onOpenFileRef?: OpenFileRefHandler
): React.ReactNode {
  const tokens = tokenizeInlineMarkdown(text);
  return tokens.map((tok, i) => {
    if (tok.kind === "link") {
      const parsed = onOpenFileRef ? parseFileReferenceToken(tok.target) : null;
      if (parsed && onOpenFileRef) {
        const lineSuffix = parsed.line ? `:${parsed.line}` : "";
        return (
          <button
            key={i}
            type="button"
            className="chat-file-link"
            title={`Open ${parsed.path}${lineSuffix}`}
            aria-label={`Open ${parsed.path}${parsed.line ? ` at line ${parsed.line}` : ""}`}
            onClick={() => onOpenFileRef(parsed.path, parsed.line, parsed.column)}
          >
            <FileCode size={10} style={{ flexShrink: 0 }} aria-hidden="true" />
            <span>{tok.label}</span>
          </button>
        );
      }
      if (SAFE_HTTP_URL_RE.test(tok.target.trim())) {
        return <ExternalLinkChip key={i} label={tok.label} target={tok.target.trim()} />;
      }
      return (
        <span key={i} title={tok.target} style={{ color: "var(--ink-secondary)" }}>
          {tok.label}
        </span>
      );
    }
    if (tok.kind === "bold") {
      return (
        <strong key={i} style={{ color: "var(--ink-primary)", fontWeight: 600 }}>
          {renderInlineEmphasisBody(tok.text, onOpenFileRef)}
        </strong>
      );
    }
    if (tok.kind === "code") {
      const parsed = onOpenFileRef ? parseFileReferenceToken(tok.text) : null;
      if (parsed && onOpenFileRef) {
        const lineSuffix = parsed.line ? `:${parsed.line}` : "";
        return (
          <button
            key={i}
            type="button"
            className="chat-file-link"
            title={`Open ${parsed.path}${lineSuffix}`}
            aria-label={`Open ${parsed.path}${parsed.line ? ` at line ${parsed.line}` : ""}`}
            onClick={() => onOpenFileRef(parsed.path, parsed.line, parsed.column)}
          >
            <FileCode size={10} style={{ flexShrink: 0 }} aria-hidden="true" />
            <span>{tok.text}</span>
          </button>
        );
      }
      return (
        <code key={i} className="inline-code">
          {tok.text}
        </code>
      );
    }
    if (tok.kind === "italic") {
      return (
        <em key={i} style={{ color: "var(--ink-secondary)", fontStyle: "italic" }}>
          {renderInlineEmphasisBody(tok.text, onOpenFileRef)}
        </em>
      );
    }
    return <React.Fragment key={i}>{tok.text}</React.Fragment>;
  });
}

const CodeBlock: React.FC<{
  lang: string;
  code: string;
  streaming?: boolean;
  onInsertInEditor?: (code: string) => void;
  onSendToTerminal?: (code: string) => void;
}> = React.memo(({ lang, code, streaming = false, onInsertInEditor, onSendToTerminal }) => {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const [expanded, setExpanded] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const focusRafRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const expandToggleBtnRef = useRef<HTMLButtonElement | null>(null);
  const codePreId = useId();
  const langToken = lang.split(/[:\s]/)[0].toLowerCase();
  const isShell = SHELL_LANGS.has(langToken);
  const isDiff = DIFF_LANGS.has(langToken);
  const lines = code.split("\n");
  const isCollapsible = !streaming && lines.length > COLLAPSE_LINE_THRESHOLD;
  const visibleLines = isCollapsible && !expanded ? lines.slice(0, COLLAPSE_LINE_THRESHOLD) : lines;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, []);

  const handleCopy = () => {
    void copyTextToClipboard(code).then((ok) => {
      if (!mountedRef.current) return;
      setCopyState(ok ? "copied" : "failed");
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => {
        copyTimerRef.current = null;
        if (mountedRef.current) setCopyState("idle");
      }, ok ? 1500 : 2200);
    });
  };

  return (
    <div
      style={{
        margin: "5px 0",
        borderRadius: 4,
        border: "1px solid var(--border-hairline)",
        background: "var(--bg-void)",
        overflow: "hidden",
      }}
    >
      <div
        className="mono"
        style={{
          minHeight: "calc(24px * var(--ui-zoom, 1))",
          padding: "3px 7px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 6,
          rowGap: 3,
          background: "var(--bg-elevated)",
          borderBottom: "1px solid var(--border-hairline)",
          fontSize: "var(--fs-2xs)",
          color: "var(--ink-muted)",
        }}
      >
        <span
          style={{
            minWidth: 0,
            flex: "1 1 auto",
            display: "inline-flex",
            alignItems: "center",
            gap: 6,
          }}
        >
          <span
            title={lang || "code"}
            style={{
              minWidth: 0,
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
            }}
          >
            {lang || "code"}
          </span>
          {streaming ? (
            <span style={{ color: "var(--accent-gold)", fontWeight: 600, flexShrink: 0 }}>streaming…</span>
          ) : (
            lines.length > 1 && (
              <span style={{ color: "var(--ink-muted)", flexShrink: 0 }}>{lines.length}L</span>
            )
          )}
        </span>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 3, flexWrap: "wrap", minWidth: 0, maxWidth: "100%" }}>
          {isCollapsible && (
            <button
              ref={expandToggleBtnRef}
              type="button"
              className="code-action-btn"
              aria-expanded={expanded}
              aria-controls={codePreId}
              aria-label={expanded ? "Collapse code block" : `Expand all ${lines.length} lines`}
              onClick={() => setExpanded((v) => !v)}
            >
              {expanded ? (
                <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              ) : (
                <ChevronRight size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              )}
              <span>{expanded ? "Collapse" : `All ${lines.length}L`}</span>
            </button>
          )}
          {isShell && onSendToTerminal && (
            <button
              type="button"
              className="code-action-btn gold"
              aria-label="Stage command in active terminal"
              title="Stage command in active terminal (press Enter to run)"
              onClick={() => onSendToTerminal(code)}
            >
              <Terminal size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>→ Term</span>
            </button>
          )}
          {onInsertInEditor && (
            <button
              type="button"
              className="code-action-btn"
              aria-label="Insert code at active editor cursor"
              title="Insert at cursor"
              onClick={() => onInsertInEditor(code)}
            >
              <Code2 size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Insert</span>
            </button>
          )}
          <button
            type="button"
            className={`code-action-btn ${copyState === "copied" ? "copied" : copyState === "failed" ? "danger" : ""}`}
            aria-label={
              copyState === "copied"
                ? "Code copied"
                : copyState === "failed"
                  ? "Failed to copy code block"
                  : "Copy code block"
            }
            onClick={handleCopy}
          >
            {copyState === "copied" ? (
              <Check size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            ) : (
              <Copy size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            )}
            <span>{copyState === "copied" ? "Copied" : copyState === "failed" ? "Failed" : "Copy"}</span>
          </button>
          <span className="sr-only" role="status" aria-live="polite">
            {copyState === "copied"
              ? "Code copied to clipboard"
              : copyState === "failed"
                ? "Failed to copy code to clipboard"
                : ""}
          </span>
        </div>
      </div>
      <pre
        id={codePreId}
        role="region"
        tabIndex={0}
        aria-label={`${lang || "Code"} block`}
        className="mono"
        style={{
          margin: 0,
          padding: isDiff ? "5px 0" : "7px 8px",
          fontSize: "var(--fs-xs)",
          lineHeight: 1.48,
          color: "var(--ink-primary)",
          overflowX: "auto",
        }}
      >
        {isDiff
          ? visibleLines.map((line, i) => {
              const kind = classifyDiffLine(line);
              return (
                <span key={i} className={`md-diff-line md-diff-${kind}`}>
                  {line || " "}
                </span>
              );
            })
          : visibleLines.join("\n")}
      </pre>
      {isCollapsible && !expanded && (
        <div
          style={{
            padding: "4px 8px",
            borderTop: "1px solid var(--border-hairline)",
            background: "var(--bg-elevated)",
            display: "flex",
            justifyContent: "center",
          }}
        >
          <button
            type="button"
            className="code-action-btn bordered"
            aria-expanded={false}
            aria-controls={codePreId}
            onClick={() => {
              setExpanded(true);
              if (focusRafRef.current !== null) {
                cancelAnimationFrame(focusRafRef.current);
              }
              focusRafRef.current = requestAnimationFrame(() => {
                focusRafRef.current = null;
                if (!mountedRef.current) return;
                const el = expandToggleBtnRef.current;
                if (el && document.contains(el) && !el.disabled && el.getClientRects().length > 0) {
                  el.focus();
                }
              });
            }}
          >
            <ChevronDown size={10} aria-hidden="true" style={{ flexShrink: 0 }} />
            <span>Show all {lines.length} lines ({lines.length - COLLAPSE_LINE_THRESHOLD} more)</span>
          </button>
        </div>
      )}
    </div>
  );
});
CodeBlock.displayName = "CodeBlock";

const MarkdownTextBlock: React.FC<{
  text: string;
  blockIdx: number;
  onOpenFileRef?: OpenFileRefHandler;
}> = React.memo(({ text, blockIdx: idx, onOpenFileRef }) => {
  const lines = text.split("\n");
  const elements: React.ReactNode[] = [];
  let ulBuffer: React.ReactNode[] = [];
  let olBuffer: React.ReactNode[] = [];
  let quoteBuffer: React.ReactNode[] = [];
  let tableBuffer: Array<{ raw: string; cells: string[] }> = [];

  const flushUl = (keyBase: string) => {
    if (ulBuffer.length > 0) {
      elements.push(
        <ul
          key={`ul-${keyBase}`}
          style={{ margin: "2px 0", paddingLeft: 16, display: "flex", flexDirection: "column", gap: 2 }}
        >
          {ulBuffer}
        </ul>
      );
      ulBuffer = [];
    }
  };

  const flushOl = (keyBase: string) => {
    if (olBuffer.length > 0) {
      elements.push(
        <ol
          key={`ol-${keyBase}`}
          style={{ margin: "2px 0", paddingLeft: 18, display: "flex", flexDirection: "column", gap: 2 }}
        >
          {olBuffer}
        </ol>
      );
      olBuffer = [];
    }
  };

  const flushQuote = (keyBase: string) => {
    if (quoteBuffer.length > 0) {
      elements.push(
        <blockquote key={`bq-${keyBase}`} className="md-blockquote">
          {quoteBuffer}
        </blockquote>
      );
      quoteBuffer = [];
    }
  };

  const flushTable = (keyBase: string) => {
    if (tableBuffer.length === 0) return;
    if (tableBuffer.length < 2) {
      elements.push(<div key={`tbl-raw-${keyBase}`}>{renderInlineMarkdown(tableBuffer[0].raw, onOpenFileRef)}</div>);
      tableBuffer = [];
      return;
    }
    const [header, ...rest] = tableBuffer;
    const bodyRows = rest.filter(
      (row) => !row.cells.every((cell) => /^:?-{2,}:?$/.test(cell.trim()))
    );
    elements.push(
      <div
        key={`tbl-${keyBase}`}
        className="ide-table-wrap"
        tabIndex={0}
        role="region"
        aria-label="Markdown table"
        style={{
          margin: "4px 0",
          maxWidth: "100%",
          minWidth: 0,
          background: "var(--bg-canvas)",
          border: "1px solid var(--border-hairline)",
          borderRadius: 4,
          overflowWrap: "normal",
          wordBreak: "normal",
        }}
      >
        <table className="ide-table">
          <thead>
            <tr>
              {header.cells.map((cell, ci) => (
                <th key={ci} scope="col">{renderInlineMarkdown(cell.trim(), onOpenFileRef)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {bodyRows.map((row, ri) => (
              <tr key={ri}>
                {row.cells.map((cell, ci) => (
                  <td key={ci}>{renderInlineMarkdown(cell.trim(), onOpenFileRef)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
    tableBuffer = [];
  };

  const flushAll = (keyBase: string) => {
    flushUl(keyBase);
    flushOl(keyBase);
    flushQuote(keyBase);
    flushTable(keyBase);
  };

  lines.forEach((line, li) => {
    const trimmed = line.trim();
    const tableCells = splitMarkdownTableCells(trimmed);
    if (tableCells) {
      flushUl(`${idx}-${li}`);
      flushOl(`${idx}-${li}`);
      flushQuote(`${idx}-${li}`);
      tableBuffer.push({ raw: line, cells: tableCells });
      return;
    }
    flushTable(`${idx}-${li}`);

    if (trimmed === ">" || trimmed.startsWith("> ")) {
      flushUl(`${idx}-${li}`);
      flushOl(`${idx}-${li}`);
      const quoteText = trimmed.length > 1 ? trimmed.slice(2) : "";
      quoteBuffer.push(
        <div key={li}>
          {quoteText ? renderInlineMarkdown(quoteText, onOpenFileRef) : <span style={{ display: "inline-block", height: 4 }} />}
        </div>
      );
      return;
    }
    flushQuote(`${idx}-${li}`);

    if (isHorizontalRuleLine(trimmed)) {
      flushAll(`${idx}-${li}`);
      elements.push(<hr key={li} className="md-hr" />);
      return;
    }

    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      flushOl(`${idx}-${li}`);
      ulBuffer.push(
        <li key={li} style={{ color: "var(--ink-primary)" }}>
          {renderInlineMarkdown(trimmed.slice(2), onOpenFileRef)}
        </li>
      );
      return;
    }
    const olMatch = /^\d+\.\s+(.+)$/.exec(trimmed);
    if (olMatch) {
      flushUl(`${idx}-${li}`);
      olBuffer.push(
        <li key={li} style={{ color: "var(--ink-primary)" }}>
          {renderInlineMarkdown(olMatch[1], onOpenFileRef)}
        </li>
      );
      return;
    }
    flushAll(`${idx}-${li}`);

    if (!trimmed) {
      elements.push(<div key={li} style={{ height: 3 }} />);
      return;
    }
    const hSubMatch = /^(#{3,6})\s+(.+)$/.exec(trimmed);
    if (hSubMatch) {
      const level = hSubMatch[1].length;
      elements.push(
        <h4
          key={li}
          style={{
            margin: level === 3 ? "5px 0 1px" : "4px 0 1px",
            fontWeight: level === 3 ? 700 : 600,
            fontSize: level === 3 ? "var(--fs-md)" : "var(--fs-sm)",
            color: level <= 4 ? "var(--ink-primary)" : "var(--ink-secondary)",
          }}
        >
          {renderInlineMarkdown(hSubMatch[2], onOpenFileRef)}
        </h4>
      );
      return;
    }
    if (trimmed.startsWith("## ") || trimmed.startsWith("# ")) {
      const heading = trimmed.replace(/^#+\s+/, "");
      elements.push(
        <h3
          key={li}
          style={{
            margin: "6px 0 2px",
            fontWeight: 700,
            fontSize: "var(--fs-md)",
            color: "var(--accent-gold)",
            fontFamily: "var(--font-display)",
          }}
        >
          {renderInlineMarkdown(heading, onOpenFileRef)}
        </h3>
      );
      return;
    }
    elements.push(<div key={li}>{renderInlineMarkdown(line, onOpenFileRef)}</div>);
  });
  flushAll(`${idx}-end`);

  return <>{elements}</>;
});
MarkdownTextBlock.displayName = "MarkdownTextBlock";

export interface RichMarkdownProps {
  content: string;
  onInsertInEditor?: (code: string) => void;
  onSendToTerminal?: (code: string) => void;
  onOpenFileRef?: OpenFileRefHandler;
}

export const RichMarkdown: React.FC<RichMarkdownProps> = React.memo(({
  content,
  onInsertInEditor,
  onSendToTerminal,
  onOpenFileRef,
}) => {
  if (!content) return null;

  const blocks = splitMarkdownBlocks(content);

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        gap: 4,
        fontSize: "var(--fs-base)",
        lineHeight: 1.55,
        minWidth: 0,
        overflowWrap: "anywhere",
        wordBreak: "break-word",
      }}
    >
      {blocks.map((block, idx) => {
        if (block.kind === "code") {
          return (
            <CodeBlock
              key={idx}
              lang={block.lang}
              code={block.code}
              streaming={block.streaming}
              onInsertInEditor={onInsertInEditor}
              onSendToTerminal={onSendToTerminal}
            />
          );
        }
        return (
          <MarkdownTextBlock
            key={idx}
            blockIdx={idx}
            text={block.text}
            onOpenFileRef={onOpenFileRef}
          />
        );
      })}
    </div>
  );
});
RichMarkdown.displayName = "RichMarkdown";
