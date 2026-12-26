// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ChevronDown, Eye, Search, Star, X } from "lucide-react";
import type { RemoteModelDescriptor } from "@abliterated/contracts";
import { isImeComposing } from "@/lib/ime";

const PINNED_MODELS_STORAGE_KEY = "abliterated.pinnedModels.v1";

function loadPinnedModels(): string[] {
  try {
    const raw = localStorage.getItem(PINNED_MODELS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((x): x is string => typeof x === "string" && x.trim().length > 0).slice(0, 80);
  } catch {
    return [];
  }
}

function savePinnedModels(keys: string[]): void {
  try {
    localStorage.setItem(PINNED_MODELS_STORAGE_KEY, JSON.stringify(keys.slice(0, 80)));
  } catch {
    // ignore storage quota errors
  }
}

function formatPricePerM(microUsdc?: number | null): string | null {
  if (microUsdc === null || microUsdc === undefined || microUsdc < 0) return null;
  if (microUsdc === 0) return "free";
  const usd = microUsdc / 1_000_000;
  return usd >= 1 ? `$${usd.toFixed(2)}` : `$${usd.toFixed(3)}`;
}

function isImeComposingEvent(e: React.KeyboardEvent): boolean {
  const native = e.nativeEvent as KeyboardEvent & { isComposing?: boolean; keyCode?: number };
  return Boolean(native.isComposing || native.keyCode === 229 || e.key === "Process");
}

interface PopoverPos {
  top?: number;
  bottom?: number;
  left: number;
  width: number;
  maxHeight: number;
}

export interface ModelPickerPopoverProps {
  providerId: string;
  models: RemoteModelDescriptor[];
  value: string;
  onChange: (modelId: string) => void;
  ariaLabel?: string;
  compact?: boolean;
  disabled?: boolean;
  placeholder?: string;
}

export const ModelPickerPopover: React.FC<ModelPickerPopoverProps> = ({
  providerId,
  models,
  value,
  onChange,
  ariaLabel = "Select model",
  compact = false,
  disabled = false,
  placeholder = "Select model…",
}) => {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const [pinnedKeys, setPinnedKeys] = useState<string[]>(() => loadPinnedModels());
  const [menuPos, setMenuPos] = useState<PopoverPos | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const optionRefs = useRef<Array<HTMLDivElement | null>>([]);

  const pinKey = (id: string) => `${providerId}::${id}`;
  const pinnedSet = useMemo(() => new Set(pinnedKeys), [pinnedKeys]);

  const togglePin = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    e.preventDefault();
    const k = pinKey(id);
    setPinnedKeys((prev) => {
      const next = prev.includes(k) ? prev.filter((x) => x !== k) : [k, ...prev];
      savePinnedModels(next);
      return next;
    });
  };

  const filteredModels = useMemo(() => {
    const q = query.trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    const matched = models.filter((m) => {
      if (tokens.length === 0) return true;
      const haystack = [
        m.id,
        m.label,
        m.recommendedWireFormat ?? "",
        m.reasoningParser ?? "",
        m.imageInput ? "vision image multimodal" : "",
        m.ready ? "ready live" : "paused unavailable",
      ]
        .join(" ")
        .toLowerCase();
      return tokens.every((t) => haystack.includes(t));
    });
    // Sort pinned favorites first, then ready before paused, preserving catalog order otherwise
    return [...matched].sort((a, b) => {
      const ap = pinnedSet.has(pinKey(a.id)) ? 0 : 1;
      const bp = pinnedSet.has(pinKey(b.id)) ? 0 : 1;
      if (ap !== bp) return ap - bp;
      const ar = a.ready ? 0 : 1;
      const br = b.ready ? 0 : 1;
      return ar - br;
    });
  }, [models, query, pinnedSet, providerId]);

  const safeActiveIdx = filteredModels.length === 0 ? -1 : Math.min(Math.max(0, activeIdx), filteredModels.length - 1);

  const computeMenuPosition = useCallback(() => {
    const rect = triggerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const pad = 8;
    const desiredWidth = Math.min(360, Math.max(rect.width, 260), Math.max(180, vw - pad * 2));
    const left = Math.round(Math.max(pad, Math.min(rect.left, vw - desiredWidth - pad)));
    const width = Math.round(desiredWidth);
    const spaceBelow = vh - rect.bottom - pad - 4;
    const spaceAbove = rect.top - pad - 4;
    const openDown = spaceBelow >= 220 || spaceBelow >= spaceAbove;
    const nextPos: PopoverPos = openDown
      ? {
          top: Math.round(rect.bottom + 4),
          left,
          width,
          maxHeight: Math.max(140, Math.min(340, Math.floor(spaceBelow))),
        }
      : {
          bottom: Math.round(vh - rect.top + 4),
          left,
          width,
          maxHeight: Math.max(140, Math.min(340, Math.floor(spaceAbove))),
        };
    setMenuPos((prev) =>
      prev &&
      prev.top === nextPos.top &&
      prev.bottom === nextPos.bottom &&
      prev.left === nextPos.left &&
      prev.width === nextPos.width &&
      prev.maxHeight === nextPos.maxHeight
        ? prev
        : nextPos
    );
  }, []);

  useEffect(() => {
    if (disabled && open) {
      setOpen(false);
    }
  }, [disabled, open]);

  useEffect(() => {
    if (!open) {
      setQuery("");
    }
  }, [open]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query, open, providerId]);

  useEffect(() => {
    if (activeIdx >= filteredModels.length && filteredModels.length > 0) {
      setActiveIdx(filteredModels.length - 1);
    }
  }, [filteredModels.length, activeIdx]);

  useEffect(() => {
    if (!open || disabled || safeActiveIdx < 0) return;
    const el = optionRefs.current[safeActiveIdx];
    el?.scrollIntoView({ block: "nearest" });
  }, [open, disabled, safeActiveIdx]);

  useLayoutEffect(() => {
    if (!open || disabled) {
      setMenuPos(null);
      return;
    }
    computeMenuPosition();
    const onResize = () => computeMenuPosition();
    const onScroll = (e: Event) => {
      if (menuRef.current && e.target instanceof Node && menuRef.current.contains(e.target)) {
        return;
      }
      computeMenuPosition();
    };
    window.addEventListener("resize", onResize);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      window.removeEventListener("resize", onResize);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [open, disabled, computeMenuPosition]);

  useEffect(() => {
    if (!open || disabled) return;
    const raf = requestAnimationFrame(() => {
      searchInputRef.current?.focus();
    });
    const onDocPointer = (e: MouseEvent) => {
      const target = e.target as Node;
      if (containerRef.current?.contains(target) || menuRef.current?.contains(target)) {
        return;
      }
      setOpen(false);
    };
    // Capture-phase Escape prevents parent popovers (e.g., #agent-config-panel) from closing too!
    const onWinKeyCapture = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (isImeComposing(e)) return;
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    const onDismiss = () => setOpen(false);
    document.addEventListener("mousedown", onDocPointer);
    window.addEventListener("keydown", onWinKeyCapture, true);
    window.addEventListener("abliterated:dismiss-portals", onDismiss);
    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener("mousedown", onDocPointer);
      window.removeEventListener("keydown", onWinKeyCapture, true);
      window.removeEventListener("abliterated:dismiss-portals", onDismiss);
    };
  }, [open, disabled]);

  const currentModel = models.find((m) => m.id === value);
  const triggerLabel = currentModel ? currentModel.label || currentModel.id : value || placeholder;

  const commitSelection = (model: RemoteModelDescriptor) => {
    if (!model.ready) return;
    onChange(model.id);
    setOpen(false);
    setQuery("");
    triggerRef.current?.focus();
  };

  return (
    <div ref={containerRef} style={{ position: "relative", minWidth: 0, flex: compact ? "0 1 auto" : "1 1 auto" }}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        className={`ui-dropdown-trigger${compact ? " compact" : ""}${open ? " open" : ""}`}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        title={currentModel ? `${currentModel.id} (${Math.round((currentModel.contextLength || 0) / 1024)}k ctx)` : triggerLabel}
        onClick={() => setOpen((v) => !v)}
        style={{ width: "100%", maxWidth: compact ? 230 : undefined }}
      >
        <span className="ui-dropdown-label" title={triggerLabel}>
          {triggerLabel}
        </span>
        <ChevronDown
          size={compact ? 11 : 12}
          aria-hidden="true"
          style={{
            flexShrink: 0,
            color: "var(--ink-muted)",
            transform: open ? "rotate(180deg)" : "none",
            transition: "transform 0.12s ease",
          }}
        />
      </button>

      {open &&
        !disabled &&
        menuPos &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={menuRef}
            data-dropdown-portal="true"
            role="region"
            aria-label="Filter and select model"
            className="floating-popover"
            style={{
              position: "fixed",
              top: menuPos.top,
              bottom: menuPos.bottom,
              left: menuPos.left,
              width: menuPos.width,
              maxHeight: menuPos.maxHeight,
              zIndex: 1450,
              display: "flex",
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 6,
                padding: "6px 8px",
                borderBottom: "1px solid var(--border-hairline)",
                background: "var(--bg-surface)",
                flexShrink: 0,
              }}
            >
              <Search size={12} aria-hidden="true" style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
              <input
                ref={searchInputRef}
                type="text"
                className="field-input"
                style={{
                  flex: "1 1 auto",
                  border: "none",
                  background: "transparent",
                  padding: "2px 0",
                  fontSize: "var(--fs-xs)",
                  outline: "none",
                }}
                placeholder={`Search ${models.length} models…`}
                aria-label="Filter models"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (isImeComposingEvent(e)) return;
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    setActiveIdx((i) => Math.min(Math.max(filteredModels.length - 1, 0), i + 1));
                  } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    setActiveIdx((i) => Math.max(0, i - 1));
                  } else if (e.key === "Enter") {
                    e.preventDefault();
                    const chosen = safeActiveIdx >= 0 ? filteredModels[safeActiveIdx] : undefined;
                    if (chosen && chosen.ready) commitSelection(chosen);
                  }
                }}
              />
              {query && (
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="Clear model search"
                  onClick={() => {
                    setQuery("");
                    searchInputRef.current?.focus();
                  }}
                >
                  <X size={11} aria-hidden="true" />
                </button>
              )}
            </div>

            <div
              role="listbox"
              aria-label={ariaLabel}
              style={{
                overflowY: "auto",
                padding: 4,
                display: "flex",
                flexDirection: "column",
                gap: 2,
              }}
            >
              {filteredModels.length === 0 ? (
                <div style={{ padding: "12px 10px", color: "var(--ink-muted)", fontSize: "var(--fs-xs)", textAlign: "center" }}>
                  {query.trim() ? `No models match “${query.trim()}”` : "No models available for this provider"}
                </div>
              ) : (
                filteredModels.map((m, idx) => {
                  const isSelected = m.id === value;
                  const isActive = idx === safeActiveIdx;
                  const isPinned = pinnedSet.has(pinKey(m.id));
                  const inPrice = formatPricePerM(m.inputMicroUsdcPerMillion);
                  const outPrice = formatPricePerM(m.outputMicroUsdcPerMillion);
                  const priceTag = inPrice && outPrice ? `${inPrice}/${outPrice}` : null;
                  return (
                    <div
                      key={m.id}
                      ref={(el) => {
                        optionRefs.current[idx] = el;
                      }}
                      onMouseEnter={() => setActiveIdx(idx)}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 4,
                        padding: "4px 6px",
                        borderRadius: 5,
                        background: isSelected
                          ? "var(--accent-gold-wash)"
                          : isActive
                            ? "var(--bg-hover)"
                            : "transparent",
                        opacity: m.ready ? 1 : 0.62,
                      }}
                    >
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={isPinned ? `Unpin ${m.label || m.id}` : `Pin ${m.label || m.id}`}
                        title={isPinned ? "Unpin favorite" : "Pin to top"}
                        onClick={(e) => togglePin(m.id, e)}
                        style={{
                          color: isPinned ? "var(--accent-gold)" : "var(--ink-muted)",
                          opacity: isPinned ? 1 : 0.55,
                          flexShrink: 0,
                          padding: 2,
                        }}
                      >
                        <Star size={11} fill={isPinned ? "currentColor" : "none"} aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        role="option"
                        aria-selected={isSelected}
                        aria-disabled={!m.ready}
                        disabled={!m.ready}
                        tabIndex={-1}
                        onClick={() => commitSelection(m)}
                        title={m.ready ? m.id : `${m.id} is currently paused / unavailable`}
                        style={{
                          minWidth: 0,
                          flex: "1 1 auto",
                          display: "flex",
                          flexDirection: "column",
                          gap: 1,
                          background: "transparent",
                          border: "none",
                          padding: "2px 2px",
                          textAlign: "left",
                          cursor: m.ready ? "pointer" : "not-allowed",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                          <span
                            style={{
                              fontSize: "var(--fs-xs)",
                              fontWeight: 500,
                              color: "var(--ink-primary)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {m.label || m.id}
                          </span>
                          {m.imageInput && (
                            <span title="Supports image / vision input" style={{ color: "var(--ink-muted)", display: "inline-flex" }}>
                              <Eye size={10} aria-hidden="true" />
                            </span>
                          )}
                          {!m.ready && (
                            <span className="ui-mini-badge" style={{ fontSize: 9 }}>
                              Paused
                            </span>
                          )}
                        </div>
                        <div
                          style={{
                            fontSize: 10,
                            color: "var(--ink-muted)",
                            display: "flex",
                            alignItems: "center",
                            gap: 8,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          <span className="mono">{Math.round((m.contextLength || 0) / 1024)}k context</span>
                          <span>{m.recommendedWireFormat ?? "chat"}</span>
                          {priceTag && <span className="mono">{priceTag}/M</span>}
                        </div>
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          </div>,
          document.body
        )}
    </div>
  );
};
