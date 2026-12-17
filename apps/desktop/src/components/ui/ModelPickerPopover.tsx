// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, Eye, Search, Star, X } from "lucide-react";
import type { RemoteModelDescriptor } from "@abliterated/contracts";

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
  const containerRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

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

  useEffect(() => {
    setActiveIdx(0);
  }, [query, open, providerId]);

  useEffect(() => {
    if (!open) return;
    const raf = requestAnimationFrame(() => {
      searchInputRef.current?.focus();
    });
    const onDocPointer = (e: MouseEvent) => {
      if (!containerRef.current?.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onDocKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDocPointer);
    document.addEventListener("keydown", onDocKey);
    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener("mousedown", onDocPointer);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [open]);

  const currentModel = models.find((m) => m.id === value);
  const triggerLabel = currentModel ? currentModel.label || currentModel.id : value || placeholder;

  const commitSelection = (modelId: string) => {
    onChange(modelId);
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
        className={`custom-select-trigger${compact ? " compact" : ""}`}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        title={currentModel ? `${currentModel.id} (${Math.round((currentModel.contextLength || 0) / 1024)}k ctx)` : triggerLabel}
        onClick={() => setOpen((v) => !v)}
        style={{ width: "100%", maxWidth: compact ? 230 : undefined }}
      >
        <span
          style={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
            minWidth: 0,
            flex: "1 1 auto",
            textAlign: "left",
          }}
        >
          {triggerLabel}
        </span>
        <ChevronDown size={11} aria-hidden="true" style={{ flexShrink: 0, opacity: 0.7 }} />
      </button>

      {open && (
        <div
          role="dialog"
          aria-label="Filter and select model"
          style={{
            position: "absolute",
            bottom: "calc(100% + 4px)",
            left: 0,
            zIndex: 1200,
            width: "min(360px, 86vw)",
            maxHeight: 340,
            display: "flex",
            flexDirection: "column",
            background: "var(--bg-elevated)",
            border: "1px solid var(--border-strong)",
            borderRadius: 8,
            boxShadow: "0 12px 32px rgba(0, 0, 0, 0.45)",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 6,
              padding: "6px 8px",
              borderBottom: "1px solid var(--border-subtle)",
              background: "var(--bg-surface)",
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
              placeholder={`Search ${models.length} models (id, vision, wire)…`}
              aria-label="Filter models"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setActiveIdx((i) => Math.min(Math.max(filteredModels.length - 1, 0), i + 1));
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setActiveIdx((i) => Math.max(0, i - 1));
                } else if (e.key === "Enter") {
                  e.preventDefault();
                  const chosen = filteredModels[activeIdx];
                  if (chosen) commitSelection(chosen.id);
                }
              }}
            />
            {query && (
              <button
                type="button"
                className="icon-btn"
                aria-label="Clear model search"
                onClick={() => setQuery("")}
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
                No models match &ldquo;{query}&rdquo;
              </div>
            ) : (
              filteredModels.map((m, idx) => {
                const isSelected = m.id === value;
                const isActive = idx === activeIdx;
                const isPinned = pinnedSet.has(pinKey(m.id));
                const inPrice = formatPricePerM(m.inputMicroUsdcPerMillion);
                const outPrice = formatPricePerM(m.outputMicroUsdcPerMillion);
                const priceTag = inPrice && outPrice ? `${inPrice}/${outPrice}` : null;
                return (
                  <div
                    key={m.id}
                    role="option"
                    aria-selected={isSelected}
                    onMouseEnter={() => setActiveIdx(idx)}
                    onClick={() => commitSelection(m.id)}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                      padding: "6px 7px",
                      borderRadius: 5,
                      cursor: "pointer",
                      background: isSelected
                        ? "color-mix(in srgb, var(--accent) 16%, transparent)"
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
                        color: isPinned ? "var(--accent)" : "var(--ink-muted)",
                        opacity: isPinned ? 1 : 0.5,
                        flexShrink: 0,
                        padding: 2,
                      }}
                    >
                      <Star size={11} fill={isPinned ? "currentColor" : "none"} aria-hidden="true" />
                    </button>
                    <div style={{ minWidth: 0, flex: "1 1 auto", display: "flex", flexDirection: "column", gap: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                        <span
                          style={{
                            fontSize: "var(--fs-xs)",
                            fontWeight: isSelected ? 600 : 500,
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
                          <span className="tag-pill" style={{ fontSize: 9, padding: "0 4px" }}>
                            PAUSED
                          </span>
                        )}
                      </div>
                      <div
                        style={{
                          fontSize: 10,
                          color: "var(--ink-muted)",
                          display: "flex",
                          alignItems: "center",
                          gap: 6,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        <span>{Math.round((m.contextLength || 0) / 1024)}k ctx</span>
                        <span>· {m.recommendedWireFormat ?? "chat"}</span>
                        {priceTag && <span>· {priceTag}/M</span>}
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
};
