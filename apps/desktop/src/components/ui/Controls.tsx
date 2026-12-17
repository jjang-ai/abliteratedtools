// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";

export interface DropdownOption<T extends string = string> {
  value: T;
  label: string;
  sublabel?: string;
  badge?: string;
}

interface DropdownProps<T extends string = string> {
  value: T;
  options: Array<DropdownOption<T>>;
  onChange: (value: T) => void;
  ariaLabel?: string;
  placeholder?: string;
  compact?: boolean;
  variant?: "default" | "ghost";
  align?: "left" | "right";
  direction?: "down" | "up";
  width?: number | string;
  disabled?: boolean;
}

export function Dropdown<T extends string = string>({
  value,
  options,
  onChange,
  ariaLabel,
  placeholder = "Select…",
  compact = false,
  variant = "default",
  align = "left",
  direction = "down",
  width = "100%",
  disabled = false,
}: DropdownProps<T>) {
  const [open, setOpen] = useState(false);
  const [focusedIdx, setFocusedIdx] = useState(0);
  const [menuPos, setMenuPos] = useState<{
    top?: number;
    bottom?: number;
    left: number;
    minWidth: number;
    maxHeight: number;
  } | null>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const mountedRef = useRef(true);
  const focusRafRef = useRef<number | null>(null);
  const typeaheadRef = useRef<{ buf: string; timer: ReturnType<typeof setTimeout> | null }>({
    buf: "",
    timer: null,
  });
  const listboxId = useId();
  const selectedIdx = options.findIndex((o) => o.value === value);
  const selected = selectedIdx >= 0 ? options[selectedIdx] : undefined;
  const selectedIdxRef = useRef(selectedIdx);
  selectedIdxRef.current = selectedIdx;

  useEffect(() => {
    if (disabled && open) {
      setOpen(false);
    }
  }, [disabled, open]);

  useEffect(() => {
    if (!open) {
      if (typeaheadRef.current.timer) {
        clearTimeout(typeaheadRef.current.timer);
        typeaheadRef.current.timer = null;
      }
      typeaheadRef.current.buf = "";
    }
  }, [open]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
      if (typeaheadRef.current.timer) clearTimeout(typeaheadRef.current.timer);
    };
  }, []);

  const updatePosition = useCallback(() => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    // Dismiss if the trigger scrolled completely outside the viewport or collapsed
    if (
      (rect.width === 0 && rect.height === 0) ||
      rect.bottom < 0 ||
      rect.top > window.innerHeight ||
      rect.right < 0 ||
      rect.left > window.innerWidth
    ) {
      setOpen(false);
      return;
    }
    const rawZoom =
      typeof window !== "undefined"
        ? parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--ui-zoom"))
        : 1;
    const zoom = Number.isFinite(rawZoom) && rawZoom >= 0.5 && rawZoom <= 2 ? rawZoom : 1;
    const minW = Math.min(
      Math.max(rect.width, Math.round((compact ? 160 : 188) * zoom)),
      Math.max(120, window.innerWidth - 16)
    );
    const estHeight = Math.min(
      Math.round(248 * zoom),
      Math.max(1, options.length) * Math.round(32 * zoom) + 12
    );
    const spaceBelow = window.innerHeight - rect.bottom - 8;
    const spaceAbove = rect.top - 8;
    const openUp =
      direction === "up"
        ? spaceAbove >= Math.min(Math.round(120 * zoom), estHeight) || spaceAbove > spaceBelow
        : spaceBelow < Math.min(Math.round(160 * zoom), estHeight) && spaceAbove > spaceBelow;
    const availSpace = openUp ? spaceAbove : spaceBelow;
    const maxHeight = Math.max(
      Math.round(96 * zoom),
      Math.min(Math.round(240 * zoom), Math.floor(availSpace - 8))
    );

    let left = align === "right" ? rect.right - minW : rect.left;
    left = Math.max(8, Math.min(left, window.innerWidth - minW - 8));

    if (openUp) {
      setMenuPos({ bottom: window.innerHeight - rect.top + 4, left, minWidth: minW, maxHeight });
    } else {
      setMenuPos({ top: rect.bottom + 4, left, minWidth: minW, maxHeight });
    }
  }, [align, compact, direction, options.length]);

  useLayoutEffect(() => {
    if (!open) return;
    setFocusedIdx(selectedIdxRef.current >= 0 ? selectedIdxRef.current : 0);
  }, [open]);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
  }, [open, updatePosition]);

  // Re-clamp horizontal position once the portaled menu measures its true rendered width
  useLayoutEffect(() => {
    if (!open || !menuPos || !menuRef.current || !triggerRef.current) return;
    const actualWidth = menuRef.current.getBoundingClientRect().width;
    const rect = triggerRef.current.getBoundingClientRect();
    let idealLeft = align === "right" ? rect.right - actualWidth : rect.left;
    const clampedLeft = Math.max(8, Math.min(idealLeft, window.innerWidth - actualWidth - 8));
    if (Math.abs(clampedLeft - menuPos.left) > 1) {
      setMenuPos((prev) => (prev ? { ...prev, left: clampedLeft } : prev));
    }
  }, [open, menuPos, align]);

  const restoreTriggerFocus = useCallback(() => {
    if (focusRafRef.current !== null) {
      cancelAnimationFrame(focusRafRef.current);
      focusRafRef.current = null;
    }
    focusRafRef.current = requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      const t = triggerRef.current;
      if (t && document.contains(t) && t.getClientRects().length > 0 && !t.disabled) {
        t.focus();
      }
    });
  }, []);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        rootRef.current &&
        !rootRef.current.contains(target) &&
        (!menuRef.current || !menuRef.current.contains(target))
      ) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setOpen(false);
        restoreTriggerFocus();
      }
    };
    const onResize = () => updatePosition();
    const onScroll = (e: Event) => {
      // Ignore scrolling inside the portaled dropdown menu itself to avoid scroll thrash
      if (menuRef.current && e.target instanceof Node && menuRef.current.contains(e.target)) {
        return;
      }
      updatePosition();
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    window.addEventListener("resize", onResize);
    window.addEventListener("scroll", onScroll, true);
    const mo =
      typeof MutationObserver !== "undefined"
        ? new MutationObserver(() => updatePosition())
        : null;
    mo?.observe(document.documentElement, { attributes: true, attributeFilter: ["style"] });
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey, true);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("scroll", onScroll, true);
      mo?.disconnect();
    };
  }, [open, updatePosition, restoreTriggerFocus]);

  const safeFocusedIdx = options.length > 0 ? Math.min(Math.max(0, focusedIdx), options.length - 1) : 0;

  useEffect(() => {
    if (!open || !menuRef.current) return;
    const item = menuRef.current.querySelectorAll<HTMLButtonElement>('[role="option"]')[safeFocusedIdx];
    item?.scrollIntoView({ block: "nearest" });
  }, [open, safeFocusedIdx]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (disabled || e.nativeEvent.isComposing || e.keyCode === 229) return;
    if (!open) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        setOpen(true);
      }
      return;
    }

    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      e.nativeEvent.stopPropagation();
      setOpen(false);
      restoreTriggerFocus();
    } else if (e.key === "Tab") {
      setOpen(false);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setFocusedIdx((i) => {
        if (!options.length) return 0;
        const clamped = Math.min(Math.max(0, i), options.length - 1);
        return (clamped + 1) % options.length;
      });
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setFocusedIdx((i) => {
        if (!options.length) return 0;
        const clamped = Math.min(Math.max(0, i), options.length - 1);
        return (clamped - 1 + options.length) % options.length;
      });
    } else if (e.key === "Home") {
      e.preventDefault();
      setFocusedIdx(0);
    } else if (e.key === "End") {
      e.preventDefault();
      setFocusedIdx(Math.max(0, options.length - 1));
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      const opt = options[safeFocusedIdx];
      if (opt) {
        onChange(opt.value);
        setOpen(false);
        restoreTriggerFocus();
      } else {
        setOpen(false);
        restoreTriggerFocus();
      }
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && options.length > 0) {
      const ta = typeaheadRef.current;
      if (ta.timer) clearTimeout(ta.timer);
      const nextBuf = `${ta.buf}${e.key.toLowerCase()}`;
      ta.buf = nextBuf;
      ta.timer = setTimeout(() => {
        ta.buf = "";
        ta.timer = null;
      }, 500);
      const startOffset = nextBuf.length === 1 ? (safeFocusedIdx + 1) % options.length : safeFocusedIdx;
      for (let step = 0; step < options.length; step++) {
        const idx = (startOffset + step) % options.length;
        if (options[idx].label.toLowerCase().startsWith(nextBuf)) {
          e.preventDefault();
          setFocusedIdx(idx);
          break;
        }
      }
    }
  };

  return (
    <div ref={rootRef} className="ui-dropdown" style={{ width, minWidth: 0, maxWidth: "100%", position: "relative" }}>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        disabled={disabled}
        className={`ui-dropdown-trigger ${compact ? "compact" : ""} ${variant === "ghost" ? "ui-dropdown-trigger--ghost" : ""} ${open ? "open" : ""}`}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open && options.length > 0 ? listboxId : undefined}
        aria-activedescendant={open && options[safeFocusedIdx] ? `${listboxId}-opt-${safeFocusedIdx}` : undefined}
        onClick={() => !disabled && setOpen((v) => !v)}
        onKeyDown={handleKeyDown}
      >
        <span className="ui-dropdown-label" title={selected ? selected.label : placeholder}>
          {selected ? selected.label : placeholder}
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
        createPortal(
          <div
            ref={menuRef}
            id={listboxId}
            data-dropdown-portal="true"
            role={options.length > 0 ? "listbox" : undefined}
            aria-label={options.length > 0 ? ariaLabel : undefined}
            className="floating-popover ui-dropdown-menu"
            onKeyDown={handleKeyDown}
            style={{
              position: "fixed",
              top: menuPos.top,
              bottom: menuPos.bottom,
              left: menuPos.left,
              minWidth: menuPos.minWidth,
              maxHeight: menuPos.maxHeight,
              maxWidth: "min(calc(360px * var(--ui-zoom, 1)), calc(100vw - 16px))",
              zIndex: 1400,
            }}
          >
            {options.length === 0 ? (
              <div
                role="status"
                className="ui-dropdown-empty"
              >
                No options available
              </div>
            ) : (
              options.map((opt, idx) => {
                const isSel = opt.value === value;
                const isFocused = idx === safeFocusedIdx;
                return (
                  <button
                    key={opt.value}
                    id={`${listboxId}-opt-${idx}`}
                    type="button"
                    role="option"
                    aria-selected={isSel}
                    tabIndex={-1}
                    className={`ui-dropdown-item ${isSel ? "selected" : ""} ${isFocused ? "focused" : ""}`}
                    onMouseEnter={() => setFocusedIdx(idx)}
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => {
                      if (disabled) return;
                      onChange(opt.value);
                      setOpen(false);
                      restoreTriggerFocus();
                    }}
                  >
                    <span style={{ display: "flex", flexDirection: "column", minWidth: 0, gap: 1, flex: 1 }}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                        <span title={opt.label} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}>
                          {opt.label}
                        </span>
                        {opt.badge && (
                          <span className="ui-mini-badge" style={{ flexShrink: 0 }}>
                            {opt.badge}
                          </span>
                        )}
                      </span>
                      {opt.sublabel && (
                        <span
                          className="mono"
                          title={opt.sublabel}
                          style={{
                            fontSize: "var(--fs-2xs)",
                            color: isSel || isFocused ? "var(--ink-secondary)" : "var(--ink-muted)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {opt.sublabel}
                        </span>
                      )}
                    </span>
                    {isSel && <Check size={12} aria-hidden="true" color="var(--accent-gold)" style={{ flexShrink: 0 }} />}
                  </button>
                );
              })
            )}
          </div>,
          document.body
        )}
    </div>
  );
}

interface ToggleSwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  ariaLabel?: string;
  accent?: "gold" | "ok";
  disabled?: boolean;
}

export const ToggleSwitch: React.FC<ToggleSwitchProps> = ({
  checked,
  onChange,
  label,
  description,
  ariaLabel,
  accent = "gold",
  disabled = false,
}) => {
  const switchId = useId();
  const labelId = useId();
  const descId = useId();
  return (
    <div className={`ui-toggle-row ${disabled ? "disabled" : ""}`}>
      {(label || description) && (
        <div style={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0, opacity: disabled ? 0.55 : 1 }}>
          {label && (
            <label id={labelId} htmlFor={switchId} className="ui-toggle-label">
              {label}
            </label>
          )}
          {description && (
            <span id={descId} className="ui-toggle-desc">
              {description}
            </span>
          )}
        </div>
      )}
      <button
        id={switchId}
        type="button"
        role="switch"
        disabled={disabled}
        aria-checked={checked}
        aria-label={ariaLabel ?? (!label ? "Toggle" : undefined)}
        aria-labelledby={label && !ariaLabel ? labelId : undefined}
        aria-describedby={description ? descId : undefined}
        onClick={() => {
          if (!disabled) onChange(!checked);
        }}
        className={`ui-switch ${checked ? `checked ${accent}` : ""}`}
      >
        <span className="ui-switch-thumb" />
      </button>
    </div>
  );
};
