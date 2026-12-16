// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";

export interface ContextMenuItem {
  id: string;
  label?: string;
  shortcut?: string;
  icon?: React.ReactNode;
  danger?: boolean;
  disabled?: boolean;
  divider?: boolean;
  onSelect?: () => void;
}

export interface ContextMenuProps {
  open: boolean;
  x: number;
  y: number;
  items: ContextMenuItem[];
  onClose: () => void;
  ariaLabel?: string;
}

export const ContextMenu: React.FC<ContextMenuProps> = ({
  open,
  x,
  y,
  items,
  onClose,
  ariaLabel = "Context menu",
}) => {
  const menuRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const mountedRef = useRef(true);
  const focusRafRef = useRef<number | null>(null);
  const typeaheadRef = useRef<{ buf: string; timer: ReturnType<typeof setTimeout> | null }>({
    buf: "",
    timer: null,
  });
  const [pos, setPos] = useState({ left: x, top: y });
  const [focusIdx, setFocusIdx] = useState(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
      if (typeaheadRef.current.timer) {
        clearTimeout(typeaheadRef.current.timer);
        typeaheadRef.current.timer = null;
      }
    };
  }, []);

  const scheduleRestorePrevFocus = (prev: HTMLElement | null, onlyIfDropped: boolean) => {
    if (focusRafRef.current !== null) {
      cancelAnimationFrame(focusRafRef.current);
      focusRafRef.current = null;
    }
    if (!prev) return;
    focusRafRef.current = requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      if (onlyIfDropped) {
        const active = document.activeElement as HTMLElement | null;
        if (
          active &&
          active !== document.body &&
          document.contains(active) &&
          !(active as HTMLButtonElement).disabled &&
          active.getClientRects().length > 0
        ) {
          return;
        }
      }
      if (
        document.contains(prev) &&
        !(prev as HTMLButtonElement).disabled &&
        prev.getClientRects().length > 0
      ) {
        prev.focus();
      }
    });
  };

  const hasMenuItems = useMemo(() => items.some((i) => !i.divider), [items]);
  const isOpen = open && hasMenuItems;
  const actionable = useMemo(() => items.filter((i) => !i.divider && !i.disabled), [items]);
  const safeFocusIdx = actionable.length > 0 ? Math.min(focusIdx, actionable.length - 1) : 0;
  const actionableRef = useRef(actionable);
  actionableRef.current = actionable;
  const focusIdxRef = useRef(safeFocusIdx);
  focusIdxRef.current = safeFocusIdx;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const selectAndRestore = (item: ContextMenuItem) => {
    const prev = prevFocusRef.current;
    prevFocusRef.current = null;
    onCloseRef.current();
    item.onSelect?.();
    scheduleRestorePrevFocus(prev, true);
  };
  const selectAndRestoreRef = useRef(selectAndRestore);
  selectAndRestoreRef.current = selectAndRestore;

  itemRefs.current.length = actionable.length;

  useLayoutEffect(() => {
    if (!isOpen || !menuRef.current) return;
    const active = document.activeElement as HTMLElement | null;
    if (active && !menuRef.current.contains(active)) {
      prevFocusRef.current = active;
    }
    const rect = menuRef.current.getBoundingClientRect();
    const pad = 8;
    const left = Math.min(Math.max(pad, x), Math.max(pad, window.innerWidth - rect.width - pad));
    const top = Math.min(Math.max(pad, y), Math.max(pad, window.innerHeight - rect.height - pad));
    setPos({ left, top });
    setFocusIdx(0);
  }, [isOpen, x, y, items.length]);

  // Move real DOM focus onto the highlighted menuitem (or menu container if all items disabled)
  useEffect(() => {
    if (!isOpen) return;
    const btn = itemRefs.current[safeFocusIdx];
    if (btn) {
      btn.focus();
      btn.scrollIntoView({ block: "nearest" });
    } else {
      menuRef.current?.focus();
    }
  }, [isOpen, safeFocusIdx, actionable.length]);

  // Bind global listeners once per open state (no teardown/rebind on hover or arrow keys)
  useEffect(() => {
    if (!isOpen) return;
    const dismissWithRestore = () => {
      onCloseRef.current();
      const prev = prevFocusRef.current;
      prevFocusRef.current = null;
      scheduleRestorePrevFocus(prev, false);
    };
    const onMouseDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        prevFocusRef.current = null;
        onCloseRef.current();
      }
    };
    const onScroll = (e: Event) => {
      if (menuRef.current && e.target instanceof Node && menuRef.current.contains(e.target)) {
        return;
      }
      const prev = prevFocusRef.current;
      prevFocusRef.current = null;
      onCloseRef.current();
      scheduleRestorePrevFocus(prev, true);
    };
    const onResize = () => {
      const prev = prevFocusRef.current;
      prevFocusRef.current = null;
      onCloseRef.current();
      scheduleRestorePrevFocus(prev, true);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      const list = actionableRef.current;
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        dismissWithRestore();
      } else if (e.key === "Tab") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        dismissWithRestore();
      } else if (e.key === "ArrowDown" && list.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        setFocusIdx((i) => {
          const cur = Math.min(Math.max(0, i), list.length - 1);
          return (cur + 1) % list.length;
        });
      } else if (e.key === "ArrowUp" && list.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        setFocusIdx((i) => {
          const cur = Math.min(Math.max(0, i), list.length - 1);
          return (cur - 1 + list.length) % list.length;
        });
      } else if (e.key === "Home" && list.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        setFocusIdx(0);
      } else if (e.key === "End" && list.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        setFocusIdx(list.length - 1);
      } else if ((e.key === "Enter" || e.key === " ") && list[focusIdxRef.current]) {
        e.preventDefault();
        e.stopPropagation();
        selectAndRestoreRef.current(list[focusIdxRef.current]);
      } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && list.length > 0) {
        const ta = typeaheadRef.current;
        if (ta.timer) clearTimeout(ta.timer);
        const nextBuf = `${ta.buf}${e.key.toLowerCase()}`;
        ta.buf = nextBuf;
        ta.timer = setTimeout(() => {
          ta.buf = "";
          ta.timer = null;
        }, 500);
        const curIdx = focusIdxRef.current;
        const startOffset = nextBuf.length === 1 ? (curIdx + 1) % list.length : curIdx;
        for (let step = 0; step < list.length; step++) {
          const idx = (startOffset + step) % list.length;
          const lbl = (list[idx].label ?? "").trim().toLowerCase();
          if (lbl.startsWith(nextBuf)) {
            e.preventDefault();
            e.stopPropagation();
            setFocusIdx(idx);
            break;
          }
        }
      }
    };
    window.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", onResize);
    return () => {
      if (typeaheadRef.current.timer) {
        clearTimeout(typeaheadRef.current.timer);
        typeaheadRef.current.timer = null;
      }
      typeaheadRef.current.buf = "";
      window.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", onResize);
    };
  }, [isOpen]);

  if (!isOpen) return null;

  let actionCounter = -1;
  return createPortal(
    <div
      ref={menuRef}
      role="menu"
      tabIndex={-1}
      aria-label={ariaLabel}
      data-context-menu="true"
      className="ui-context-menu"
      style={{ left: pos.left, top: pos.top }}
    >
      {items.map((item) => {
        if (item.divider) {
          return <div key={item.id} role="separator" className="ui-context-divider" />;
        }
        let myIdx = -1;
        if (!item.disabled) {
          actionCounter += 1;
          myIdx = actionCounter;
        }
        const isFocused = myIdx >= 0 && myIdx === safeFocusIdx;
        return (
          <button
            key={item.id}
            ref={(el) => {
              if (myIdx >= 0) itemRefs.current[myIdx] = el;
            }}
            type="button"
            role="menuitem"
            tabIndex={isFocused ? 0 : -1}
            disabled={item.disabled}
            className={`ui-context-item ${isFocused ? "focused" : ""} ${item.danger ? "danger" : ""}`}
            onMouseEnter={() => {
              if (myIdx >= 0) setFocusIdx(myIdx);
            }}
            onClick={() => {
              if (item.disabled) return;
              selectAndRestore(item);
            }}
          >
            <span className="ui-context-item-left">
              {item.icon && (
                <span className="ui-context-icon" aria-hidden="true">
                  {item.icon}
                </span>
              )}
              <span title={item.label}>{item.label}</span>
            </span>
            {item.shortcut && <span className="ui-context-shortcut mono">{item.shortcut}</span>}
          </button>
        );
      })}
    </div>,
    document.body
  );
};
