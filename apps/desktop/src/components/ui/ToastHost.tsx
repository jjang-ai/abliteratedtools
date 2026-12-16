// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { useWorkbenchStore, type ToastItem } from "@/stores/useWorkbenchStore";

const ToastCard: React.FC<{
  toast: ToastItem;
  reducedMotion: boolean;
  dismissBtnRef: (el: HTMLButtonElement | null) => void;
  onDismiss: (opts?: { fromAction?: boolean; fromTimer?: boolean }) => void;
}> = ({ toast, reducedMotion, dismissBtnRef, onDismiss }) => {
  const remainingRef = useRef<number>(toast.durationMs || 3800);
  const startedAtRef = useRef<number>(Date.now());
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hoveredRef = useRef(false);
  const focusedRef = useRef(false);
  const pausedRef = useRef(false);
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  const schedule = () => {
    if (timerRef.current !== null) clearTimeout(timerRef.current);
    const ms = Math.max(250, remainingRef.current);
    startedAtRef.current = Date.now();
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      onDismissRef.current({ fromTimer: true });
    }, ms);
  };

  const syncPauseState = () => {
    const shouldPause = hoveredRef.current || focusedRef.current;
    if (shouldPause && !pausedRef.current) {
      pausedRef.current = true;
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
        const elapsed = Date.now() - startedAtRef.current;
        remainingRef.current = Math.max(600, remainingRef.current - elapsed);
      }
    } else if (!shouldPause && pausedRef.current) {
      pausedRef.current = false;
      schedule();
    }
  };

  useEffect(() => {
    schedule();
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, [toast.id]);

  const accent =
    toast.kind === "error"
      ? "var(--sev-critical)"
      : toast.kind === "warning"
        ? "var(--sev-medium)"
        : toast.kind === "success"
          ? "var(--sev-ok)"
          : "var(--accent-gold)";

  return (
    <div
      className="toast-card"
      role={toast.kind === "error" || toast.kind === "warning" ? "alert" : "status"}
      aria-atomic="true"
      onMouseEnter={() => {
        hoveredRef.current = true;
        syncPauseState();
      }}
      onMouseLeave={() => {
        hoveredRef.current = false;
        syncPauseState();
      }}
      onFocusCapture={() => {
        focusedRef.current = true;
        syncPauseState();
      }}
      onBlurCapture={(e) => {
        if (e.relatedTarget instanceof Node && e.currentTarget.contains(e.relatedTarget)) {
          return;
        }
        focusedRef.current = false;
        syncPauseState();
      }}
      style={{
        pointerEvents: "auto",
        flexShrink: 0,
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 8,
        padding: "7px 10px",
        borderRadius: 5,
        background: "var(--bg-elevated)",
        borderTop: "1px solid var(--border-strong)",
        borderRight: "1px solid var(--border-strong)",
        borderBottom: "1px solid var(--border-strong)",
        borderLeft: `2.5px solid ${accent}`,
        boxShadow: "var(--shadow-popover)",
        fontSize: "var(--fs-sm)",
        color: "var(--ink-primary)",
        animation: reducedMotion ? undefined : "popIn 0.12s cubic-bezier(0.2, 0, 0, 1)",
      }}
    >
      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
        {toast.kind === "error" || toast.kind === "warning" ? (
          <AlertTriangle size={12} aria-hidden="true" color={accent} style={{ flexShrink: 0 }} />
        ) : toast.kind === "success" ? (
          <CheckCircle2 size={12} aria-hidden="true" color={accent} style={{ flexShrink: 0 }} />
        ) : (
          <Info size={12} aria-hidden="true" color={accent} style={{ flexShrink: 0 }} />
        )}
        <span style={{ minWidth: 0, overflowWrap: "anywhere", wordBreak: "break-word" }}>
          {toast.message}
        </span>
      </span>
      {toast.actionLabel && toast.onAction && (
        <button
          type="button"
          className="pill-btn"
          style={{
            padding: "2px 7px",
            fontSize: "var(--fs-xs)",
            flexShrink: 0,
            borderColor: accent,
          }}
          onClick={() => {
            try {
              toast.onAction?.();
            } finally {
              onDismiss({ fromAction: true });
            }
          }}
        >
          {toast.actionLabel}
        </button>
      )}
      <button
        ref={dismissBtnRef}
        type="button"
        className="icon-btn"
        style={{ width: "calc(18px * var(--ui-zoom, 1))", height: "calc(18px * var(--ui-zoom, 1))", flexShrink: 0 }}
        onClick={() => onDismiss()}
        aria-label={`Dismiss notification: ${toast.message.slice(0, 80)}`}
      >
        <X size={11} aria-hidden="true" />
      </button>
    </div>
  );
};

export const ToastHost: React.FC = () => {
  const { toasts, dismissToast, settings } = useWorkbenchStore(
    useShallow((s) => ({
      toasts: s.toasts,
      dismissToast: s.dismissToast,
      settings: s.settings,
    }))
  );
  const regionRef = useRef<HTMLDivElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const hadFocusInRegionRef = useRef(false);
  const dismissRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const mountedRef = useRef(true);
  const focusRafRef = useRef<number | null>(null);
  const [isOverflowing, setIsOverflowing] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (focusRafRef.current !== null) {
        cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, []);

  const canFocus = (el: HTMLElement | null | undefined): el is HTMLElement =>
    Boolean(
      el &&
        el !== document.body &&
        document.contains(el) &&
        el.getClientRects().length > 0 &&
        !(el as HTMLButtonElement).disabled
    );

  const restorePriorOrTab = (prev: HTMLElement | null) => {
    if (canFocus(prev)) {
      prev.focus();
      return;
    }
    const fallback = document.querySelector<HTMLElement>(
      '.tab-item-btn[aria-selected="true"], .workbench-area button:not(:disabled), .titlebar button:not(:disabled)'
    );
    if (canFocus(fallback)) {
      fallback.focus();
    }
  };

  const scheduleFocus = (fn: () => void) => {
    if (focusRafRef.current !== null) {
      cancelAnimationFrame(focusRafRef.current);
      focusRafRef.current = null;
    }
    focusRafRef.current = requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      fn();
    });
  };

  useEffect(() => {
    if (hadFocusInRegionRef.current) {
      const ae = document.activeElement as HTMLElement | null;
      const focusDropped = !canFocus(ae);
      if (focusDropped) {
        if (toasts.length > 0) {
          const ids = toasts.map((t) => t.id);
          scheduleFocus(() => {
            for (const id of ids) {
              const btn = dismissRefs.current[id];
              if (canFocus(btn)) {
                btn.focus();
                return;
              }
            }
            hadFocusInRegionRef.current = false;
            const prev = prevFocusRef.current;
            prevFocusRef.current = null;
            restorePriorOrTab(prev);
          });
          return;
        }
        hadFocusInRegionRef.current = false;
        const prev = prevFocusRef.current;
        prevFocusRef.current = null;
        setIsOverflowing(false);
        scheduleFocus(() => restorePriorOrTab(prev));
        return;
      }
    }
    if (toasts.length === 0) {
      hadFocusInRegionRef.current = false;
      prevFocusRef.current = null;
      setIsOverflowing(false);
    }
  }, [toasts]);

  useLayoutEffect(() => {
    const el = regionRef.current;
    if (!el || toasts.length === 0) {
      setIsOverflowing(false);
      return;
    }
    const measure = () => {
      const node = regionRef.current;
      if (!node) return;
      setIsOverflowing(node.scrollHeight > node.clientHeight + 1);
    };
    measure();
    window.addEventListener("resize", measure);
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    ro?.observe(el);
    return () => {
      window.removeEventListener("resize", measure);
      ro?.disconnect();
    };
  }, [toasts, settings.uiZoom]);

  if (toasts.length === 0) return null;

  const effectiveReducedMotion =
    settings.reducedMotion ||
    (typeof window !== "undefined" &&
      Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches));

  return (
    <div
      ref={regionRef}
      role="region"
      tabIndex={isOverflowing ? 0 : undefined}
      aria-label="Notifications"
      onFocusCapture={(e) => {
        hadFocusInRegionRef.current = true;
        const rel = e.relatedTarget;
        if (rel instanceof HTMLElement && rel !== document.body && !regionRef.current?.contains(rel)) {
          prevFocusRef.current = rel;
        }
      }}
      onBlurCapture={(e) => {
        const rel = e.relatedTarget;
        if (rel instanceof HTMLElement && !regionRef.current?.contains(rel)) {
          hadFocusInRegionRef.current = false;
        }
      }}
      onMouseDownCapture={() => {
        const active = document.activeElement;
        if (active instanceof HTMLElement && active !== document.body && !regionRef.current?.contains(active)) {
          prevFocusRef.current = active;
        }
      }}
      style={{
        position: "fixed",
        right: 9,
        bottom: "calc(22px * var(--ui-zoom, 1) + 7px)",
        zIndex: 1200,
        display: "flex",
        flexDirection: "column",
        gap: 6,
        padding: 3,
        borderRadius: 6,
        maxWidth: "min(calc(366px * var(--ui-zoom, 1)), calc(100vw - 18px))",
        maxHeight: "calc(100vh - (64px * var(--ui-zoom, 1) + 18px))",
        overflowY: "auto",
        pointerEvents: isOverflowing ? "auto" : "none",
      }}
    >
      {toasts.map((t, idx) => (
        <ToastCard
          key={t.id}
          toast={t}
          reducedMotion={effectiveReducedMotion}
          dismissBtnRef={(el) => {
            if (el) dismissRefs.current[t.id] = el;
            else delete dismissRefs.current[t.id];
          }}
          onDismiss={(opts) => {
            if (opts?.fromAction) {
              hadFocusInRegionRef.current = false;
              prevFocusRef.current = null;
              dismissToast(t.id);
              scheduleFocus(() => {
                const active = document.activeElement as HTMLElement | null;
                if (!canFocus(active)) {
                  restorePriorOrTab(null);
                }
              });
              return;
            }
            if (opts?.fromTimer) {
              dismissToast(t.id);
              return;
            }
            const remaining = toasts.filter((item) => item.id !== t.id);
            const neighbor = remaining[Math.min(idx, remaining.length - 1)];
            const prevSnapshot = prevFocusRef.current;
            if (!neighbor) {
              hadFocusInRegionRef.current = false;
              prevFocusRef.current = null;
            }
            dismissToast(t.id);
            if (neighbor) {
              scheduleFocus(() => {
                const nextBtn = dismissRefs.current[neighbor.id];
                if (canFocus(nextBtn)) {
                  nextBtn.focus();
                  return;
                }
                hadFocusInRegionRef.current = false;
                const fallbackPrev = prevFocusRef.current ?? prevSnapshot;
                prevFocusRef.current = null;
                restorePriorOrTab(fallbackPrev);
              });
            } else {
              scheduleFocus(() => {
                restorePriorOrTab(prevSnapshot);
              });
            }
          }}
        />
      ))}
    </div>
  );
};
