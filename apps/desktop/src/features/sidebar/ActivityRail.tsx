// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import React, { useState } from "react";
import { useShallow } from "zustand/react/shallow";
import {
  Activity,
  Cpu,
  Crosshair,
  Files,
  GitBranch,
  Globe,
  Layers,
  Palette,
  Radar,
  RotateCcw,
  Search,
  Settings,
  Sparkles,
} from "lucide-react";
import { THEMES } from "@abliterated/theme";
import type { ActivityViewId, ThemeId } from "@abliterated/contracts";
import { ContextMenu, type ContextMenuItem } from "@/components/ui/ContextMenu";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { formatChordForDisplay, resolveChord, type KeybindingActionId } from "@/lib/keybindings";
import type { I18nKey } from "@/lib/i18n";
import { useI18n } from "@/hooks/useI18n";

const CORE_RAIL_ITEMS: Array<{
  id: ActivityViewId;
  labelKey?: I18nKey;
  fallbackLabel?: string;
  actionId?: KeybindingActionId;
  Icon: React.FC<{ size?: number; "aria-hidden"?: boolean }>;
}> = [
  { id: "workspaces", labelKey: "nav.workspaces", Icon: Layers },
  { id: "explorer", labelKey: "nav.explorer", actionId: "viewExplorer", Icon: Files },
  { id: "search", labelKey: "nav.search", actionId: "viewSearch", Icon: Search },
  { id: "git", labelKey: "nav.git", actionId: "viewGit", Icon: GitBranch },
];

const SECURITY_RAIL_ITEMS: Array<{
  id: ActivityViewId;
  labelKey: I18nKey;
  actionId: KeybindingActionId;
  Icon: React.FC<{ size?: number; "aria-hidden"?: boolean }>;
}> = [
  { id: "engagement", labelKey: "nav.engagement", actionId: "viewEngagement", Icon: Crosshair },
  { id: "http", labelKey: "nav.http", actionId: "viewHttp", Icon: Globe },
  { id: "scanners", labelKey: "nav.scanners", actionId: "viewScanners", Icon: Radar },
];

const THEME_ORDER: ThemeId[] = [
  "carbon-obsidian",
  "carbon-polar",
  "carbon-oled",
  "lyber-obsidian",
  "lyber-oled",
];

export const ActivityRail: React.FC = () => {
  const {
    activeView,
    leftOpen,
    settings,
    agentActivity,
    setActiveView,
    updateSettings,
    announce,
  } = useWorkbenchStore(
    useShallow((s) => ({
      activeView: s.activeView,
      leftOpen: s.leftOpen,
      settings: s.settings,
      agentActivity: s.agentActivity,
      setActiveView: s.setActiveView,
      updateSettings: s.updateSettings,
      announce: s.announce,
    }))
  );

  const kb = settings.keybindingOverrides;
  const { t } = useI18n();
  const [railCtx, setRailCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const settingsKey = formatChordForDisplay(resolveChord("openSettings", kb));

  const handleRailKeyDown = (e: React.KeyboardEvent<HTMLElement>) => {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    const buttons = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>("button.rail-btn"));
    if (buttons.length === 0) return;
    const idx = buttons.indexOf(document.activeElement as HTMLButtonElement);
    let nextIdx = -1;
    if (e.key === "ArrowDown") nextIdx = idx < 0 ? 0 : (idx + 1) % buttons.length;
    else if (e.key === "ArrowUp") nextIdx = idx < 0 ? buttons.length - 1 : (idx - 1 + buttons.length) % buttons.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = buttons.length - 1;
    if (nextIdx >= 0) {
      e.preventDefault();
      const nextBtn = buttons[nextIdx];
      if (nextBtn) {
        nextBtn.focus();
        nextBtn.scrollIntoView({ block: "nearest" });
      }
    }
  };

  const openRailContextMenu = (e: React.MouseEvent, targetView?: ActivityViewId, targetLabel?: string) => {
    e.preventDefault();
    e.stopPropagation();
    const items: ContextMenuItem[] = [
      ...(targetView && targetLabel
        ? [
            {
              id: `open-${targetView}`,
              label: `Open ${targetLabel}`,
              onSelect: () => {
                useWorkbenchStore.getState().setLeftOpen(true);
                setActiveView(targetView);
              },
            },
            {
              id: "toggle-sidebar",
              label: leftOpen ? "Hide Primary Sidebar" : "Show Primary Sidebar",
              onSelect: () => dispatchWorkbenchMenuAction("toggle-left"),
            },
            { id: "div-0", divider: true },
          ]
        : []),
      {
        id: "open-swarm",
        label: "Open Agent Swarm & Intent DAG",
        icon: <Sparkles size={12} />,
        onSelect: () => dispatchWorkbenchMenuAction("tab:graph"),
      },
      {
        id: "open-repeater",
        label: "Open HTTP Repeater & Decoder",
        icon: <Globe size={12} />,
        onSelect: () => dispatchWorkbenchMenuAction("tab:repeater"),
      },
      {
        id: "open-bg",
        label: "Background Processes & Services",
        icon: <Cpu size={12} />,
        onSelect: () => dispatchWorkbenchMenuAction("drawer:processes"),
      },
      {
        id: "open-telemetry",
        label: "Telemetry & Security Posture Hub",
        icon: <Activity size={12} />,
        onSelect: () => dispatchWorkbenchMenuAction("tab:telemetry"),
      },
      { id: "div-1", divider: true },
      ...THEME_ORDER.map((tid) => ({
        id: `theme-${tid}`,
        label: `Theme: ${THEMES[tid]?.name ?? tid}${settings.themeId === tid ? " (Active)" : ""}`,
        icon: <Palette size={12} />,
        onSelect: () => {
          updateSettings({ themeId: tid });
          announce(`Switched theme to ${THEMES[tid]?.name ?? tid}`);
        },
      })),
      { id: "div-2", divider: true },
      {
        id: "reset-layout",
        label: "Reset Workbench Layout",
        icon: <RotateCcw size={12} />,
        onSelect: () => dispatchWorkbenchMenuAction("window:reset-layout"),
      },
      {
        id: "settings",
        label: "Settings & Preferences",
        shortcut: settingsKey,
        icon: <Settings size={12} />,
        onSelect: () => dispatchWorkbenchMenuAction("open-settings"),
      },
    ];
    setRailCtx({ x: e.clientX, y: e.clientY, items });
  };

  return (
    <nav
      className="activity-rail"
      aria-label="Primary workbench views"
      onKeyDown={handleRailKeyDown}
      onContextMenu={(e) => openRailContextMenu(e)}
    >
      <div className="rail-group">
        {CORE_RAIL_ITEMS.map(({ id, labelKey, fallbackLabel, actionId, Icon }) => {
          const label = labelKey ? t(labelKey) : (fallbackLabel ?? id);
          const isActive = leftOpen && activeView === id;
          const unseen = !isActive ? agentActivity.railUnseen[id] : undefined;
          const shortcut = actionId ? formatChordForDisplay(resolveChord(actionId, kb)) : "";
          const shortcutSuffix = shortcut ? ` (${shortcut})` : "";
          const updatedSuffix = unseen ? ", updated by agent" : "";
          return (
            <button
              key={id}
              type="button"
              className={`rail-btn ${isActive ? "active" : ""}`}
              style={{ position: "relative" }}
              onClick={() => {
                const closing = leftOpen && activeView === id;
                setActiveView(id, { toggle: true });
                announce(closing ? `Hidden ${label} sidebar` : `Opened ${label}`, "verbose");
              }}
              onContextMenu={(e) => openRailContextMenu(e, id, label)}
              aria-label={`${label}${shortcutSuffix}${updatedSuffix}`}
              aria-pressed={isActive}
              title={`${label}${shortcutSuffix}${unseen ? " · Updated by agent" : ""}`}
            >
              <Icon size={17} aria-hidden={true} />
              {unseen && (
                <span
                  className={`agent-activity-dot rail-activity-dot${unseen.tone === "high" ? " high" : unseen.tone === "ok" ? " ok" : ""}`}
                  aria-hidden="true"
                />
              )}
            </button>
          );
        })}

        <div
          aria-hidden="true"
          style={{
            width: 18,
            height: 1,
            margin: "4px auto",
            background: "var(--border-hairline)",
          }}
        />

        {SECURITY_RAIL_ITEMS.map(({ id, labelKey, actionId, Icon }) => {
          const label = t(labelKey);
          const isActive = leftOpen && activeView === id;
          const unseen = !isActive ? agentActivity.railUnseen[id] : undefined;
          const shortcut = formatChordForDisplay(resolveChord(actionId, kb));
          const updatedSuffix = unseen ? ", updated by agent" : "";
          return (
            <button
              key={id}
              type="button"
              className={`rail-btn ${isActive ? "active" : ""}`}
              style={{ position: "relative" }}
              onClick={() => {
                const closing = leftOpen && activeView === id;
                setActiveView(id, { toggle: true });
                announce(closing ? `Hidden ${label} sidebar` : `Opened ${label}`, "verbose");
              }}
              onContextMenu={(e) => openRailContextMenu(e, id, label)}
              aria-label={`${label} (${shortcut})${updatedSuffix}`}
              aria-pressed={isActive}
              title={`${label} (${shortcut})${unseen ? " · Updated by agent" : ""}`}
            >
              <Icon size={17} aria-hidden={true} />
              {unseen && (
                <span
                  className={`agent-activity-dot rail-activity-dot${unseen.tone === "high" ? " high" : unseen.tone === "ok" ? " ok" : ""}`}
                  aria-hidden="true"
                />
              )}
            </button>
          );
        })}
      </div>
      <ContextMenu
        open={Boolean(railCtx)}
        x={railCtx?.x ?? 0}
        y={railCtx?.y ?? 0}
        items={railCtx?.items ?? []}
        onClose={() => setRailCtx(null)}
        ariaLabel="Activity rail quick actions"
      />
    </nav>
  );
};
