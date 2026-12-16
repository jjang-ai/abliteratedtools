// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { WorkbenchTab } from "@abliterated/contracts";

/**
 * Pure workbench tab pinning, reordering, and bulk-close invariants.
 * Invariant: all pinned tabs strictly precede all unpinned tabs.
 */

export function togglePinTabList(tabs: readonly WorkbenchTab[], id: string): WorkbenchTab[] {
  const idx = tabs.findIndex((t) => t.id === id);
  if (idx < 0) return [...tabs];
  const target = tabs[idx];
  const nextPinned = !target.pinned;
  const updated: WorkbenchTab = { ...target, pinned: nextPinned };
  const withoutTarget = tabs.filter((_, i) => i !== idx);

  const pinnedGroup: WorkbenchTab[] = [];
  const unpinnedGroup: WorkbenchTab[] = [];
  for (const t of withoutTarget) {
    if (t.pinned) pinnedGroup.push(t);
    else unpinnedGroup.push(t);
  }

  if (nextPinned) {
    // Place newly pinned tab at the end of the pinned group (left side of strip)
    return [...pinnedGroup, updated, ...unpinnedGroup];
  }
  // Place newly unpinned tab at the start of the unpinned group
  return [...pinnedGroup, updated, ...unpinnedGroup];
}

/**
 * Tabs can only be reordered within their own pin group (pinned <-> pinned, or unpinned <-> unpinned)
 * so the pinned prefix invariant is never broken by drag-and-drop or keyboard reorder.
 */
export function canReorderTabs(tabs: readonly WorkbenchTab[], fromId: string, toId: string): boolean {
  if (fromId === toId) return false;
  const fromTab = tabs.find((t) => t.id === fromId);
  const toTab = tabs.find((t) => t.id === toId);
  if (!fromTab || !toTab) return false;
  return Boolean(fromTab.pinned) === Boolean(toTab.pinned);
}

export function reorderTabsRespectingPins(
  tabs: readonly WorkbenchTab[],
  fromId: string,
  toId: string
): WorkbenchTab[] {
  if (!canReorderTabs(tabs, fromId, toId)) return [...tabs];
  const fromIdx = tabs.findIndex((t) => t.id === fromId);
  const toIdx = tabs.findIndex((t) => t.id === toId);
  if (fromIdx < 0 || toIdx < 0) return [...tabs];
  const next = [...tabs];
  const [moved] = next.splice(fromIdx, 1);
  next.splice(toIdx, 0, moved);
  return next;
}

/** Tabs eligible to close for "Close Other Tabs" (preserves keepId AND all pinned tabs). */
export function getCloseOthersCandidates(
  tabs: readonly WorkbenchTab[],
  keepId: string
): WorkbenchTab[] {
  if (!tabs.some((t) => t.id === keepId)) return [];
  return tabs.filter((t) => t.id !== keepId && !t.pinned);
}

/** Tabs eligible to close for "Close Tabs to the Right" (preserves pinned tabs). */
export function getCloseToRightCandidates(
  tabs: readonly WorkbenchTab[],
  anchorId: string
): WorkbenchTab[] {
  const anchorIdx = tabs.findIndex((t) => t.id === anchorId);
  if (anchorIdx < 0 || anchorIdx >= tabs.length - 1) return [];
  return tabs.slice(anchorIdx + 1).filter((t) => !t.pinned);
}

/** Tabs eligible to close for "Close Saved Tabs" (preserves dirty AND pinned tabs). */
export function getCloseSavedCandidates(tabs: readonly WorkbenchTab[]): WorkbenchTab[] {
  return tabs.filter((t) => !t.dirty && !t.pinned);
}
