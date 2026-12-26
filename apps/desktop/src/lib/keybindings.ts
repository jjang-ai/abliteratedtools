// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { isMacPlatform } from "./platform";

export type KeybindingActionId =
  | "commandPalette"
  | "toggleSidebar"
  | "toggleBottomDrawer"
  | "toggleAgentDock"
  | "toggleHarnessMode"
  | "zenMode"
  | "saveActiveFile"
  | "saveAllFiles"
  | "openWorkspace"
  | "newFile"
  | "splitEditor"
  | "closeActiveTab"
  | "reopenClosedTab"
  | "togglePinTab"
  | "nextTab"
  | "prevTab"
  | "navigateBack"
  | "navigateForward"
  | "goToSymbol"
  | "goToDefinition"
  | "peekReferences"
  | "toggleGitBlame"
  | "nextGitChange"
  | "prevGitChange"
  | "nextProblem"
  | "prevProblem"
  | "openSettings"
  | "zoomIn"
  | "zoomOut"
  | "zoomReset"
  | "viewExplorer"
  | "viewSearch"
  | "viewGit"
  | "viewEngagement"
  | "viewHttp"
  | "viewScanners"
  | "stopAgentRun"
  | "newAgentThread"
  | "focusAgentComposer"
  | "toggleLocalProxy";

export interface KeybindingDefinition {
  id: KeybindingActionId;
  label: string;
  category: "Navigation" | "Editor" | "Layout" | "Views";
  defaultChord: string;
}

export const DEFAULT_KEYBINDINGS: KeybindingDefinition[] = [
  { id: "commandPalette", label: "Open Command Palette & Quick Open", category: "Navigation", defaultChord: "Mod+K" },
  { id: "openSettings", label: "Open Settings & Protocol Lab", category: "Navigation", defaultChord: "Mod+," },
  { id: "toggleSidebar", label: "Toggle Left Primary Sidebar", category: "Layout", defaultChord: "Mod+B" },
  { id: "toggleBottomDrawer", label: "Toggle Bottom Drawer (Terminal & Problems)", category: "Layout", defaultChord: "Mod+`" },
  { id: "toggleAgentDock", label: "Toggle Persistent Right-Side Agent Dock", category: "Layout", defaultChord: "Mod+L" },
  { id: "toggleHarnessMode", label: "Toggle Pure Harness / IDE Workbench Mode", category: "Layout", defaultChord: "Mod+Shift+M" },
  { id: "zenMode", label: "Toggle Zen Focus Mode (Maximize Editor)", category: "Layout", defaultChord: "Mod+Alt+Z" },
  { id: "zoomIn", label: "Zoom Window In (+5%)", category: "Layout", defaultChord: "Mod+=" },
  { id: "zoomOut", label: "Zoom Window Out (-5%)", category: "Layout", defaultChord: "Mod+-" },
  { id: "zoomReset", label: "Reset Window Zoom (100%)", category: "Layout", defaultChord: "Mod+0" },
  { id: "saveActiveFile", label: "Save Active File in Monaco Editor", category: "Editor", defaultChord: "Mod+S" },
  { id: "saveAllFiles", label: "Save All Modified Files", category: "Editor", defaultChord: "Mod+Alt+S" },
  { id: "openWorkspace", label: "Open / Add Workspace Folder", category: "Navigation", defaultChord: "Mod+O" },
  { id: "newFile", label: "New File in Workspace", category: "Editor", defaultChord: "Mod+N" },
  { id: "splitEditor", label: "Split Active Editor Right", category: "Editor", defaultChord: "Mod+\\" },
  { id: "closeActiveTab", label: "Close Active Workbench Tab", category: "Editor", defaultChord: "Mod+W" },
  { id: "reopenClosedTab", label: "Reopen Last Closed Editor Tab", category: "Editor", defaultChord: "Mod+Alt+T" },
  { id: "togglePinTab", label: "Pin / Unpin Active Workbench Tab", category: "Editor", defaultChord: "Mod+Alt+P" },
  { id: "nextTab", label: "Switch to Next Open Tab", category: "Editor", defaultChord: "Mod+Shift+]" },
  { id: "prevTab", label: "Switch to Previous Open Tab", category: "Editor", defaultChord: "Mod+Shift+[" },
  { id: "navigateBack", label: "Go Back in Editor Navigation History", category: "Navigation", defaultChord: "Mod+Alt+ArrowLeft" },
  { id: "navigateForward", label: "Go Forward in Editor Navigation History", category: "Navigation", defaultChord: "Mod+Alt+ArrowRight" },
  { id: "goToSymbol", label: "Go to Symbol in Active Editor", category: "Editor", defaultChord: "Mod+Shift+O" },
  { id: "goToDefinition", label: "Go to Definition (Symbol Under Cursor)", category: "Navigation", defaultChord: "Mod+Alt+D" },
  { id: "peekReferences", label: "Peek Symbol Definitions & References", category: "Navigation", defaultChord: "Mod+Alt+R" },
  { id: "toggleGitBlame", label: "Toggle Inline Git Blame Attribution", category: "Editor", defaultChord: "Mod+Alt+B" },
  { id: "nextGitChange", label: "Go to Next Git Change (Inline Hunk Peek)", category: "Navigation", defaultChord: "Alt+F5" },
  { id: "prevGitChange", label: "Go to Previous Git Change (Inline Hunk Peek)", category: "Navigation", defaultChord: "Alt+Shift+F5" },
  { id: "nextProblem", label: "Go to Next Workspace Problem (Inline Diagnostic Peek)", category: "Navigation", defaultChord: "Alt+F8" },
  { id: "prevProblem", label: "Go to Previous Workspace Problem (Inline Diagnostic Peek)", category: "Navigation", defaultChord: "Alt+Shift+F8" },
  { id: "viewExplorer", label: "Focus File Explorer", category: "Views", defaultChord: "Mod+Shift+E" },
  { id: "viewSearch", label: "Focus Workspace Search & Replace", category: "Views", defaultChord: "Mod+Shift+F" },
  { id: "viewGit", label: "Focus Source Control & Commits", category: "Views", defaultChord: "Mod+Shift+G" },
  { id: "viewEngagement", label: "Focus Engagement & Scope View", category: "Views", defaultChord: "Mod+Shift+T" },
  { id: "viewHttp", label: "Focus HTTP & Proxy View", category: "Views", defaultChord: "Mod+Shift+H" },
  { id: "viewScanners", label: "Focus SAST & Scanners View", category: "Views", defaultChord: "Mod+Shift+X" },
  { id: "focusAgentComposer", label: "Focus Agent Prompt Composer", category: "Navigation", defaultChord: "Mod+Shift+L" },
  { id: "newAgentThread", label: "Create New Agent Thread", category: "Navigation", defaultChord: "Mod+Shift+N" },
  { id: "stopAgentRun", label: "Stop Active Agent Stream", category: "Navigation", defaultChord: "Mod+Shift+Backspace" },
  { id: "toggleLocalProxy", label: "Start / Stop Local MITM Proxy", category: "Views", defaultChord: "Mod+Alt+Shift+P" },
];

const DEFAULT_MAP: Record<KeybindingActionId, string> = Object.fromEntries(
  DEFAULT_KEYBINDINGS.map((d) => [d.id, d.defaultChord])
) as Record<KeybindingActionId, string>;

export function normalizeChord(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed) return "";

  // Preserve trailing "+" when someone passes "Mod++" or "Mod+Shift++"
  const endsWithPlusKey = trimmed.endsWith("++");
  const base = endsWithPlusKey ? trimmed.slice(0, -1) : trimmed;
  const parts = base
    .split("+")
    .map((p) => p.trim())
    .filter(Boolean);
  if (endsWithPlusKey) {
    parts.push("=");
  }
  if (parts.length < 2) return "";

  let hasMod = false;
  let hasShift = false;
  let hasAlt = false;
  let keyPart = "";

  for (const part of parts) {
    const low = part.toLowerCase();
    if (low === "mod" || low === "cmd" || low === "meta" || low === "ctrl" || low === "control") {
      hasMod = true;
    } else if (low === "shift") {
      hasShift = true;
    } else if (low === "alt" || low === "option") {
      hasAlt = true;
    } else if (low === "space") {
      keyPart = "Space";
    } else if (low === "backspace") {
      keyPart = "Backspace";
    } else if (low === "delete" || low === "del") {
      keyPart = "Delete";
    } else if (low === "enter" || low === "return") {
      keyPart = "Enter";
    } else if (low === "arrowleft" || low === "left") {
      keyPart = "ArrowLeft";
    } else if (low === "arrowright" || low === "right") {
      keyPart = "ArrowRight";
    } else if (low === "arrowup" || low === "up") {
      keyPart = "ArrowUp";
    } else if (low === "arrowdown" || low === "down") {
      keyPart = "ArrowDown";
    } else if (/^f([1-9]|1[0-2])$/.test(low)) {
      keyPart = low.toUpperCase();
    } else {
      keyPart = part.length === 1 ? part.toUpperCase() : part;
    }
  }
  if (!keyPart || (!hasMod && !hasAlt)) return "";

  const out: string[] = [];
  if (hasMod) out.push("Mod");
  if (hasAlt) out.push("Alt");
  if (hasShift) out.push("Shift");
  out.push(keyPart);
  return out.join("+");
}

/** Validates and strips malformed/unknown entries from persisted localStorage keybinding overrides. */
export function sanitizeKeybindingOverrides(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!Object.prototype.hasOwnProperty.call(DEFAULT_MAP, k)) continue;
    if (typeof v !== "string") continue;
    const norm = normalizeChord(v);
    if (norm && norm !== DEFAULT_MAP[k as KeybindingActionId]) {
      clean[k] = norm;
    }
  }
  return clean;
}

export function resolveChord(
  id: KeybindingActionId,
  overrides?: Record<string, string>
): string {
  const custom = overrides?.[id];
  if (typeof custom === "string") {
    const norm = normalizeChord(custom);
    if (norm) return norm;
  }
  return DEFAULT_MAP[id];
}

export function formatChordForDisplay(chord: string): string {
  const norm = normalizeChord(chord) || (typeof chord === "string" ? chord : "");
  const parts = norm.split("+");
  const mac = isMacPlatform();
  const formatKeyGlyph = (p: string) => {
    if (p === "ArrowLeft") return "←";
    if (p === "ArrowRight") return "→";
    if (p === "ArrowUp") return "↑";
    if (p === "ArrowDown") return "↓";
    if (p === "Backspace") return mac ? "⌫" : "Bksp";
    if (p === "Delete") return mac ? "⌦" : "Del";
    if (p === "Enter") return mac ? "↵" : "Enter";
    return p;
  };
  if (mac) {
    return parts
      .map((p) => {
        if (p === "Mod") return "⌘";
        if (p === "Shift") return "⇧";
        if (p === "Alt") return "⌥";
        return formatKeyGlyph(p);
      })
      .join("");
  }
  return parts
    .map((p) => {
      if (p === "Mod") return "Ctrl";
      return formatKeyGlyph(p);
    })
    .join("+");
}

export const MODIFIER_ONLY_KEYS = new Set([
  "Meta",
  "Control",
  "Shift",
  "Alt",
  "CapsLock",
  "Dead",
  "Process",
]);

const IGNORED_CAPTURE_KEYS = new Set([...MODIFIER_ONLY_KEYS, "Tab", "Escape"]);

/**
 * Detects Windows/Linux AltGr printable-character input (`Ctrl+Alt+<key>` producing a character
 * such as `@`, `{`, `}`, `[`, `]`, `\`, `~`, `|`, `€`, `µ` on international keyboard layouts)
 * so global shortcuts (`Mod+Alt+...`) never hijack user typing on European/non-US keyboards.
 */
export function isAltGrPrintableEvent(e: KeyboardEvent, mac = isMacPlatform()): boolean {
  if (mac) return false;
  if (typeof e.getModifierState === "function" && e.getModifierState("AltGraph")) {
    return true;
  }
  if (!e.ctrlKey || !e.altKey || e.metaKey) return false;
  if (e.key === "AltGraph") return true;
  if (e.key.length !== 1) return false;
  const code = e.code || "";
  // Non-ASCII character produced under Ctrl+Alt on Windows/Linux is always AltGr text entry
  if (e.key.charCodeAt(0) > 127) return true;
  // ASCII symbol emitted from an alphabetic or digit physical key (e.g. AltGr+Q -> '@', AltGr+7 -> '{')
  if (/^Key[A-Z]$/.test(code) && !/^[A-Za-z]$/.test(e.key)) return true;
  if (/^Digit[0-9]$/.test(code) && !/^[0-9]$/.test(e.key)) return true;
  return false;
}

/**
 * Unified terminal chord ownership predicate: identifies standard POSIX/readline/SIGQUIT
 * control chords (`Ctrl+C/D/Z/W/K/L/P/N/B/A/E/U/R/J/O/S`, `Ctrl+\`, `Ctrl+]`, `Ctrl+[`, `Ctrl+Space`)
 * that must pass through directly to xterm.js on Windows/Linux instead of firing workbench shortcuts.
 */
export function isTerminalReservedChord(e: KeyboardEvent, mac = isMacPlatform()): boolean {
  if (mac || !e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return false;
  const keyLow = e.key.toLowerCase();
  if (/^[a-z]$/.test(keyLow) && "cdzwklpnbaeurjos".includes(keyLow)) {
    return true;
  }
  if (
    e.key === "\\" ||
    e.code === "Backslash" ||
    e.key === "]" ||
    e.code === "BracketRight" ||
    e.key === "[" ||
    e.code === "BracketLeft" ||
    e.key === " " ||
    e.code === "Space"
  ) {
    return true;
  }
  return false;
}

/** Captures a canonical Mod/Alt + key chord from a KeyboardEvent during remapping. */
export function chordFromKeyboardEvent(e: KeyboardEvent): string | null {
  if (IGNORED_CAPTURE_KEYS.has(e.key)) return null;
  const mac = isMacPlatform();
  if (isAltGrPrintableEvent(e, mac)) return null;
  // Reject non-primary platform modifier symmetrically (Ctrl on macOS, Win/Meta on Windows/Linux)
  if ((mac && e.ctrlKey) || (!mac && e.metaKey)) return null;
  const hasMod = mac ? e.metaKey : e.ctrlKey;
  const hasAlt = e.altKey;
  if (!hasMod && !hasAlt) return null;

  let keyName = e.key;
  if (e.code === "Space" || keyName === " ") keyName = "Space";
  else if (e.code === "Equal" || e.code === "NumpadAdd" || keyName === "+") keyName = "=";
  else if (e.code === "Minus" || e.code === "NumpadSubtract" || keyName === "_") keyName = "-";
  else if (e.code === "Backquote" || keyName === "~") keyName = "`";
  else if (e.code === "Backslash" || keyName === "|") keyName = "\\";
  else if (e.code === "BracketLeft" || keyName === "{") keyName = "[";
  else if (e.code === "BracketRight" || keyName === "}") keyName = "]";
  else if (e.code === "Comma" || keyName === "<") keyName = ",";
  else if (e.code.startsWith("Digit") && e.code.length === 6) keyName = e.code.slice(5);
  else if (e.code.startsWith("Numpad") && e.code.length === 7 && /^[0-9]$/.test(e.code.slice(6))) {
    keyName = e.code.slice(6);
  } else if (/^[a-z]$/i.test(keyName)) keyName = keyName.toUpperCase();
  else if (e.code.startsWith("Key") && e.code.length === 4) keyName = e.code.slice(3);
  else if (/^F([1-9]|1[0-2])$/.test(e.code)) keyName = e.code;
  else if (keyName.length === 1) keyName = keyName.toUpperCase();

  const parts: string[] = [];
  if (hasMod) parts.push("Mod");
  if (hasAlt) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");
  parts.push(keyName);
  return normalizeChord(parts.join("+")) || null;
}

export function eventMatchesChord(e: KeyboardEvent, chord: string): boolean {
  const norm = normalizeChord(chord);
  if (!norm) return false;
  const parts = norm.split("+");
  const needMod = parts.includes("Mod");
  const needAlt = parts.includes("Alt");
  const needShift = parts.includes("Shift");
  const targetKey = parts[parts.length - 1];

  // Platform-native Mod strictly avoids hijacking Ctrl+<key> on macOS and Win/Meta+<key> on Windows/Linux
  const mac = isMacPlatform();
  if (isAltGrPrintableEvent(e, mac)) return false;
  if ((mac && e.ctrlKey) || (!mac && e.metaKey)) return false;
  const hasMod = mac ? e.metaKey : e.ctrlKey;
  if (needMod !== hasMod) return false;
  if (needAlt !== e.altKey) return false;

  // Special tolerance for Shift on `+` (Shift+= on US keyboards) when target is `=`
  const allowShiftForPlus = targetKey === "=" && !needShift && (e.key === "+" || e.code === "NumpadAdd");
  if (!allowShiftForPlus && needShift !== e.shiftKey) return false;

  const keyLower = e.key.toLowerCase();
  const targetLower = targetKey.toLowerCase();

  if (targetKey === "Space") {
    return e.code === "Space" || e.key === " ";
  }
  if (targetKey === "ArrowLeft" || targetKey === "ArrowRight" || targetKey === "ArrowUp" || targetKey === "ArrowDown") {
    return e.key === targetKey || e.code === targetKey;
  }
  if (targetKey === "=") {
    return keyLower === "=" || keyLower === "+" || e.code === "Equal" || e.code === "NumpadAdd";
  }
  if (targetKey === "-") {
    return keyLower === "-" || keyLower === "_" || e.code === "Minus" || e.code === "NumpadSubtract";
  }
  if (/^[0-9]$/.test(targetKey)) {
    return keyLower === targetLower || e.code === `Digit${targetKey}` || e.code === `Numpad${targetKey}`;
  }
  if (targetKey === "`") {
    return keyLower === "`" || e.code === "Backquote";
  }
  if (targetKey === "\\") {
    return keyLower === "\\" || e.code === "Backslash";
  }
  if (targetKey === "[") {
    return keyLower === "[" || keyLower === "{" || e.code === "BracketLeft";
  }
  if (targetKey === "]") {
    return keyLower === "]" || keyLower === "}" || e.code === "BracketRight";
  }
  if (targetKey === ",") {
    return keyLower === "," || e.code === "Comma";
  }
  if (targetKey.length === 1 && /^[A-Z]$/.test(targetKey)) {
    if (keyLower === targetLower) return true;
    // On non-QWERTY Latin layouts (AZERTY, Dvorak, Colemak), `e.key` is already an ASCII letter
    // reflecting the user's actual layout — never let physical `e.code` hijack another letter!
    // Only fall back to physical `e.code` for macOS Option dead-keys (`π`/`å`) or non-Latin IMEs (`ㅁ`/`ф`).
    if (/^[a-z]$/.test(keyLower)) return false;
    return e.code === `Key${targetKey}`;
  }
  if (/^F([1-9]|1[0-2])$/.test(targetKey)) {
    return keyLower === targetLower || e.code === targetKey;
  }
  return keyLower === targetLower;
}

/** Flags chords reserved by built-in workbench navigation (Mod+1..9 tab jump, Mod+Shift+P command palette). */
export function findReservedChordConflict(chord: string): string | null {
  const norm = normalizeChord(chord);
  if (!norm) return null;
  if (/^Mod\+[1-9]$/.test(norm)) {
    return "Tab Jump (1–9)";
  }
  if (norm === "Mod+Shift+P") {
    return "Command Palette (>)";
  }
  return null;
}

/** Returns map of actionId -> list of other actionIds bound to the exact same chord. */
export function findKeybindingConflicts(
  overrides?: Record<string, string>
): Partial<Record<KeybindingActionId, KeybindingActionId[]>> {
  const byChord = new Map<string, KeybindingActionId[]>();
  for (const def of DEFAULT_KEYBINDINGS) {
    const chord = resolveChord(def.id, overrides);
    const list = byChord.get(chord) ?? [];
    list.push(def.id);
    byChord.set(chord, list);
  }
  const conflicts: Partial<Record<KeybindingActionId, KeybindingActionId[]>> = {};
  for (const ids of byChord.values()) {
    if (ids.length > 1) {
      for (const id of ids) {
        conflicts[id] = ids.filter((other) => other !== id);
      }
    }
  }
  return conflicts;
}
