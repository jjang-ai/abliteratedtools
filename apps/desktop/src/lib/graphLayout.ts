// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { IntentNode } from "@abliterated/contracts";

export const GRAPH_NODE_W = 216;
export const GRAPH_NODE_H = 84;
export const GRAPH_COL_GAP = 72;
export const GRAPH_ROW_GAP = 32;
export const GRAPH_PAD_X = 36;
export const GRAPH_PAD_Y = 32;

export interface GraphBounds {
  width: number;
  height: number;
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
}

function wouldCreateCycleWithMap(
  byId: ReadonlyMap<string, IntentNode>,
  nodeId: string,
  candidateParentId?: string | null
): boolean {
  if (!candidateParentId) return false;
  if (candidateParentId === nodeId) return true;
  const visited = new Set<string>([nodeId]);
  let cur: string | undefined = candidateParentId;
  while (cur) {
    if (visited.has(cur)) return true;
    visited.add(cur);
    cur = byId.get(cur)?.parentId;
  }
  return false;
}

/**
 * Returns true if setting `nodeId.parentId = candidateParentId` would introduce a self-loop or cycle.
 */
export function wouldCreateCycle(
  nodes: readonly IntentNode[],
  nodeId: string,
  candidateParentId?: string | null
): boolean {
  if (!candidateParentId) return false;
  if (candidateParentId === nodeId) return true;
  const byId = new Map(nodes.map((n) => [n.id, n]));
  return wouldCreateCycleWithMap(byId, nodeId, candidateParentId);
}

/**
 * Computes a deterministic, cycle-safe, left-to-right layered DAG layout for IntentNodes.
 * Preserves all node metadata and parent links while assigning clean non-overlapping coordinates.
 */
export function layoutIntentGraph(nodes: readonly IntentNode[]): IntentNode[] {
  if (nodes.length === 0) return [];

  const byId = new Map<string, IntentNode>(nodes.map((n) => [n.id, n]));
  const childrenMap = new Map<string, IntentNode[]>();
  const roots: IntentNode[] = [];

  for (const node of nodes) {
    const hasValidParent =
      !!node.parentId &&
      node.parentId !== node.id &&
      byId.has(node.parentId) &&
      !wouldCreateCycleWithMap(byId, node.id, node.parentId);
    if (hasValidParent && node.parentId) {
      const list = childrenMap.get(node.parentId) ?? [];
      list.push(node);
      childrenMap.set(node.parentId, list);
    } else {
      roots.push(node);
    }
  }

  // Fallback if every node was part of a pre-existing cycle
  if (roots.length === 0) {
    roots.push(nodes[0]);
  }

  const depthOf = new Map<string, number>();
  const orderIndex = new Map<string, number>();
  let dfsCounter = 0;

  // Traverse in DFS tree order so siblings & subtrees stay grouped vertically (minimizes edge crossings)
  const visit = (node: IntentNode, depth: number) => {
    if (depthOf.has(node.id)) return;
    depthOf.set(node.id, depth);
    orderIndex.set(node.id, dfsCounter++);
    const kids = childrenMap.get(node.id) ?? [];
    for (const child of kids) {
      visit(child, depth + 1);
    }
  };

  for (const r of roots) {
    visit(r, 0);
  }
  // Visit any disconnected cyclic components safely
  for (const n of nodes) {
    if (!depthOf.has(n.id)) {
      visit(n, 0);
    }
  }

  const columns = new Map<number, IntentNode[]>();
  for (const n of nodes) {
    const col = depthOf.get(n.id) ?? 0;
    const bucket = columns.get(col) ?? [];
    bucket.push(n);
    columns.set(col, bucket);
  }

  const positioned = new Map<string, { x: number; y: number }>();
  const sortedCols = Array.from(columns.keys()).sort((a, b) => a - b);

  for (const col of sortedCols) {
    const bucket = columns.get(col)!;
    bucket.sort((a, b) => (orderIndex.get(a.id) ?? 0) - (orderIndex.get(b.id) ?? 0));
    const x = GRAPH_PAD_X + col * (GRAPH_NODE_W + GRAPH_COL_GAP);
    bucket.forEach((node, rowIdx) => {
      const y = GRAPH_PAD_Y + rowIdx * (GRAPH_NODE_H + GRAPH_ROW_GAP);
      positioned.set(node.id, { x, y });
    });
  }

  return nodes.map((node) => {
    const pos = positioned.get(node.id);
    return pos ? { ...node, x: pos.x, y: pos.y } : { ...node };
  });
}

/**
 * Computes dynamic canvas dimensions bounding all nodes with comfortable margins.
 */
export function computeGraphBounds(nodes: readonly IntentNode[]): GraphBounds {
  if (nodes.length === 0) {
    return { width: 840, height: 360, minX: 0, minY: 0, maxX: 840, maxY: 360 };
  }
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const n of nodes) {
    const x = Number.isFinite(n.x) ? n.x : GRAPH_PAD_X;
    const y = Number.isFinite(n.y) ? n.y : GRAPH_PAD_Y;
    minX = Math.min(minX, x);
    minY = Math.min(minY, y);
    maxX = Math.max(maxX, x + GRAPH_NODE_W);
    maxY = Math.max(maxY, y + GRAPH_NODE_H);
  }
  return {
    width: Math.max(840, Math.ceil(maxX + 80)),
    height: Math.max(360, Math.ceil(maxY + 80)),
    minX: Math.max(0, Math.floor(minX)),
    minY: Math.max(0, Math.floor(minY)),
    maxX: Math.ceil(maxX),
    maxY: Math.ceil(maxY),
  };
}

function escapeMermaidLabel(raw: string): string {
  return String(raw ?? "")
    .replace(/[\r\n\u2028\u2029]+/g, " ")
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/"/g, "'")
    .replace(/[\\<>`#[\]]/g, "")
    .replace(/%+/g, "%")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Exports the active Exploration & Intent DAG as valid Mermaid `flowchart LR` source.
 */
export function exportGraphToMermaid(nodes: readonly IntentNode[]): string {
  if (nodes.length === 0) {
    return 'flowchart LR\n  empty["No nodes in Exploration Graph"]';
  }
  const usedIds = new Set<string>();
  const idMap = new Map<string, string>();
  for (const n of nodes) {
    const base = `n_${n.id.replace(/[^a-zA-Z0-9_]/g, "_") || "node"}`;
    let candidate = base;
    let suffix = 2;
    while (usedIds.has(candidate)) {
      candidate = `${base}_${suffix++}`;
    }
    usedIds.add(candidate);
    idMap.set(n.id, candidate);
  }

  const lines: string[] = ["flowchart LR"];
  for (const n of nodes) {
    const mid = idMap.get(n.id)!;
    const cleanLabel = escapeMermaidLabel(n.label) || escapeMermaidLabel(n.id) || mid;
    const cleanRole = escapeMermaidLabel(String(n.role ?? "")).toUpperCase() || "NODE";
    const cleanStatus = escapeMermaidLabel(String(n.status ?? "")).toUpperCase() || "QUEUED";
    const tag = `${cleanRole} · ${cleanStatus}`;
    lines.push(`  ${mid}["${cleanLabel} (${tag})"]`);
  }
  for (const n of nodes) {
    if (!n.parentId || n.parentId === n.id) continue;
    const parentMid = idMap.get(n.parentId);
    const childMid = idMap.get(n.id);
    if (!parentMid || !childMid) continue;
    const edge =
      n.status === "blocked"
        ? "-. blocked .->"
        : n.status === "refuted"
          ? "-. refuted .->"
          : "-->";
    lines.push(`  ${parentMid} ${edge} ${childMid}`);
  }
  return lines.join("\n");
}

/**
 * Exports the active Exploration & Intent DAG as clean formatted JSON.
 */
export function exportGraphToJson(nodes: readonly IntentNode[]): string {
  return JSON.stringify(
    {
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      nodes,
    },
    null,
    2
  );
}
