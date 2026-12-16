// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

function scoreTarget(query: string, qLower: string, target: string): number | null {
  if (!target || query.length > target.length) return null;
  const tLower = target.toLowerCase();

  let qi = 0;
  let score = 0;
  let consecutive = 0;
  let firstMatchIdx = -1;

  for (let ci = 0; ci < target.length && qi < qLower.length; ci += 1) {
    if (tLower[ci] !== qLower[qi]) {
      consecutive = 0;
      continue;
    }

    if (firstMatchIdx < 0) firstMatchIdx = ci;
    consecutive += 1;

    // Base hit + contiguous run bonus
    score += 10 + (consecutive > 1 ? 12 * Math.min(consecutive - 1, 6) : 0);

    // Exact case match bonus
    if (target[ci] === query[qi]) {
      score += 2;
    }

    // Start-of-string, separator boundary, or camelCase boundary bonus
    if (ci === 0) {
      score += 24;
    } else {
      const prev = target[ci - 1];
      const cur = target[ci];
      const isSepBoundary =
        prev === "/" || prev === "\\" || prev === "_" || prev === "-" || prev === "." || prev === " " || prev === ":";
      const isCamelBoundary = prev >= "a" && prev <= "z" && cur >= "A" && cur <= "Z";
      if (isSepBoundary || isCamelBoundary) {
        score += 18;
      }
    }

    qi += 1;
  }

  if (qi < qLower.length) return null;

  if (tLower.includes(qLower)) {
    score += 20;
  }
  if (tLower.startsWith(qLower)) {
    score += 30;
  }
  score -= target.length * 0.05;
  score -= firstMatchIdx * 0.15;

  return score;
}

/**
 * Linear-time O(n) IDE fuzzy subsequence matcher.
 * Evaluates both the full path and the filename basename so queries like "cw"
 * strongly prefer "CenterWorkbench.tsx" over scattered path-segment hits.
 */
export function fuzzyScore(rawQuery: string, candidate: string): number | null {
  const query = rawQuery.trim().replace(/\s+/g, "");
  if (!query) return 0;
  if (!candidate) return null;

  const qLower = query.toLowerCase();
  const fullScore = scoreTarget(query, qLower, candidate);

  const lastSlash = Math.max(candidate.lastIndexOf("/"), candidate.lastIndexOf("\\"));
  if (lastSlash >= 0 && lastSlash + 1 < candidate.length) {
    const base = candidate.slice(lastSlash + 1);
    const baseScore = scoreTarget(query, qLower, base);
    if (baseScore !== null) {
      const boostedBase = baseScore + 35 - candidate.length * 0.01;
      const best = fullScore !== null ? Math.max(fullScore, boostedBase) : boostedBase;
      return Math.round(best * 100) / 100;
    }
  }

  return fullScore !== null ? Math.round(fullScore * 100) / 100 : null;
}
