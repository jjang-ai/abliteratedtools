// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import { useCallback, useMemo } from "react";
import { useShallow } from "zustand/react/shallow";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { resolveUiLanguage, translate, type I18nKey } from "@/lib/i18n";

export function useI18n() {
  const { uiLanguage, osLocale } = useWorkbenchStore(
    useShallow((s) => ({
      uiLanguage: s.settings.uiLanguage,
      osLocale: s.osLocale,
    }))
  );

  const resolved = useMemo(
    () => resolveUiLanguage(uiLanguage, osLocale ? [osLocale] : undefined),
    [uiLanguage, osLocale]
  );

  const t = useCallback(
    (key: I18nKey, vars?: Record<string, string | number>) => translate(resolved.lang, key, vars),
    [resolved.lang]
  );

  return {
    lang: resolved.lang,
    detected: resolved.detected,
    isAuto: resolved.isAuto,
    preference: uiLanguage ?? "auto",
    t,
  };
}
