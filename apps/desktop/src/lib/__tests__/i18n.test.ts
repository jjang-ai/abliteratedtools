// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import {
  EN_STRINGS,
  LANGUAGE_OPTIONS,
  SUPPORTED_LANGUAGES,
  TRANSLATIONS,
  detectSystemLanguage,
  normalizeLanguageTag,
  resolveUiLanguage,
  sanitizeUiLanguagePreference,
  translate,
  type I18nKey,
} from "../i18n";

test("normalizeLanguageTag handles BCP-47 locales and user short aliases (en/es/zh/kr/jp/rs)", () => {
  assert.equal(normalizeLanguageTag("en-US"), "en");
  assert.equal(normalizeLanguageTag("es-419"), "es");
  assert.equal(normalizeLanguageTag("zh-CN"), "zh");
  assert.equal(normalizeLanguageTag("zh_Hant_TW"), "zh");
  assert.equal(normalizeLanguageTag("ko-KR"), "ko");
  assert.equal(normalizeLanguageTag("kr"), "ko");
  assert.equal(normalizeLanguageTag("ja-JP"), "ja");
  assert.equal(normalizeLanguageTag("jp"), "ja");
  assert.equal(normalizeLanguageTag("ru-RU"), "ru");
  assert.equal(normalizeLanguageTag("rs"), "ru");
  assert.equal(normalizeLanguageTag("fr-FR"), null);
  assert.equal(normalizeLanguageTag(""), null);
});

test("detectSystemLanguage prioritizes explicit OS locale candidates and falls back cleanly", () => {
  assert.equal(detectSystemLanguage(["ja-JP", "en-US"]), "ja");
  assert.equal(detectSystemLanguage(["fr-FR", "ko-KR"]), "ko");
  assert.equal(detectSystemLanguage(["rs", "en"]), "ru");
  assert.equal(detectSystemLanguage(["zh_CN"]), "zh");
  assert.equal(detectSystemLanguage(["es-MX"]), "es");
});

test("resolveUiLanguage distinguishes auto OS detection from manual overrides", () => {
  const autoKo = resolveUiLanguage("auto", ["ko-KR"]);
  assert.equal(autoKo.lang, "ko");
  assert.equal(autoKo.detected, "ko");
  assert.equal(autoKo.isAuto, true);

  const forcedJa = resolveUiLanguage("ja", ["es-ES"]);
  assert.equal(forcedJa.lang, "ja");
  assert.equal(forcedJa.detected, "es");
  assert.equal(forcedJa.isAuto, false);

  assert.equal(sanitizeUiLanguagePreference("kr"), "ko");
  assert.equal(sanitizeUiLanguagePreference("jp"), "ja");
  assert.equal(sanitizeUiLanguagePreference("rs"), "ru");
  assert.equal(sanitizeUiLanguagePreference("unknown-xx", "auto"), "auto");
});

test("all 6 language tables have 100% key parity, non-empty values, and safe interpolation", () => {
  const enKeys = Object.keys(EN_STRINGS) as I18nKey[];
  assert.equal(SUPPORTED_LANGUAGES.length, 6);
  assert.equal(LANGUAGE_OPTIONS.length, 7);

  for (const lang of SUPPORTED_LANGUAGES) {
    const dict = TRANSLATIONS[lang];
    assert.ok(dict, `Missing dictionary for ${lang}`);
    for (const key of enKeys) {
      const val = dict[key];
      assert.equal(typeof val, "string", `Missing key '${key}' in locale '${lang}'`);
      assert.ok(val.trim().length > 0, `Empty translation for '${key}' in locale '${lang}'`);
    }
    const interpolated = translate(lang, "settings.language.detected", { lang: "日本語" });
    assert.ok(interpolated.includes("日本語"), `Interpolation failed in '${lang}'`);
    assert.equal(interpolated.includes("{{lang}}"), false);
  }
});
