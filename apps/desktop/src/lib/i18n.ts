// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import type { SupportedLanguage, UiLanguagePreference } from "@abliterated/contracts";

export interface LanguageOptionMeta {
  id: UiLanguagePreference;
  code: string;
  nativeLabel: string;
  englishLabel: string;
  bcp47: string;
}

export const SUPPORTED_LANGUAGES: readonly SupportedLanguage[] = [
  "en",
  "es",
  "zh",
  "ko",
  "ja",
  "ru",
] as const;

export const LANGUAGE_OPTIONS: readonly LanguageOptionMeta[] = [
  { id: "auto", code: "Auto", nativeLabel: "System", englishLabel: "System language", bcp47: "auto" },
  { id: "en", code: "en", nativeLabel: "English", englishLabel: "English", bcp47: "en" },
  { id: "es", code: "es", nativeLabel: "Español", englishLabel: "Spanish", bcp47: "es" },
  { id: "zh", code: "zh", nativeLabel: "中文 (简体)", englishLabel: "Chinese (Simplified)", bcp47: "zh-Hans" },
  { id: "ko", code: "ko", nativeLabel: "한국어", englishLabel: "Korean", bcp47: "ko" },
  { id: "ja", code: "ja", nativeLabel: "日本語", englishLabel: "Japanese", bcp47: "ja" },
  { id: "ru", code: "ru", nativeLabel: "Русский", englishLabel: "Russian", bcp47: "ru" },
] as const;

/**
 * Normalizes any BCP-47 locale tag or short alias (`en`, `es`, `zh`, `ko`/`kr`, `ja`/`jp`, `ru`/`rs`)
 * into a canonical SupportedLanguage, or returns `null` when unrecognized.
 */
export function normalizeLanguageTag(raw: unknown): SupportedLanguage | null {
  if (typeof raw !== "string") return null;
  const cleaned = raw.trim().toLowerCase().replace(/_/g, "-");
  if (!cleaned) return null;
  const primary = cleaned.split("-")[0] ?? "";
  switch (primary) {
    case "en":
      return "en";
    case "es":
      return "es";
    case "zh":
    case "cn":
      return "zh";
    case "ko":
    case "kr":
      return "ko";
    case "ja":
    case "jp":
      return "ja";
    case "ru":
    case "rs":
      return "ru";
    default:
      return null;
  }
}

export function sanitizeUiLanguagePreference(
  raw: unknown,
  fallback: UiLanguagePreference = "auto"
): UiLanguagePreference {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === "auto" || trimmed === "system") return "auto";
  return normalizeLanguageTag(trimmed) ?? fallback;
}

/**
 * Detects the best matching supported language from explicit OS locale candidates,
 * `navigator.languages`, `navigator.language`, and `Intl.DateTimeFormat().resolvedOptions().locale`.
 */
export function detectSystemLanguage(explicitCandidates?: readonly (string | null | undefined)[]): SupportedLanguage {
  const pool: string[] = [];

  if (explicitCandidates) {
    for (const c of explicitCandidates) {
      if (typeof c === "string" && c.trim()) pool.push(c.trim());
    }
  }

  if (typeof navigator !== "undefined") {
    if (Array.isArray(navigator.languages)) {
      for (const l of navigator.languages) {
        if (typeof l === "string" && l.trim()) pool.push(l.trim());
      }
    }
    if (typeof navigator.language === "string" && navigator.language.trim()) {
      pool.push(navigator.language.trim());
    }
  }

  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale;
    if (typeof intlLocale === "string" && intlLocale.trim()) {
      pool.push(intlLocale.trim());
    }
  } catch {
    // Ignore Intl errors in restricted runtimes
  }

  for (const candidate of pool) {
    const matched = normalizeLanguageTag(candidate);
    if (matched) return matched;
  }

  return "en";
}

export function resolveUiLanguage(
  preference: UiLanguagePreference | undefined,
  explicitSystemCandidates?: readonly (string | null | undefined)[]
): { lang: SupportedLanguage; detected: SupportedLanguage; isAuto: boolean } {
  const detected = detectSystemLanguage(explicitSystemCandidates);
  const pref = sanitizeUiLanguagePreference(preference, "auto");
  if (pref === "auto") {
    return { lang: detected, detected, isAuto: true };
  }
  return { lang: pref, detected, isAuto: false };
}

export function getLanguageMeta(lang: UiLanguagePreference): LanguageOptionMeta {
  return LANGUAGE_OPTIONS.find((o) => o.id === lang) ?? LANGUAGE_OPTIONS[1]!;
}

export const EN_STRINGS = {
  // Navigation & Activity Rail
  "nav.workspaces": "Workspaces",
  "nav.explorer": "Explorer",
  "nav.search": "Search",
  "nav.git": "Source Control",
  "nav.engagement": "Scope & Findings",
  "nav.http": "HTTP Traffic",
  "nav.scanners": "Scanners",
  "nav.settings": "Settings",

  // Titlebar & Shell Modes
  "titlebar.searchPlaceholder": "Search files, commands, targets, models…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "Harness",
  "titlebar.openFolder": "Open folder…",
  "titlebar.recentWorkspaces": "Recent workspaces",

  // StatusBar
  "status.language": "Language",
  "status.saving": "Saving…",
  "status.unsaved": "{{count}} unsaved",
  "status.running": "{{count}} running",

  // Workspaces Rail
  "workspaces.heading": "Workspaces",
  "workspaces.addButton": "Add workspace…",
  "workspaces.filterPlaceholder": "Filter workspaces and chats…",
  "workspaces.empty": "No workspaces added yet.",

  // Agent Dock & Composer
  "agent.newThread": "New chat",
  "agent.swarm": "Swarm",
  "agent.send": "Send",
  "agent.launch": "Launch",
  "agent.steer": "Steer",
  "agent.queue": "Queue",
  "agent.stop": "Stop",
  "agent.stopSwarm": "Stop swarm",
  "agent.directMode": "Direct",
  "agent.swarmMode": "Swarm",
  "agent.placeholder": "Ask to audit code, inspect diffs, or use @ for files and / for playbooks…",
  "agent.policyFullAuto": "Auto",
  "agent.policySemiAuto": "Semi",
  "agent.policyAsk": "Ask",

  // Harness Mode
  "harness.missions": "Chats",
  "harness.ideWorkbench": "IDE",
  "harness.inspector": "Inspector",
  "harness.tabSteps": "Steps",
  "harness.tabPlan": "Plan",
  "harness.tabFiles": "Files",
  "harness.tabSwarm": "Swarm",
  "harness.peek": "Peek",
  "harness.hidePeek": "Hide peek",
  "harness.openFullIde": "Open IDE",
  "harness.backToMission": "Back to chat",
  "harness.todoPlan": "Plan",
  "harness.workspaceMemory": "Workspace notes",

  // Bottom Drawer
  "drawer.terminal": "Terminal",
  "drawer.processes": "Processes",
  "drawer.problems": "Problems",
  "drawer.proxy": "Proxy",
  "drawer.tools": "Tools",
  "drawer.auditLog": "Audit log",

  // Settings Navigation & Language Panel
  "settings.title": "Settings",
  "settings.group.workspace": "Workspace",
  "settings.group.securityNetwork": "Security & Network",
  "settings.group.system": "System",
  "settings.searchPlaceholder": "Search settings…",
  "settings.sec.providers": "Providers & Models",
  "settings.sec.agentDefaults": "Agent & Harness",
  "settings.sec.appearance": "General",
  "settings.sec.safety": "Scope & Security",
  "settings.sec.proxy": "Network & Proxy",
  "settings.sec.system": "Advanced",
  "settings.sec.keybindings": "Shortcuts & Data",

  "settings.language.heading": "Language",
  "settings.language.desc": "Match your system language or choose a specific interface language.",
  "settings.language.detected": "System: {{lang}}",
  "settings.language.active": "Current: {{lang}}",
  "settings.language.autoOption": "System ({{lang}})",

  // Command Palette
  "palette.placeholder": "Type a command, file, @symbol, #workspace, or :line…",
  "palette.noMatches": "No matching commands or files.",
  "palette.groupLanguage": "Language",
  "palette.switchLanguage": "Language: {{lang}}",
} as const;

export type I18nKey = keyof typeof EN_STRINGS;

const ES_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "Espacios",
  "nav.explorer": "Explorador",
  "nav.search": "Buscar",
  "nav.git": "Control de código",
  "nav.engagement": "Alcance y hallazgos",
  "nav.http": "Tráfico HTTP",
  "nav.scanners": "Escáneres",
  "nav.settings": "Configuración",

  "titlebar.searchPlaceholder": "Buscar archivos, comandos, objetivos, modelos…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "Harness",
  "titlebar.openFolder": "Abrir carpeta…",
  "titlebar.recentWorkspaces": "Espacios recientes",

  "status.language": "Idioma",
  "status.saving": "Guardando…",
  "status.unsaved": "{{count}} sin guardar",
  "status.running": "{{count}} en curso",

  "workspaces.heading": "Espacios",
  "workspaces.addButton": "Añadir espacio…",
  "workspaces.filterPlaceholder": "Filtrar espacios y chats…",
  "workspaces.empty": "Aún no hay espacios añadidos.",

  "agent.newThread": "Nuevo chat",
  "agent.swarm": "Enjambre",
  "agent.send": "Enviar",
  "agent.launch": "Lanzar",
  "agent.steer": "Guiar",
  "agent.queue": "En cola",
  "agent.stop": "Detener",
  "agent.stopSwarm": "Detener enjambre",
  "agent.directMode": "Directo",
  "agent.swarmMode": "Enjambre",
  "agent.placeholder": "Pide auditar código, revisar diffs o usa @ para archivos y / para guías…",
  "agent.policyFullAuto": "Auto",
  "agent.policySemiAuto": "Semi",
  "agent.policyAsk": "Pedir",

  "harness.missions": "Chats",
  "harness.ideWorkbench": "IDE",
  "harness.inspector": "Inspector",
  "harness.tabSteps": "Pasos",
  "harness.tabPlan": "Plan",
  "harness.tabFiles": "Archivos",
  "harness.tabSwarm": "Enjambre",
  "harness.peek": "Vista",
  "harness.hidePeek": "Ocultar",
  "harness.openFullIde": "Abrir IDE",
  "harness.backToMission": "Volver al chat",
  "harness.todoPlan": "Plan",
  "harness.workspaceMemory": "Notas del espacio",

  "drawer.terminal": "Terminal",
  "drawer.processes": "Procesos",
  "drawer.problems": "Problemas",
  "drawer.proxy": "Proxy",
  "drawer.tools": "Herramientas",
  "drawer.auditLog": "Registro de auditoría",

  "settings.title": "Configuración",
  "settings.group.workspace": "Espacio de trabajo",
  "settings.group.securityNetwork": "Seguridad y red",
  "settings.group.system": "Sistema",
  "settings.searchPlaceholder": "Buscar ajustes…",
  "settings.sec.providers": "Proveedores y modelos",
  "settings.sec.agentDefaults": "Agente y arnés",
  "settings.sec.appearance": "General",
  "settings.sec.safety": "Alcance y seguridad",
  "settings.sec.proxy": "Red y proxy",
  "settings.sec.system": "Avanzado",
  "settings.sec.keybindings": "Atajos y datos",

  "settings.language.heading": "Idioma",
  "settings.language.desc": "Usa el idioma de tu sistema o elige un idioma específico.",
  "settings.language.detected": "Sistema: {{lang}}",
  "settings.language.active": "Actual: {{lang}}",
  "settings.language.autoOption": "Sistema ({{lang}})",

  "palette.placeholder": "Escribe un comando, archivo, @símbolo, #espacio o :línea…",
  "palette.noMatches": "No hay comandos ni archivos coincidentes.",
  "palette.groupLanguage": "Idioma",
  "palette.switchLanguage": "Idioma: {{lang}}",
};

const ZH_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "工作区",
  "nav.explorer": "资源管理器",
  "nav.search": "搜索",
  "nav.git": "源代码管理",
  "nav.engagement": "范围与漏洞",
  "nav.http": "HTTP 流量",
  "nav.scanners": "扫描器",
  "nav.settings": "设置",

  "titlebar.searchPlaceholder": "搜索文件、命令、目标、模型…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "Harness",
  "titlebar.openFolder": "打开文件夹…",
  "titlebar.recentWorkspaces": "最近的工作区",

  "status.language": "语言",
  "status.saving": "保存中…",
  "status.unsaved": "{{count}} 个未保存",
  "status.running": "{{count}} 运行中",

  "workspaces.heading": "工作区",
  "workspaces.addButton": "添加工作区…",
  "workspaces.filterPlaceholder": "筛选工作区和对话…",
  "workspaces.empty": "尚未添加工作区。",

  "agent.newThread": "新建对话",
  "agent.swarm": "蜂群",
  "agent.send": "发送",
  "agent.launch": "启动",
  "agent.steer": "引导",
  "agent.queue": "排队",
  "agent.stop": "停止",
  "agent.stopSwarm": "停止蜂群",
  "agent.directMode": "单线程",
  "agent.swarmMode": "蜂群",
  "agent.placeholder": "输入审计或开发任务，使用 @ 引用文件，/ 调用剧本…",
  "agent.policyFullAuto": "全自动",
  "agent.policySemiAuto": "半自动",
  "agent.policyAsk": "确认",

  "harness.missions": "对话",
  "harness.ideWorkbench": "IDE",
  "harness.inspector": "检查器",
  "harness.tabSteps": "步骤",
  "harness.tabPlan": "计划",
  "harness.tabFiles": "文件",
  "harness.tabSwarm": "蜂群",
  "harness.peek": "速览",
  "harness.hidePeek": "收起",
  "harness.openFullIde": "打开 IDE",
  "harness.backToMission": "返回对话",
  "harness.todoPlan": "计划",
  "harness.workspaceMemory": "工作区笔记",

  "drawer.terminal": "终端",
  "drawer.processes": "进程",
  "drawer.problems": "问题",
  "drawer.proxy": "代理",
  "drawer.tools": "工具",
  "drawer.auditLog": "审计日志",

  "settings.title": "设置",
  "settings.group.workspace": "工作区",
  "settings.group.securityNetwork": "安全与网络",
  "settings.group.system": "系统",
  "settings.searchPlaceholder": "搜索设置…",
  "settings.sec.providers": "模型提供商",
  "settings.sec.agentDefaults": "智能体与框架",
  "settings.sec.appearance": "常规",
  "settings.sec.safety": "范围与安全",
  "settings.sec.proxy": "网络与代理",
  "settings.sec.system": "高级",
  "settings.sec.keybindings": "快捷键与数据",

  "settings.language.heading": "语言",
  "settings.language.desc": "跟随系统语言或手动选择界面语言。",
  "settings.language.detected": "系统：{{lang}}",
  "settings.language.active": "当前：{{lang}}",
  "settings.language.autoOption": "系统 ({{lang}})",

  "palette.placeholder": "输入命令、文件、@符号、#工作区或 :行号…",
  "palette.noMatches": "没有匹配的命令或文件。",
  "palette.groupLanguage": "语言",
  "palette.switchLanguage": "语言：{{lang}}",
};

const KO_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "작업 공간",
  "nav.explorer": "탐색기",
  "nav.search": "검색",
  "nav.git": "소스 제어",
  "nav.engagement": "범위 및 취약점",
  "nav.http": "HTTP 트래픽",
  "nav.scanners": "스캐너",
  "nav.settings": "설정",

  "titlebar.searchPlaceholder": "파일, 명령, 대상, 모델 검색…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "하네스",
  "titlebar.openFolder": "폴더 열기…",
  "titlebar.recentWorkspaces": "최근 작업 공간",

  "status.language": "언어",
  "status.saving": "저장 중…",
  "status.unsaved": "{{count}}개 미저장",
  "status.running": "{{count}}개 실행 중",

  "workspaces.heading": "작업 공간",
  "workspaces.addButton": "작업 공간 추가…",
  "workspaces.filterPlaceholder": "작업 공간과 채팅 필터…",
  "workspaces.empty": "추가된 작업 공간이 없습니다.",

  "agent.newThread": "새 채팅",
  "agent.swarm": "스웜",
  "agent.send": "전송",
  "agent.launch": "실행",
  "agent.steer": "조정",
  "agent.queue": "대기열",
  "agent.stop": "중지",
  "agent.stopSwarm": "스웜 중지",
  "agent.directMode": "단일 스레드",
  "agent.swarmMode": "스웜",
  "agent.placeholder": "코드 감사나 diff 검사를 요청하세요 (@ 파일, / 플레이북)…",
  "agent.policyFullAuto": "자동",
  "agent.policySemiAuto": "반자동",
  "agent.policyAsk": "확인",

  "harness.missions": "채팅",
  "harness.ideWorkbench": "IDE",
  "harness.inspector": "인스펙터",
  "harness.tabSteps": "단계",
  "harness.tabPlan": "계획",
  "harness.tabFiles": "파일",
  "harness.tabSwarm": "스웜",
  "harness.peek": "미리보기",
  "harness.hidePeek": "닫기",
  "harness.openFullIde": "IDE 열기",
  "harness.backToMission": "채팅으로",
  "harness.todoPlan": "계획",
  "harness.workspaceMemory": "작업 공간 메모",

  "drawer.terminal": "터미널",
  "drawer.processes": "프로세스",
  "drawer.problems": "문제",
  "drawer.proxy": "프록시",
  "drawer.tools": "도구",
  "drawer.auditLog": "감사 로그",

  "settings.title": "설정",
  "settings.group.workspace": "작업 공간",
  "settings.group.securityNetwork": "보안 및 네트워크",
  "settings.group.system": "시스템",
  "settings.searchPlaceholder": "설정 검색…",
  "settings.sec.providers": "프로바이더 및 모델",
  "settings.sec.agentDefaults": "에이전트 및 하네스",
  "settings.sec.appearance": "일반",
  "settings.sec.safety": "범위 및 보안",
  "settings.sec.proxy": "네트워크 및 프록시",
  "settings.sec.system": "고급",
  "settings.sec.keybindings": "단축키 및 데이터",

  "settings.language.heading": "언어",
  "settings.language.desc": "시스템 언어를 따르거나 인터페이스 언어를 직접 선택합니다.",
  "settings.language.detected": "시스템: {{lang}}",
  "settings.language.active": "현재: {{lang}}",
  "settings.language.autoOption": "시스템 ({{lang}})",

  "palette.placeholder": "명령, 파일, @심볼, #작업공간 또는 :줄 번호 입력…",
  "palette.noMatches": "일치하는 명령이나 파일이 없습니다.",
  "palette.groupLanguage": "언어",
  "palette.switchLanguage": "언어: {{lang}}",
};

const JA_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "ワークスペース",
  "nav.explorer": "エクスプローラー",
  "nav.search": "検索",
  "nav.git": "ソース管理",
  "nav.engagement": "スコープと検出結果",
  "nav.http": "HTTP 通信",
  "nav.scanners": "スキャナー",
  "nav.settings": "設定",

  "titlebar.searchPlaceholder": "ファイル、コマンド、ターゲット、モデルを検索…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "ハーネス",
  "titlebar.openFolder": "フォルダを開く…",
  "titlebar.recentWorkspaces": "最近のワークスペース",

  "status.language": "言語",
  "status.saving": "保存中…",
  "status.unsaved": "{{count}}件未保存",
  "status.running": "{{count}}件実行中",

  "workspaces.heading": "ワークスペース",
  "workspaces.addButton": "ワークスペースを追加…",
  "workspaces.filterPlaceholder": "ワークスペースとチャットを絞り込み…",
  "workspaces.empty": "ワークスペースがまだありません。",

  "agent.newThread": "新規チャット",
  "agent.swarm": "スウォーム",
  "agent.send": "送信",
  "agent.launch": "起動",
  "agent.steer": "誘導",
  "agent.queue": "予約",
  "agent.stop": "停止",
  "agent.stopSwarm": "スウォーム停止",
  "agent.directMode": "ダイレクト",
  "agent.swarmMode": "スウォーム",
  "agent.placeholder": "コード監査や差分確認を依頼（@ ファイル、/ プレイブック）…",
  "agent.policyFullAuto": "自動",
  "agent.policySemiAuto": "半自動",
  "agent.policyAsk": "確認",

  "harness.missions": "チャット",
  "harness.ideWorkbench": "IDE",
  "harness.inspector": "インスペクター",
  "harness.tabSteps": "手順",
  "harness.tabPlan": "計画",
  "harness.tabFiles": "ファイル",
  "harness.tabSwarm": "スウォーム",
  "harness.peek": "ピーク",
  "harness.hidePeek": "閉じる",
  "harness.openFullIde": "IDE を開く",
  "harness.backToMission": "チャットへ",
  "harness.todoPlan": "計画",
  "harness.workspaceMemory": "ワークスペースメモ",

  "drawer.terminal": "ターミナル",
  "drawer.processes": "プロセス",
  "drawer.problems": "問題",
  "drawer.proxy": "プロキシ",
  "drawer.tools": "ツール",
  "drawer.auditLog": "監査ログ",

  "settings.title": "設定",
  "settings.group.workspace": "ワークスペース",
  "settings.group.securityNetwork": "セキュリティとネットワーク",
  "settings.group.system": "システム",
  "settings.searchPlaceholder": "設定を検索…",
  "settings.sec.providers": "プロバイダーとモデル",
  "settings.sec.agentDefaults": "エージェントとハーネス",
  "settings.sec.appearance": "一般",
  "settings.sec.safety": "スコープとセキュリティ",
  "settings.sec.proxy": "ネットワークとプロキシ",
  "settings.sec.system": "詳細",
  "settings.sec.keybindings": "ショートカットとデータ",

  "settings.language.heading": "言語",
  "settings.language.desc": "システム言語に合わせるか、表示言語を選択します。",
  "settings.language.detected": "システム: {{lang}}",
  "settings.language.active": "現在: {{lang}}",
  "settings.language.autoOption": "システム ({{lang}})",

  "palette.placeholder": "コマンド、ファイル、@シンボル、#ワークスペース、:行番号を入力…",
  "palette.noMatches": "一致するコマンドやファイルがありません。",
  "palette.groupLanguage": "言語",
  "palette.switchLanguage": "言語: {{lang}}",
};

const RU_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "Проекты",
  "nav.explorer": "Проводник",
  "nav.search": "Поиск",
  "nav.git": "Управление кодом",
  "nav.engagement": "Скоуп и находки",
  "nav.http": "HTTP-трафик",
  "nav.scanners": "Сканеры",
  "nav.settings": "Настройки",

  "titlebar.searchPlaceholder": "Поиск файлов, команд, целей, моделей…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "Харнесс",
  "titlebar.openFolder": "Открыть папку…",
  "titlebar.recentWorkspaces": "Недавние проекты",

  "status.language": "Язык",
  "status.saving": "Сохранение…",
  "status.unsaved": "Не сохр.: {{count}}",
  "status.running": "Активно: {{count}}",

  "workspaces.heading": "Проекты",
  "workspaces.addButton": "Добавить проект…",
  "workspaces.filterPlaceholder": "Фильтр проектов и чатов…",
  "workspaces.empty": "Проекты ещё не добавлены.",

  "agent.newThread": "Новый чат",
  "agent.swarm": "Рой",
  "agent.send": "Отправить",
  "agent.launch": "Запуск",
  "agent.steer": "Направить",
  "agent.queue": "В очередь",
  "agent.stop": "Стоп",
  "agent.stopSwarm": "Стоп рой",
  "agent.directMode": "Прямой",
  "agent.swarmMode": "Рой",
  "agent.placeholder": "Попросите провести аудит кода или diff (@ файлы, / сценарии)…",
  "agent.policyFullAuto": "Авто",
  "agent.policySemiAuto": "Полу",
  "agent.policyAsk": "Запрос",

  "harness.missions": "Чаты",
  "harness.ideWorkbench": "IDE",
  "harness.inspector": "Инспектор",
  "harness.tabSteps": "Шаги",
  "harness.tabPlan": "План",
  "harness.tabFiles": "Файлы",
  "harness.tabSwarm": "Рой",
  "harness.peek": "Просмотр",
  "harness.hidePeek": "Скрыть",
  "harness.openFullIde": "Открыть IDE",
  "harness.backToMission": "К чату",
  "harness.todoPlan": "План",
  "harness.workspaceMemory": "Заметки проекта",

  "drawer.terminal": "Терминал",
  "drawer.processes": "Процессы",
  "drawer.problems": "Проблемы",
  "drawer.proxy": "Прокси",
  "drawer.tools": "Инструменты",
  "drawer.auditLog": "Журнал аудита",

  "settings.title": "Настройки",
  "settings.group.workspace": "Рабочая среда",
  "settings.group.securityNetwork": "Безопасность и сеть",
  "settings.group.system": "Система",
  "settings.searchPlaceholder": "Поиск настроек…",
  "settings.sec.providers": "Провайдеры и модели",
  "settings.sec.agentDefaults": "Агент и контур",
  "settings.sec.appearance": "Общие",
  "settings.sec.safety": "Скоуп и безопасность",
  "settings.sec.proxy": "Сеть и прокси",
  "settings.sec.system": "Расширенные",
  "settings.sec.keybindings": "Клавиши и данные",

  "settings.language.heading": "Язык",
  "settings.language.desc": "Использовать язык системы или выбрать язык интерфейса вручную.",
  "settings.language.detected": "Система: {{lang}}",
  "settings.language.active": "Текущий: {{lang}}",
  "settings.language.autoOption": "Система ({{lang}})",

  "palette.placeholder": "Введите команду, файл, @символ, #проект или :строку…",
  "palette.noMatches": "Совпадающие команды или файлы не найдены.",
  "palette.groupLanguage": "Язык",
  "palette.switchLanguage": "Язык: {{lang}}",
};

export const TRANSLATIONS: Record<SupportedLanguage, Record<I18nKey, string>> = {
  en: EN_STRINGS,
  es: ES_STRINGS,
  zh: ZH_STRINGS,
  ko: KO_STRINGS,
  ja: JA_STRINGS,
  ru: RU_STRINGS,
};

export function translate(
  lang: SupportedLanguage,
  key: I18nKey,
  vars?: Record<string, string | number>
): string {
  const table = TRANSLATIONS[lang] ?? EN_STRINGS;
  let text = table[key] ?? EN_STRINGS[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      text = text.replaceAll(`{{${k}}}`, String(v));
    }
  }
  return text;
}
