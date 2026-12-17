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
  { id: "auto", code: "AUTO", nativeLabel: "Auto (System)", englishLabel: "Auto-Detect System Language", bcp47: "auto" },
  { id: "en", code: "EN", nativeLabel: "English", englishLabel: "English", bcp47: "en" },
  { id: "es", code: "ES", nativeLabel: "Español", englishLabel: "Spanish", bcp47: "es" },
  { id: "zh", code: "中文", nativeLabel: "中文 (简体)", englishLabel: "Chinese (Simplified)", bcp47: "zh-Hans" },
  { id: "ko", code: "KR", nativeLabel: "한국어", englishLabel: "Korean", bcp47: "ko" },
  { id: "ja", code: "JP", nativeLabel: "日本語", englishLabel: "Japanese", bcp47: "ja" },
  { id: "ru", code: "RU", nativeLabel: "Русский", englishLabel: "Russian", bcp47: "ru" },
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
  "nav.workspaces": "Workspaces & Chats",
  "nav.explorer": "Explorer",
  "nav.search": "Search",
  "nav.git": "Source Control & Checkpoints",
  "nav.engagement": "Engagement, Scope & Findings",
  "nav.http": "HTTP / API Workbench",
  "nav.scanners": "Scanners, Audits & MCP",
  "nav.commandPalette": "Command Palette",
  "nav.settings": "Settings & Preferences",
  "nav.switchTheme": "Switch Theme",

  // Titlebar & Shell Modes
  "titlebar.searchPlaceholder": "Search files, commands, targets, models…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "Harness",
  "titlebar.scope": "Scope",
  "titlebar.proxy": "Proxy",
  "titlebar.processes": "Processes",
  "titlebar.options": "Window & Options",
  "titlebar.openFolder": "Open Folder…",
  "titlebar.recentWorkspaces": "Recent Workspaces",

  // StatusBar
  "status.ide": "IDE",
  "status.harness": "HARNESS",
  "status.fullAuto": "Full Auto",
  "status.semiAuto": "Semi-Auto",
  "status.alwaysAsk": "Always Ask",
  "status.saveAll": "Save All",
  "status.language": "Language",
  "status.saving": "Saving…",
  "status.unsaved": "{{count}} unsaved",
  "status.running": "{{count}} running",

  // Workspaces Rail
  "workspaces.heading": "Workspaces",
  "workspaces.addButton": "Add Workspace…",
  "workspaces.filterPlaceholder": "Filter workspaces & chats…",
  "workspaces.empty": "No workspaces added yet.",

  // Agent Dock & Composer
  "agent.newThread": "New Mission",
  "agent.swarm": "Swarm",
  "agent.config": "Config",
  "agent.send": "Send",
  "agent.launch": "Launch",
  "agent.steer": "Steer",
  "agent.queue": "Queue",
  "agent.stop": "Stop",
  "agent.stopSwarm": "Stop Swarm",
  "agent.directMode": "Direct",
  "agent.swarmMode": "Swarm",
  "agent.placeholder": "Ask agent to audit code, inspect diffs, or type @ for files · / for playbooks…",
  "agent.connectLyber": "Connect Lyber.ai (#1 Recommended)",
  "agent.connectOneClick": "Connect in 1 Click",
  "agent.signInLyber": "Sign in with Lyber.ai",
  "agent.signingIn": "Signing in…",
  "agent.keys": "Keys",
  "agent.policyFullAuto": "Auto",
  "agent.policySemiAuto": "Semi",
  "agent.policyAsk": "Ask",
  "agent.planEmpty": "No todo items yet",

  // Pure Harness Mode
  "harness.missions": "Missions",
  "harness.sessions": "Sessions",
  "harness.open": "Open",
  "harness.newMission": "+ New Mission",
  "harness.filterMissions": "Filter missions or model…",
  "harness.ideWorkbench": "IDE Workbench",
  "harness.inspector": "Harness Inspector",
  "harness.tabSteps": "Steps",
  "harness.tabPlan": "Plan",
  "harness.tabFiles": "Files",
  "harness.tabSwarm": "Swarm",
  "harness.peek": "Peek",
  "harness.hidePeek": "Hide Peek",
  "harness.openFullIde": "Open Full IDE",
  "harness.backToMission": "Back to Mission",
  "harness.todoPlan": "Autonomous Todo Plan",
  "harness.workspaceMemory": "Workspace Memory",

  // Bottom Drawer
  "drawer.terminal": "Terminal",
  "drawer.processes": "Processes",
  "drawer.problems": "Problems & SAST",
  "drawer.proxy": "Proxy Stream",
  "drawer.tools": "Tool Runs",
  "drawer.auditLog": "Agent Audit",

  // Settings Navigation & Language Panel
  "settings.title": "Settings",
  "settings.group.workspace": "Workspace",
  "settings.group.securityNetwork": "Security & Network",
  "settings.group.system": "System",
  "settings.searchPlaceholder": "Search settings & keys…",
  "settings.sec.providers": "Providers & Keychain",
  "settings.sec.protocolLab": "Protocol & Parser Lab",
  "settings.sec.mcp": "MCP Servers (Stdio)",
  "settings.sec.agentDefaults": "Agent Defaults & Wiring",
  "settings.sec.appearance": "Appearance & Language",
  "settings.sec.accessibility": "Accessibility (WCAG)",
  "settings.sec.safety": "RoE & Agent Hardening",
  "settings.sec.terminal": "Terminal & PTY",
  "settings.sec.proxy": "HTTP Proxy & Local CA",
  "settings.sec.sessions": "Sessions & Bundles",
  "settings.sec.system": "System & OS Perms",
  "settings.sec.keybindings": "Keybindings",
  "settings.sec.about": "About & Credits",

  "settings.language.heading": "Interface Language & Auto-Detection",
  "settings.language.desc": "Automatically matches your OS language or lets you override across English, Español, 中文, 한국어, 日本語, and Русский.",
  "settings.language.detected": "System detected: {{lang}}",
  "settings.language.active": "Active: {{lang}}",
  "settings.language.autoOption": "Auto (System · {{lang}})",

  // Command Palette
  "palette.placeholder": "Type a command, file, @symbol, #workspace, or :line…",
  "palette.noMatches": "No matching commands or files.",
  "palette.groupLanguage": "Language & Locale",
  "palette.switchLanguage": "Language: {{lang}}",
} as const;

export type I18nKey = keyof typeof EN_STRINGS;

const ES_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "Espacios y chats",
  "nav.explorer": "Explorador",
  "nav.search": "Buscar",
  "nav.git": "Control de código y puntos de control",
  "nav.engagement": "Alcance, objetivos y hallazgos",
  "nav.http": "Banco HTTP / API",
  "nav.scanners": "Escáneres, auditorías y MCP",
  "nav.commandPalette": "Paleta de comandos",
  "nav.settings": "Configuración y preferencias",
  "nav.switchTheme": "Cambiar tema",

  "titlebar.searchPlaceholder": "Buscar archivos, comandos, objetivos, modelos…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "Harness",
  "titlebar.scope": "Alcance",
  "titlebar.proxy": "Proxy",
  "titlebar.processes": "Procesos",
  "titlebar.options": "Ventana y opciones",
  "titlebar.openFolder": "Abrir carpeta…",
  "titlebar.recentWorkspaces": "Espacios recientes",

  "status.ide": "IDE",
  "status.harness": "HARNESS",
  "status.fullAuto": "Auto total",
  "status.semiAuto": "Semi-auto",
  "status.alwaysAsk": "Preguntar",
  "status.saveAll": "Guardar todo",
  "status.language": "Idioma",
  "status.saving": "Guardando…",
  "status.unsaved": "{{count}} sin guardar",
  "status.running": "{{count}} en curso",

  "workspaces.heading": "Espacios",
  "workspaces.addButton": "Añadir espacio…",
  "workspaces.filterPlaceholder": "Filtrar espacios y chats…",
  "workspaces.empty": "Aún no hay espacios añadidos.",

  "agent.newThread": "Nueva misión",
  "agent.swarm": "Enjambre",
  "agent.config": "Ajustes",
  "agent.send": "Enviar",
  "agent.launch": "Lanzar",
  "agent.steer": "Guiar",
  "agent.queue": "En cola",
  "agent.stop": "Detener",
  "agent.stopSwarm": "Detener enjambre",
  "agent.directMode": "Directo",
  "agent.swarmMode": "Enjambre",
  "agent.placeholder": "Pide al agente auditar código, revisar diffs o usa @ archivos · / playbooks…",
  "agent.connectLyber": "Conectar Lyber.ai (#1 Recomendado)",
  "agent.connectOneClick": "Conectar en 1 clic",
  "agent.signInLyber": "Iniciar sesión en Lyber.ai",
  "agent.signingIn": "Iniciando sesión…",
  "agent.keys": "Claves",
  "agent.policyFullAuto": "Auto",
  "agent.policySemiAuto": "Semi",
  "agent.policyAsk": "Pedir",
  "agent.planEmpty": "Sin tareas todavía",

  "harness.missions": "Misiones",
  "harness.sessions": "Sesiones",
  "harness.open": "Abrir",
  "harness.newMission": "+ Nueva misión",
  "harness.filterMissions": "Filtrar misiones o modelo…",
  "harness.ideWorkbench": "Modo IDE",
  "harness.inspector": "Inspector Harness",
  "harness.tabSteps": "Pasos",
  "harness.tabPlan": "Plan",
  "harness.tabFiles": "Archivos",
  "harness.tabSwarm": "Enjambre",
  "harness.peek": "Vista",
  "harness.hidePeek": "Ocultar",
  "harness.openFullIde": "Abrir IDE",
  "harness.backToMission": "Volver",
  "harness.todoPlan": "Plan autónomo",
  "harness.workspaceMemory": "Memoria del espacio",

  "drawer.terminal": "Terminal",
  "drawer.processes": "Procesos",
  "drawer.problems": "Problemas y SAST",
  "drawer.proxy": "Flujo Proxy",
  "drawer.tools": "Herramientas",
  "drawer.auditLog": "Auditoría",

  "settings.title": "Configuración",
  "settings.group.workspace": "Espacio de trabajo",
  "settings.group.securityNetwork": "Seguridad y red",
  "settings.group.system": "Sistema",
  "settings.searchPlaceholder": "Buscar ajustes y atajos…",
  "settings.sec.providers": "Proveedores y Keychain",
  "settings.sec.protocolLab": "Laboratorio de protocolos",
  "settings.sec.mcp": "Servidores MCP (Stdio)",
  "settings.sec.agentDefaults": "Agente y permisos",
  "settings.sec.appearance": "Apariencia e idioma",
  "settings.sec.accessibility": "Accesibilidad (WCAG)",
  "settings.sec.safety": "RoE y blindaje",
  "settings.sec.terminal": "Terminal y PTY",
  "settings.sec.proxy": "Proxy HTTP y CA local",
  "settings.sec.sessions": "Sesiones y paquetes",
  "settings.sec.system": "Sistema y permisos del SO",
  "settings.sec.keybindings": "Atajos de teclado",
  "settings.sec.about": "Acerca de y créditos",

  "settings.language.heading": "Idioma de la interfaz y autodetección",
  "settings.language.desc": "Detecta automáticamente el idioma de tu sistema o elige manualmente entre English, Español, 中文, 한국어, 日本語 y Русский.",
  "settings.language.detected": "Detectado del sistema: {{lang}}",
  "settings.language.active": "Activo: {{lang}}",
  "settings.language.autoOption": "Auto (Sistema · {{lang}})",

  "palette.placeholder": "Escribe un comando, archivo, @símbolo, #espacio o :línea…",
  "palette.noMatches": "No hay comandos ni archivos coincidentes.",
  "palette.groupLanguage": "Idioma y región",
  "palette.switchLanguage": "Idioma: {{lang}}",
};

const ZH_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "工作区与对话",
  "nav.explorer": "资源管理器",
  "nav.search": "搜索",
  "nav.git": "源代码管理与检查点",
  "nav.engagement": "任务范围与漏洞记录",
  "nav.http": "HTTP / API 工作台",
  "nav.scanners": "扫描器、审计雷达与 MCP",
  "nav.commandPalette": "命令面板",
  "nav.settings": "设置与偏好",
  "nav.switchTheme": "切换主题",

  "titlebar.searchPlaceholder": "搜索文件、命令、目标、模型…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "纯 Harness",
  "titlebar.scope": "范围",
  "titlebar.proxy": "代理",
  "titlebar.processes": "后台进程",
  "titlebar.options": "窗口与选项",
  "titlebar.openFolder": "打开文件夹…",
  "titlebar.recentWorkspaces": "最近的工作区",

  "status.ide": "IDE",
  "status.harness": "HARNESS",
  "status.fullAuto": "全自动",
  "status.semiAuto": "半自动",
  "status.alwaysAsk": "每次确认",
  "status.saveAll": "全部保存",
  "status.language": "语言",
  "status.saving": "保存中…",
  "status.unsaved": "{{count}} 个未保存",
  "status.running": "{{count}} 运行中",

  "workspaces.heading": "工作区",
  "workspaces.addButton": "添加工作区…",
  "workspaces.filterPlaceholder": "筛选工作区与对话…",
  "workspaces.empty": "尚未添加工作区。",

  "agent.newThread": "新建任务",
  "agent.swarm": "多路集群",
  "agent.config": "配置",
  "agent.send": "发送",
  "agent.launch": "启动",
  "agent.steer": "引导",
  "agent.queue": "排队",
  "agent.stop": "停止",
  "agent.stopSwarm": "停止蜂群",
  "agent.directMode": "单线程",
  "agent.swarmMode": "蜂群",
  "agent.placeholder": "让智能体审计代码、检查差异，输入 @ 引用文件 · / 调用剧本…",
  "agent.connectLyber": "连接 Lyber.ai（#1 推荐）",
  "agent.connectOneClick": "一键连接",
  "agent.signInLyber": "登录 Lyber.ai",
  "agent.signingIn": "正在登录…",
  "agent.keys": "密钥",
  "agent.policyFullAuto": "全自动",
  "agent.policySemiAuto": "半自动",
  "agent.policyAsk": "确认",
  "agent.planEmpty": "暂无待办步骤",

  "harness.missions": "任务",
  "harness.sessions": "会话",
  "harness.open": "打开",
  "harness.newMission": "+ 新建任务",
  "harness.filterMissions": "筛选任务或模型…",
  "harness.ideWorkbench": "IDE 工作台",
  "harness.inspector": "Harness 检查器",
  "harness.tabSteps": "步骤",
  "harness.tabPlan": "计划",
  "harness.tabFiles": "文件",
  "harness.tabSwarm": "集群",
  "harness.peek": "速览",
  "harness.hidePeek": "收起",
  "harness.openFullIde": "打开完整 IDE",
  "harness.backToMission": "返回任务",
  "harness.todoPlan": "自主待办计划",
  "harness.workspaceMemory": "工作区记忆",

  "drawer.terminal": "终端",
  "drawer.processes": "进程",
  "drawer.problems": "问题与 SAST",
  "drawer.proxy": "代理流量",
  "drawer.tools": "工具运行",
  "drawer.auditLog": "智能体审计",

  "settings.title": "设置",
  "settings.group.workspace": "工作区",
  "settings.group.securityNetwork": "安全与网络",
  "settings.group.system": "系统",
  "settings.searchPlaceholder": "搜索设置与快捷键…",
  "settings.sec.providers": "模型提供商与钥匙串",
  "settings.sec.protocolLab": "协议与解析器实验室",
  "settings.sec.mcp": "MCP 服务器 (Stdio)",
  "settings.sec.agentDefaults": "智能体默认与权限",
  "settings.sec.appearance": "外观与语言",
  "settings.sec.accessibility": "无障碍 (WCAG)",
  "settings.sec.safety": "RoE 范围与加固",
  "settings.sec.terminal": "终端与 PTY",
  "settings.sec.proxy": "HTTP 代理与本地 CA",
  "settings.sec.sessions": "会话与导出包",
  "settings.sec.system": "系统与系统权限",
  "settings.sec.keybindings": "快捷键",
  "settings.sec.about": "关于与版权",

  "settings.language.heading": "界面语言与系统自动检测",
  "settings.language.desc": "自动匹配您的操作系统语言，或手动切换 English、Español、中文、한국어、日本語、Русский。",
  "settings.language.detected": "系统检测：{{lang}}",
  "settings.language.active": "当前：{{lang}}",
  "settings.language.autoOption": "自动（系统 · {{lang}}）",

  "palette.placeholder": "输入命令、文件、@符号、#工作区或 :行号…",
  "palette.noMatches": "没有匹配的命令或文件。",
  "palette.groupLanguage": "语言与区域",
  "palette.switchLanguage": "语言：{{lang}}",
};

const KO_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "작업 공간 및 채팅",
  "nav.explorer": "탐색기",
  "nav.search": "검색",
  "nav.git": "소스 제어 및 체크포인트",
  "nav.engagement": "범위, 대상 및 취약점",
  "nav.http": "HTTP / API 워크벤치",
  "nav.scanners": "스캐너, 감사 레이더 및 MCP",
  "nav.commandPalette": "명령 팔레트",
  "nav.settings": "설정 및 환경설정",
  "nav.switchTheme": "테마 전환",

  "titlebar.searchPlaceholder": "파일, 명령, 대상, 모델 검색…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "하네스",
  "titlebar.scope": "범위",
  "titlebar.proxy": "프록시",
  "titlebar.processes": "프로세스",
  "titlebar.options": "창 및 옵션",
  "titlebar.openFolder": "폴더 열기…",
  "titlebar.recentWorkspaces": "최근 작업 공간",

  "status.ide": "IDE",
  "status.harness": "HARNESS",
  "status.fullAuto": "완전 자동",
  "status.semiAuto": "반자동",
  "status.alwaysAsk": "항상 확인",
  "status.saveAll": "모두 저장",
  "status.language": "언어",
  "status.saving": "저장 중…",
  "status.unsaved": "{{count}}개 미저장",
  "status.running": "{{count}}개 실행 중",

  "workspaces.heading": "작업 공간",
  "workspaces.addButton": "작업 공간 추가…",
  "workspaces.filterPlaceholder": "작업 공간 및 채팅 필터…",
  "workspaces.empty": "추가된 작업 공간이 없습니다.",

  "agent.newThread": "새 미션",
  "agent.swarm": "스웜",
  "agent.config": "설정",
  "agent.send": "전송",
  "agent.launch": "실행",
  "agent.steer": "조정",
  "agent.queue": "대기열",
  "agent.stop": "중지",
  "agent.stopSwarm": "스웜 중지",
  "agent.directMode": "단일 스레드",
  "agent.swarmMode": "스웜",
  "agent.placeholder": "에이전트에게 코드 감사나 diff 검사를 요청하세요 (@ 파일 · / 플레이북)…",
  "agent.connectLyber": "Lyber.ai 연결 (#1 추천)",
  "agent.connectOneClick": "원클릭 연결",
  "agent.signInLyber": "Lyber.ai 로그인",
  "agent.signingIn": "로그인 중…",
  "agent.keys": "키",
  "agent.policyFullAuto": "자동",
  "agent.policySemiAuto": "반자동",
  "agent.policyAsk": "확인",
  "agent.planEmpty": "할 일 항목 없음",

  "harness.missions": "미션",
  "harness.sessions": "세션",
  "harness.open": "열기",
  "harness.newMission": "+ 새 미션",
  "harness.filterMissions": "미션 또는 모델 필터…",
  "harness.ideWorkbench": "IDE 워크벤치",
  "harness.inspector": "하네스 인스펙터",
  "harness.tabSteps": "단계",
  "harness.tabPlan": "계획",
  "harness.tabFiles": "파일",
  "harness.tabSwarm": "스웜",
  "harness.peek": "미리보기",
  "harness.hidePeek": "닫기",
  "harness.openFullIde": "전체 IDE 열기",
  "harness.backToMission": "미션으로",
  "harness.todoPlan": "자율 할 일 계획",
  "harness.workspaceMemory": "작업 공간 메모리",

  "drawer.terminal": "터미널",
  "drawer.processes": "프로세스",
  "drawer.problems": "문제 및 SAST",
  "drawer.proxy": "프록시 스트림",
  "drawer.tools": "도구 실행",
  "drawer.auditLog": "에이전트 감사",

  "settings.title": "설정",
  "settings.group.workspace": "작업 공간",
  "settings.group.securityNetwork": "보안 및 네트워크",
  "settings.group.system": "시스템",
  "settings.searchPlaceholder": "설정 및 단축키 검색…",
  "settings.sec.providers": "프로바이더 및 키체인",
  "settings.sec.protocolLab": "프로토콜 및 파서 랩",
  "settings.sec.mcp": "MCP 서버 (Stdio)",
  "settings.sec.agentDefaults": "에이전트 기본값 및 권한",
  "settings.sec.appearance": "외관 및 언어",
  "settings.sec.accessibility": "접근성 (WCAG)",
  "settings.sec.safety": "RoE 및 보안 강화",
  "settings.sec.terminal": "터미널 및 PTY",
  "settings.sec.proxy": "HTTP 프록시 및 로컬 CA",
  "settings.sec.sessions": "세션 및 번들",
  "settings.sec.system": "시스템 및 OS 권한",
  "settings.sec.keybindings": "단축키",
  "settings.sec.about": "정보 및 크레딧",

  "settings.language.heading": "인터페이스 언어 및 자동 감지",
  "settings.language.desc": "OS 언어를 자동 감지하거나 English, Español, 中文, 한국어, 日本語, Русский 중에서 직접 선택합니다.",
  "settings.language.detected": "시스템 감지됨: {{lang}}",
  "settings.language.active": "현재: {{lang}}",
  "settings.language.autoOption": "자동 (시스템 · {{lang}})",

  "palette.placeholder": "명령, 파일, @심볼, #작업공간 또는 :줄 번호 입력…",
  "palette.noMatches": "일치하는 명령이나 파일이 없습니다.",
  "palette.groupLanguage": "언어 및 로캘",
  "palette.switchLanguage": "언어: {{lang}}",
};

const JA_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "ワークスペースとチャット",
  "nav.explorer": "エクスプローラー",
  "nav.search": "検索",
  "nav.git": "ソース管理とチェックポイント",
  "nav.engagement": "スコープ・対象・検出結果",
  "nav.http": "HTTP / API ワークベンチ",
  "nav.scanners": "スキャナー・監査レーダー・MCP",
  "nav.commandPalette": "コマンドパレット",
  "nav.settings": "設定と環境設定",
  "nav.switchTheme": "テーマ切替",

  "titlebar.searchPlaceholder": "ファイル、コマンド、ターゲット、モデルを検索…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "ハーネス",
  "titlebar.scope": "スコープ",
  "titlebar.proxy": "プロキシ",
  "titlebar.processes": "プロセス",
  "titlebar.options": "ウィンドウとオプション",
  "titlebar.openFolder": "フォルダを開く…",
  "titlebar.recentWorkspaces": "最近のワークスペース",

  "status.ide": "IDE",
  "status.harness": "HARNESS",
  "status.fullAuto": "完全自動",
  "status.semiAuto": "半自動",
  "status.alwaysAsk": "常に確認",
  "status.saveAll": "すべて保存",
  "status.language": "言語",
  "status.saving": "保存中…",
  "status.unsaved": "{{count}}件未保存",
  "status.running": "{{count}}件実行中",

  "workspaces.heading": "ワークスペース",
  "workspaces.addButton": "ワークスペースを追加…",
  "workspaces.filterPlaceholder": "ワークスペースとチャットを絞り込み…",
  "workspaces.empty": "ワークスペースがまだありません。",

  "agent.newThread": "新規ミッション",
  "agent.swarm": "スウォーム",
  "agent.config": "設定",
  "agent.send": "送信",
  "agent.launch": "起動",
  "agent.steer": "誘導",
  "agent.queue": "予約",
  "agent.stop": "停止",
  "agent.stopSwarm": "スウォーム停止",
  "agent.directMode": "ダイレクト",
  "agent.swarmMode": "スウォーム",
  "agent.placeholder": "コード監査や差分確認を依頼（@ ファイル · / プレイブック）…",
  "agent.connectLyber": "Lyber.ai に接続（#1 推奨）",
  "agent.connectOneClick": "1クリック接続",
  "agent.signInLyber": "Lyber.ai でサインイン",
  "agent.signingIn": "サインイン中…",
  "agent.keys": "キー",
  "agent.policyFullAuto": "自動",
  "agent.policySemiAuto": "半自動",
  "agent.policyAsk": "確認",
  "agent.planEmpty": "タスクはまだありません",

  "harness.missions": "ミッション",
  "harness.sessions": "セッション",
  "harness.open": "開く",
  "harness.newMission": "+ 新規ミッション",
  "harness.filterMissions": "ミッションやモデルを絞り込み…",
  "harness.ideWorkbench": "IDE ワークベンチ",
  "harness.inspector": "ハーネス検査",
  "harness.tabSteps": "手順",
  "harness.tabPlan": "計画",
  "harness.tabFiles": "ファイル",
  "harness.tabSwarm": "並列",
  "harness.peek": "ピーク",
  "harness.hidePeek": "閉じる",
  "harness.openFullIde": "フル IDE を開く",
  "harness.backToMission": "ミッションへ",
  "harness.todoPlan": "自律タスク計画",
  "harness.workspaceMemory": "ワークスペース記憶",

  "drawer.terminal": "ターミナル",
  "drawer.processes": "プロセス",
  "drawer.problems": "問題と SAST",
  "drawer.proxy": "プロキシ履歴",
  "drawer.tools": "ツール実行",
  "drawer.auditLog": "エージェント監査",

  "settings.title": "設定",
  "settings.group.workspace": "ワークスペース",
  "settings.group.securityNetwork": "セキュリティとネットワーク",
  "settings.group.system": "システム",
  "settings.searchPlaceholder": "設定やショートカットを検索…",
  "settings.sec.providers": "プロバイダーとキーチェーン",
  "settings.sec.protocolLab": "プロトコル・パーサーラボ",
  "settings.sec.mcp": "MCP サーバー (Stdio)",
  "settings.sec.agentDefaults": "エージェント既定と権限",
  "settings.sec.appearance": "外観と言語",
  "settings.sec.accessibility": "アクセシビリティ (WCAG)",
  "settings.sec.safety": "RoE とセキュリティ強化",
  "settings.sec.terminal": "ターミナルと PTY",
  "settings.sec.proxy": "HTTP プロキシとローカル CA",
  "settings.sec.sessions": "セッションとバンドル",
  "settings.sec.system": "システムと OS 権限",
  "settings.sec.keybindings": "キーボードショートカット",
  "settings.sec.about": "製品情報とクレジット",

  "settings.language.heading": "UI 言語と OS 自動検出",
  "settings.language.desc": "OS の言語を自動検出するか、English・Español・中文・한국어・日本語・Русский から手動選択できます。",
  "settings.language.detected": "システム検出: {{lang}}",
  "settings.language.active": "適用中: {{lang}}",
  "settings.language.autoOption": "自動 (システム · {{lang}})",

  "palette.placeholder": "コマンド、ファイル、@シンボル、#ワークスペース、:行番号を入力…",
  "palette.noMatches": "一致するコマンドやファイルがありません。",
  "palette.groupLanguage": "言語とロケール",
  "palette.switchLanguage": "言語: {{lang}}",
};

const RU_STRINGS: Record<I18nKey, string> = {
  "nav.workspaces": "Проекты и чаты",
  "nav.explorer": "Проводник",
  "nav.search": "Поиск",
  "nav.git": "Git и контрольные точки",
  "nav.engagement": "Скоуп, цели и находки",
  "nav.http": "HTTP / API панель",
  "nav.scanners": "Сканеры, радар и MCP",
  "nav.commandPalette": "Палитра команд",
  "nav.settings": "Настройки",
  "nav.switchTheme": "Сменить тему",

  "titlebar.searchPlaceholder": "Поиск файлов, команд, целей, моделей…",
  "titlebar.modeIde": "IDE",
  "titlebar.modeHarness": "Харнесс",
  "titlebar.scope": "Скоуп",
  "titlebar.proxy": "Прокси",
  "titlebar.processes": "Процессы",
  "titlebar.options": "Окно и опции",
  "titlebar.openFolder": "Открыть папку…",
  "titlebar.recentWorkspaces": "Недавние проекты",

  "status.ide": "IDE",
  "status.harness": "HARNESS",
  "status.fullAuto": "Полный авто",
  "status.semiAuto": "Полуавто",
  "status.alwaysAsk": "Спрашивать",
  "status.saveAll": "Сохранить всё",
  "status.language": "Язык",
  "status.saving": "Сохранение…",
  "status.unsaved": "Не сохр.: {{count}}",
  "status.running": "Активно: {{count}}",

  "workspaces.heading": "Проекты",
  "workspaces.addButton": "Добавить проект…",
  "workspaces.filterPlaceholder": "Фильтр проектов и чатов…",
  "workspaces.empty": "Проекты ещё не добавлены.",

  "agent.newThread": "Новая миссия",
  "agent.swarm": "Рой",
  "agent.config": "Конфиг",
  "agent.send": "Отправить",
  "agent.launch": "Запуск",
  "agent.steer": "Направить",
  "agent.queue": "В очередь",
  "agent.stop": "Стоп",
  "agent.stopSwarm": "Стоп рой",
  "agent.directMode": "Прямой",
  "agent.swarmMode": "Рой",
  "agent.placeholder": "Попросите агента провести аудит кода или diff (@ файлы · / сценарии)…",
  "agent.connectLyber": "Подключить Lyber.ai (#1 Рекомендуем)",
  "agent.connectOneClick": "Подключить в 1 клик",
  "agent.signInLyber": "Войти в Lyber.ai",
  "agent.signingIn": "Вход…",
  "agent.keys": "Ключи",
  "agent.policyFullAuto": "Авто",
  "agent.policySemiAuto": "Полу",
  "agent.policyAsk": "Запрос",
  "agent.planEmpty": "План пока пуст",

  "harness.missions": "Миссии",
  "harness.sessions": "Сессии",
  "harness.open": "Открыть",
  "harness.newMission": "+ Новая миссия",
  "harness.filterMissions": "Фильтр миссий или модели…",
  "harness.ideWorkbench": "Режим IDE",
  "harness.inspector": "Инспектор Harness",
  "harness.tabSteps": "Шаги",
  "harness.tabPlan": "План",
  "harness.tabFiles": "Файлы",
  "harness.tabSwarm": "Рой",
  "harness.peek": "Просмотр",
  "harness.hidePeek": "Скрыть",
  "harness.openFullIde": "Полный IDE",
  "harness.backToMission": "К миссии",
  "harness.todoPlan": "Автономный план",
  "harness.workspaceMemory": "Память проекта",

  "drawer.terminal": "Терминал",
  "drawer.processes": "Процессы",
  "drawer.problems": "Проблемы и SAST",
  "drawer.proxy": "Поток прокси",
  "drawer.tools": "Запуски",
  "drawer.auditLog": "Аудит агента",

  "settings.title": "Настройки",
  "settings.group.workspace": "Рабочая среда",
  "settings.group.securityNetwork": "Безопасность и сеть",
  "settings.group.system": "Система",
  "settings.searchPlaceholder": "Поиск настроек и клавиш…",
  "settings.sec.providers": "Провайдеры и Keychain",
  "settings.sec.protocolLab": "Лаборатория протоколов",
  "settings.sec.mcp": "Серверы MCP (Stdio)",
  "settings.sec.agentDefaults": "Агент и разрешения",
  "settings.sec.appearance": "Оформление и язык",
  "settings.sec.accessibility": "Доступность (WCAG)",
  "settings.sec.safety": "RoE и защита агента",
  "settings.sec.terminal": "Терминал и PTY",
  "settings.sec.proxy": "HTTP-прокси и локальный CA",
  "settings.sec.sessions": "Сессии и пакеты",
  "settings.sec.system": "Система и права ОС",
  "settings.sec.keybindings": "Горячие клавиши",
  "settings.sec.about": "О программе",

  "settings.language.heading": "Язык интерфейса и автоопределение",
  "settings.language.desc": "Автоматически определяет язык системы или позволяет выбрать English, Español, 中文, 한국어, 日本語 или Русский.",
  "settings.language.detected": "Определён системой: {{lang}}",
  "settings.language.active": "Активный: {{lang}}",
  "settings.language.autoOption": "Авто (Система · {{lang}})",

  "palette.placeholder": "Введите команду, файл, @символ, #проект или :строку…",
  "palette.noMatches": "Совпадающие команды или файлы не найдены.",
  "palette.groupLanguage": "Язык и локаль",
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
