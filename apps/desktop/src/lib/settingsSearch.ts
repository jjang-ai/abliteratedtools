// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

export type SettingsSectionId =
  | "providers"
  | "protocol-lab"
  | "mcp"
  | "agent-defaults"
  | "appearance"
  | "accessibility"
  | "safety"
  | "terminal"
  | "proxy"
  | "sessions"
  | "system"
  | "keybindings"
  | "about";

export interface SettingsSearchEntry {
  id: string;
  section: SettingsSectionId;
  sectionLabel: string;
  title: string;
  description: string;
  keywords: string[];
}

export interface SettingsSearchMatch {
  entry: SettingsSearchEntry;
  score: number;
}

export const SETTINGS_SEARCH_CATALOG: SettingsSearchEntry[] = [
  // 1. Providers & Keychain
  {
    id: "providers.lyber-login",
    section: "providers",
    sectionLabel: "Providers & Models",
    title: "Sign in with Lyber.ai & Account Connection",
    description: "Native Lyber.ai sign-in (Google, Passkey, Email, Wallet), automatic Keychain key provisioning, local CLI/Codex key auto-detection, and live credit balance.",
    keywords: ["lyber", "lyber.ai", "login", "sign in", "account", "connect", "oauth", "supabase", "credits", "balance", "recommended", "default"],
  },
  {
    id: "providers.lyber-default",
    section: "providers",
    sectionLabel: "Providers & Models",
    title: "Lyber.ai Default Endpoint & Live Model Catalog",
    description: "Discover live models, context windows, and reasoning/tool parsers from GET /models.",
    keywords: ["lyber", "api", "endpoint", "base url", "url", "catalog", "models", "sync", "discover", "provider"],
  },
  {
    id: "providers.api-keys",
    section: "providers",
    sectionLabel: "Providers & Models",
    title: "OS Keychain & Owner-Only API Key Vault",
    description: "Store and rotate provider API keys safely in the 0600 local vault mirrored to Keychain.",
    keywords: ["keychain", "vault", "api key", "secret", "token", "credentials", "openai", "anthropic", "gemini", "deepseek", "ollama", "lmstudio", "openrouter", "custom"],
  },
  {
    id: "providers.custom-url",
    section: "providers",
    sectionLabel: "Providers & Models",
    title: "Custom OpenAI-Compatible Provider Base URL",
    description: "Point any provider slot at a self-hosted vLLM, LiteLLM, or custom OpenAI-compatible gateway.",
    keywords: ["custom", "base url", "vllm", "litellm", "local", "ollama", "lmstudio", "gateway", "self-hosted"],
  },
  {
    id: "providers.custom-tls",
    section: "providers",
    sectionLabel: "Providers & Models",
    title: "Allow Self-Signed TLS for Custom / Local LLM Endpoints",
    description: "Accept self-signed or private-CA TLS certificates exclusively for Custom / Ollama / LM Studio LLM endpoints, independent of MITM proxy TLS verification.",
    keywords: ["tls", "ssl", "self-signed", "certificate", "ca", "insecure", "https", "custom", "vllm", "ollama", "lmstudio", "local"],
  },
  // 2. Protocol & Parser Lab
  {
    id: "protocol.diagnostics",
    section: "protocol-lab",
    sectionLabel: "Advanced & Diagnostics",
    title: "Live Streaming Probe & Wire Format Diagnostics",
    description: "Test openai-chat, openai-responses, and anthropic-messages SSE streaming, TTFT, and tok/s.",
    keywords: ["protocol", "wire format", "sse", "streaming", "ttft", "tok/s", "throughput", "probe", "diagnostic", "benchmark"],
  },
  {
    id: "protocol.parsers",
    section: "protocol-lab",
    sectionLabel: "Advanced & Diagnostics",
    title: "Reasoning Effort, Thinking Budget & Tool Call Parser",
    description: "Inspect chat_template_kwargs, reasoning_content extraction, and tool-call parsing live.",
    keywords: ["reasoning", "effort", "thinking", "budget", "parser", "tool call", "chat_template_kwargs", "template", "matrix"],
  },
  // 3. MCP Servers
  {
    id: "mcp.stdio",
    section: "mcp",
    sectionLabel: "Agent & Harness",
    title: "Model Context Protocol (MCP) Stdio Servers",
    description: "Register, discover tools from, and toggle stdio MCP servers with scrubbed worker environments.",
    keywords: ["mcp", "stdio", "model context protocol", "server", "external tools", "plugin", "discover"],
  },
  // 4. Agent Defaults & Wiring
  {
    id: "agent.persona-policy",
    section: "agent-defaults",
    sectionLabel: "Agent & Harness",
    title: "Default Persona (Web3 / Security), Pure Harness, Swarm & Execution Policy",
    description:
      "Choose default persona (Software Engineer, Protocol/Web3 Auditor, Offensive Operator), Pure Harness / Multi-Lane Swarm orchestration, and Full Auto / Semi-Auto / Always Ask permission mode.",
    keywords: [
      "persona",
      "web3",
      "solidity",
      "solana",
      "smart contract",
      "harness",
      "pure harness",
      "background process",
      "processes",
      "orchestration",
      "swarm",
      "policy",
      "approval",
      "hitl",
      "ask",
      "auto",
      "autonomous",
      "full-auto",
      "full auto",
      "always allow",
      "semi auto",
      "always ask",
      "permission",
      "permissions",
      "agent",
      "storage hygiene",
    ],
  },
  {
    id: "agent.sampling",
    section: "agent-defaults",
    sectionLabel: "Agent & Harness",
    title: "Unlimited Max Tool Rounds (∞) & Per-Thread Sampling",
    description:
      "Configure Unlimited (0 = ∞) default max tool rounds here; per-thread temperature, top_p, top_k, max_tokens, tool_choice, and response format live in the Agent composer's Advanced Parameters drawer.",
    keywords: [
      "temperature",
      "top_p",
      "top_k",
      "max tokens",
      "sampling",
      "tool choice",
      "json",
      "response format",
      "max tool rounds",
      "unlimited",
      "turns",
      "rounds",
      "infinite",
    ],
  },
  {
    id: "agent.compaction",
    section: "agent-defaults",
    sectionLabel: "Agent & Harness",
    title: "Auto-Compaction Threshold & Context Management",
    description: "Automatically summarize older turns before exceeding the discovered model context limit.",
    keywords: ["compact", "compaction", "auto-compact", "context", "window", "limit", "threshold", "summarize", "tokens"],
  },
  {
    id: "agent.snippets",
    section: "agent-defaults",
    sectionLabel: "Agent & Harness",
    title: "Custom Slash Prompt Snippets (/commands)",
    description: "Create reusable /slash playbooks available directly inside the Agent composer.",
    keywords: ["slash", "snippets", "playbook", "prompt", "macros", "commands", "custom"],
  },
  {
    id: "agent.workspace-rules",
    section: "agent-defaults",
    sectionLabel: "Agent & Harness",
    title: "Workspace Rules (.abliteratedrules) & SAST Ignore (.abliteratedignore)",
    description: "Edit workspace-specific coding, pentesting, and compliance instructions (.abliteratedrules) and SAST/Web3 suppression rules (.abliteratedignore).",
    keywords: ["abliteratedrules", ".abliteratedrules", "abliteratedignore", ".abliteratedignore", "ignore", "suppress", "rules", "workspace rules", "instructions", "system prompt", "policy"],
  },
  {
    id: "agent.zdr-reasoning",
    section: "agent-defaults",
    sectionLabel: "Agent & Harness",
    title: "Zero Data Retention (ZDR), store:false & Reasoning Trace",
    description: "Control ZDR headers, store:false privacy flags, reasoning visibility, and history preservation.",
    keywords: ["zdr", "zero data retention", "store", "privacy", "reasoning trace", "preserve reasoning", "cost cap", "budget"],
  },
  // 5. Appearance & Language
  {
    id: "appearance.language",
    section: "appearance",
    sectionLabel: "General",
    title: "Interface Language & OS Auto-Detection (EN / ES / 中文 / 한국어 / 日本語 / Русский)",
    description:
      "Automatically detects your OS language or switches the desktop UI across English, Español, Simplified Chinese, Korean, Japanese, and Russian.",
    keywords: [
      "language",
      "locale",
      "i18n",
      "auto",
      "detect",
      "english",
      "spanish",
      "español",
      "idioma",
      "chinese",
      "中文",
      "语言",
      "korean",
      "한국어",
      "언어",
      "kr",
      "japanese",
      "日本語",
      "言語",
      "jp",
      "russian",
      "русский",
      "язык",
      "rs",
    ],
  },
  {
    id: "appearance.startup-mode",
    section: "appearance",
    sectionLabel: "General",
    title: "Startup Workspace Mode (Pure Harness / Remember Last / Full IDE)",
    description: "Choose whether fresh launches open in Pure Harness Mode, Full IDE Mode, or restore your last shell.",
    keywords: ["startup", "launch", "pure harness", "harness", "ide", "mode", "shell", "default mode"],
  },
  {
    id: "appearance.themes",
    section: "appearance",
    sectionLabel: "General",
    title: "Theme Palette (Carbon Obsidian, Carbon Polar, Carbon OLED, Lyber Obsidian & OLED)",
    description:
      "Switch between matte Carbon Obsidian & architectural Carbon Polar monochrome themes and secondary Lyber Obsidian / Gold themes.",
    keywords: [
      "theme",
      "carbon",
      "grey",
      "gray",
      "silver",
      "matte",
      "monochrome",
      "polar",
      "obsidian",
      "oled",
      "light",
      "dark",
      "color",
      "palette",
      "lyber",
      "gold",
    ],
  },
  {
    id: "appearance.accent-intensity",
    section: "appearance",
    sectionLabel: "General",
    title: "Accent Intensity (Subtle / Standard / Vivid)",
    description: "Tune Carbon monochrome or Lyber Gold accent highlight strength and border wash intensity across all surfaces.",
    keywords: ["accent", "carbon", "silver", "grey", "white", "gold", "intensity", "subtle", "standard", "balanced", "vivid", "contrast"],
  },
  {
    id: "appearance.zoom-fonts",
    section: "appearance",
    sectionLabel: "General",
    title: "UI Zoom Scale, UI Font Size & Editor Font Family",
    description: "Adjust interface zoom (80%–130%), base typography scale, and editor font size/family.",
    keywords: ["zoom", "scale", "font", "size", "typography", "monaco", "line height", "density", "compact", "comfortable"],
  },
  {
    id: "appearance.editor-behavior",
    section: "appearance",
    sectionLabel: "General",
    title: "Editor Sticky Scroll, Whitespace, Bracket Guides, Auto-Save, Minimap & Wrap",
    description:
      "Configure editor sticky scroll, whitespace rendering, bracket pair guides, Auto-Save, 2/4-space tabs, minimap, and word wrap.",
    keywords: [
      "auto-save",
      "autosave",
      "save",
      "tab size",
      "indent",
      "spaces",
      "minimap",
      "word wrap",
      "sticky scroll",
      "whitespace",
      "render whitespace",
      "bracket",
      "bracket pair",
      "guides",
      "colorization",
      "fold",
      "editor",
    ],
  },
  {
    id: "appearance.vscode-theme-import",
    section: "appearance",
    sectionLabel: "General",
    title: "VS Code Theme JSON Import & Visual Presets",
    description: "Import custom VS Code color theme JSON files or apply Carbon / Lyber visual presets.",
    keywords: ["vscode", "vs code", "theme json", "custom theme", "import theme", "presets", "visual preset", "css overrides"],
  },
  {
    id: "appearance.contrast-audit",
    section: "appearance",
    sectionLabel: "General",
    title: "Live WCAG 2.1 Contrast Diagnostic Inspector",
    description: "Verify live computed foreground/background contrast ratios across the active theme.",
    keywords: ["wcag", "contrast", "ratio", "aa", "aaa", "audit", "diagnostic"],
  },
  // 6. Accessibility (WCAG)
  {
    id: "accessibility.motion-borders",
    section: "accessibility",
    sectionLabel: "General",
    title: "Reduced Motion & High-Contrast Focus Borders",
    description: "Disable smooth animations/transitions and strengthen pane/control borders for legibility.",
    keywords: ["reduced motion", "animation", "high contrast", "borders", "focus ring", "accessibility", "a11y", "wcag"],
  },
  {
    id: "accessibility.sr-verbosity",
    section: "accessibility",
    sectionLabel: "General",
    title: "Screen Reader Live-Region Verbosity",
    description: "Choose between essential-only announcements and verbose live-region telemetry updates.",
    keywords: ["screen reader", "aria", "live region", "verbosity", "announce", "voiceover"],
  },
  // 7. RoE & Agent Hardening
  {
    id: "safety.scope-attestation",
    section: "safety",
    sectionLabel: "Security & Scope",
    title: "Scope Rules Editor, Live Target Evaluator & Mandatory Allowlist",
    description: "Add/toggle/delete Rules of Engagement allowlist & denylist patterns, evaluate targets live, and enforce scope attestation.",
    keywords: ["roe", "scope", "rules", "evaluate", "tester", "attestation", "allowlist", "denylist", "broker", "guardrail", "safety"],
  },
  {
    id: "safety.rps",
    section: "safety",
    sectionLabel: "Security & Scope",
    title: "Max Agent HTTP Requests Per Second (RPS Rate Limit)",
    description: "Throttle automated HTTP tool calls with a sliding-window rate limiter.",
    keywords: ["rps", "rate limit", "throttle", "requests per second", "http"],
  },
  {
    id: "safety.sandbox-mode",
    section: "safety",
    sectionLabel: "Security & Scope",
    title: "Execution Sandbox Mode (Off / macOS Seatbelt / OCI Container)",
    description: "Off by default (direct host shell). Optionally isolate sandbox_exec commands with macOS Seatbelt or Docker/Podman containers.",
    keywords: ["sandbox", "sandboxmode", "off", "none", "docker", "podman", "seatbelt", "container", "isolation", "confined", "runtime"],
  },
  {
    id: "safety.env-quarantine",
    section: "safety",
    sectionLabel: "Security & Scope",
    title: "Scrub Worker Environment & Untrusted Response Quarantine",
    description: "Strip provider secrets from child shells/MCP workers and wrap untrusted HTTP responses.",
    keywords: ["scrub", "env", "environment", "secrets", "quarantine", "untrusted", "prompt injection", "hardening"],
  },
  // 8. Terminal & PTY
  {
    id: "terminal.pty",
    section: "terminal",
    sectionLabel: "General",
    title: "Terminal Font Size, PTY Buffers & Managed Background Processes",
    description:
      "Adjust xterm.js PTY font size, agent terminal buffer visibility, and workspace-confined background services.",
    keywords: [
      "terminal",
      "pty",
      "font",
      "size",
      "shell",
      "xterm",
      "agent view",
      "visible to agent",
      "buffer",
      "background",
      "processes",
      "bg",
      "services",
      "daemon",
    ],
  },
  // 9. HTTP Proxy & Local CA
  {
    id: "proxy.listener",
    section: "proxy",
    sectionLabel: "Network & Proxy",
    title: "Local Loopback HTTP Proxy Controls (Start/Stop, Intercept, MITM, Insecure TLS, Lab Browser) & Local CA",
    description: "Start or stop the loopback proxy, toggle breakpoint intercept, HTTPS MITM, or self-signed upstream TLS, launch an isolated proxied lab browser, and manage the Local CA certificate.",
    keywords: ["proxy", "start proxy", "stop proxy", "mitm", "insecure", "self-signed", "tls", "lab browser", "port", "loopback", "ca", "certificate", "https", "intercept", "auto-intercept", "breakpoint", "httpql"],
  },
  {
    id: "proxy.pool",
    section: "proxy",
    sectionLabel: "Network & Proxy",
    title: "Upstream Proxy Pool, Proxy Lists & Rotation (HTTP / HTTPS / SOCKS5)",
    description: "Import upstream proxy lists, configure round-robin/random/sticky rotation, probe proxy health, mask credentials, and auto-failover across Repeater, HTTP tools, and Chromium CDP.",
    keywords: ["proxy pool", "proxy list", "upstream", "socks5", "socks5h", "rotate", "rotation", "round-robin", "sticky", "failover", "health check", "browser proxy"],
  },
  // 10. Sessions & Bundles
  {
    id: "sessions.sqlite-bundles",
    section: "sessions",
    sectionLabel: "Keybindings & Data",
    title: "Workspace Sessions, Bundle Export & Settings Profile",
    description: "Switch persisted workspaces, export/import encrypted-free JSON bundles, and backup settings profiles.",
    keywords: ["session", "sqlite", "database", "bundle", "export", "import", "backup", "profile", "restore", "workspace"],
  },
  {
    id: "sessions.storage-hygiene",
    section: "sessions",
    sectionLabel: "Keybindings & Data",
    title: "Storage, Cache, WAL Compaction & Log Hygiene",
    description: "Inspect database disk size, compact storage, prune old/reverted checkpoints, and clear HTTP or audit log buffers.",
    keywords: ["storage", "cache", "vacuum", "wal", "prune", "checkpoints", "logs", "disk", "cleanup", "hygiene", "buffer", "memory"],
  },
  // 11. System & OS Perms
  {
    id: "system.os-permissions",
    section: "system",
    sectionLabel: "Advanced & Diagnostics",
    title: "Sandbox, Headless Browser, Local CLI Toolchain & OS Permissions Diagnostics",
    description: "Inspect sandbox_exec (Docker/Seatbelt), headless Chromium/Playwright CDP status, detected local security CLIs, and OS permissions.",
    keywords: ["macos", "windows", "linux", "permissions", "disk access", "keychain", "os", "system", "tools", "cli", "diagnostics", "sandbox", "docker", "seatbelt", "playwright", "chromium", "chrome", "cdp", "devtools", "headless"],
  },
  // 12. Keybindings
  {
    id: "keybindings.shortcuts",
    section: "keybindings",
    sectionLabel: "Keybindings & Data",
    title: "Custom Keyboard Shortcuts & Conflict Detection",
    description: "Rebind workbench commands, detect chord conflicts, and reset defaults cleanly.",
    keywords: ["keybindings", "shortcuts", "hotkeys", "keyboard", "chord", "conflict", "palette", "mod"],
  },
  // 13. About & Credits
  {
    id: "about.credits",
    section: "about",
    sectionLabel: "Advanced & Diagnostics",
    title: "Author, Branding, X (@dealignai) & Proprietary License",
    description: "Created by Eric Jang (eric@dealign.ai · abliterated.tools · dealign.ai · @dealignai on X). All Rights Reserved.",
    keywords: ["about", "credits", "author", "eric jang", "dealign", "dealign.ai", "abliterated.tools", "x", "twitter", "license", "proprietary", "copyright", "version"],
  },
  {
    id: "about.updates",
    section: "about",
    sectionLabel: "Advanced & Diagnostics",
    title: "Software Updates, Beta Prerelease Channel & Auto-Check Policy",
    description: "Check for signed releases over HTTPS with zero telemetry, opt into beta/prerelease builds, skip versions, or snooze notifications.",
    keywords: ["update", "updates", "beta", "prerelease", "channel", "software updates", "auto-update", "check for updates", "snooze", "skip", "release", "dmg", "homebrew"],
  },
];

export function searchSettingsCatalog(rawQuery: string): {
  matches: SettingsSearchMatch[];
  matchedSections: Set<SettingsSectionId>;
} {
  const q = rawQuery.trim().toLowerCase();
  if (!q) {
    return { matches: [], matchedSections: new Set<SettingsSectionId>() };
  }
  const tokens = q.split(/\s+/).filter(Boolean);
  const matches: SettingsSearchMatch[] = [];
  const matchedSections = new Set<SettingsSectionId>();

  for (const entry of SETTINGS_SEARCH_CATALOG) {
    const titleLow = entry.title.toLowerCase();
    const descLow = entry.description.toLowerCase();
    const secLow = entry.sectionLabel.toLowerCase();
    const kwJoined = entry.keywords.join(" ").toLowerCase();
    const haystack = `${titleLow} ${secLow} ${kwJoined} ${descLow}`;

    // Every query token must match somewhere in the entry
    if (!tokens.every((tok) => haystack.includes(tok))) continue;

    let score = 0;
    if (titleLow.includes(q)) score += 100;
    if (entry.keywords.some((k) => k.toLowerCase() === q)) score += 90;
    if (entry.keywords.some((k) => k.toLowerCase().includes(q))) score += 60;
    if (secLow.includes(q)) score += 50;
    if (descLow.includes(q)) score += 30;

    for (const tok of tokens) {
      if (titleLow.includes(tok)) score += 20;
      else if (entry.keywords.some((k) => k.toLowerCase().includes(tok))) score += 15;
      else if (secLow.includes(tok)) score += 10;
      else score += 5;
    }

    matches.push({ entry, score });
    matchedSections.add(entry.section);
  }

  matches.sort((a, b) => b.score - a.score || a.entry.title.localeCompare(b.entry.title));
  return { matches, matchedSections };
}
