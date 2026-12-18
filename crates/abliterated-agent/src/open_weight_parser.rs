// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

/// Map of `tool_name -> (param_name -> json_schema_type)` built from active tool definitions
/// so XML-based open-weight tool formats (Qwen3/4 XML, MiniMax M2/3/4 XML, GLM-4.5/4.7/5 `<arg_key>`,
/// DeepSeek DSML) coerce strings, integers, numbers, booleans, arrays, and objects without ambiguity.
pub type ToolParamSchemaMap = HashMap<String, HashMap<String, String>>;

/// Builds a `ToolParamSchemaMap` from OpenAI Chat, OpenAI Responses, or Anthropic tool definitions.
pub fn build_tool_param_schema_map(tool_defs: &[Value]) -> ToolParamSchemaMap {
    let mut out = ToolParamSchemaMap::with_capacity(tool_defs.len());
    for def in tool_defs {
        let name = def
            .get("function")
            .and_then(|f| f.get("name"))
            .or_else(|| def.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let props = def
            .get("function")
            .and_then(|f| f.get("parameters"))
            .or_else(|| def.get("parameters"))
            .or_else(|| def.get("input_schema"))
            .and_then(|s| s.get("properties"))
            .and_then(Value::as_object);
        let mut param_map = HashMap::new();
        if let Some(props_obj) = props {
            for (p_name, p_schema) in props_obj {
                if let Some(ty) = extract_json_schema_primary_type(p_schema) {
                    param_map.insert(p_name.clone(), ty);
                }
            }
        }
        out.insert(name.to_string(), param_map);
    }
    out
}

fn extract_json_schema_primary_type(schema: &Value) -> Option<String> {
    if let Some(s) = schema.get("type").and_then(Value::as_str) {
        return Some(s.to_string());
    }
    if let Some(arr) = schema.get("type").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if s != "null" {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

/// A recovered tool invocation parsed from inline frontier / open-weight model markup
/// when an inference gateway or local runtime omits structured SSE `tool_calls` deltas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredInlineToolCall {
    pub name: String,
    pub arguments_json: String,
}

/// Result of normalizing raw assistant text from frontier & open-weight models.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedOpenWeightOutput {
    /// Assistant visible text with leaked reasoning blocks and recovered tool markup stripped.
    pub cleaned_text: String,
    /// Extracted inline reasoning trace (`<think>`, `<thought>`, `<seed:think>`, or pre-filled `</think>`).
    pub extracted_reasoning: Option<String>,
    /// Validated tool calls targeting active tools in `known_tools`.
    pub recovered_calls: Vec<RecoveredInlineToolCall>,
    /// Diagnostic label of which inline parser recovered calls:
    /// `"dsml"`, `"deepseek-v3"`, `"kimi"`, `"minimax"`, `"qwen-xml"`, `"glm"`, `"mistral"`,
    /// `"llama-python-tag"`, or `"xml-tool-call"`.
    pub parser_used: Option<&'static str>,
}

const MAX_RECOVERED_CALLS_PER_ROUND: usize = 32;

const DSML_OPEN_BLOCKS: &[&str] = &[
    "<｜DSML｜tool_calls>",
    "<|DSML|tool_calls>",
    "<||DSML||tool_calls>",
    "<｜DSML｜function_calls>",
    "<|DSML|function_calls>",
    "<||DSML||function_calls>",
];
const DSML_CLOSE_BLOCKS: &[&str] = &[
    "</｜DSML｜tool_calls>",
    "</|DSML|tool_calls>",
    "</||DSML||tool_calls>",
    "</｜DSML｜function_calls>",
    "</|DSML|function_calls>",
    "</||DSML||function_calls>",
];
const DSML_INVOKE_PREFIXES: &[&str] = &[
    "<｜DSML｜invoke ",
    "<|DSML|invoke ",
    "<||DSML||invoke ",
];
const DSML_INVOKE_CLOSES: &[&str] = &[
    "</｜DSML｜invoke>",
    "</|DSML|invoke>",
    "</||DSML||invoke>",
];
const DSML_PARAM_PREFIXES: &[&str] = &[
    "<｜DSML｜parameter ",
    "<|DSML|parameter ",
    "<||DSML||parameter ",
];
const DSML_PARAM_CLOSES: &[&str] = &[
    "</｜DSML｜parameter>",
    "</|DSML|parameter>",
    "</||DSML||parameter>",
];

const EXPLICIT_REASONING_TAG_PAIRS: &[(&str, &[&str])] = &[
    ("<think>", &["</think>"]),
    ("<THINK>", &["</THINK>"]),
    ("<|think|>", &["</|think|>", "<|/think|>"]),
    ("<thinking>", &["</thinking>"]),
    ("<|thinking|>", &["</|thinking|>", "<|/thinking|>"]),
    ("[THINK]", &["[/THINK]"]),
    ("<thought>", &["</thought>"]),
    ("<|thought|>", &["<|/thought|>"]),
    ("<|channel>thought\n", &["<channel|>"]),
    ("<|channel>thought\r\n", &["<channel|>"]),
    ("<|channel>thought", &["<channel|>"]),
    ("<|channel|>analysis<|message|>", &["<|end|>"]),
    ("<seed:think>", &["</seed:think>"]),
    ("<reasoning>", &["</reasoning>"]),
    ("<｜begin▁of▁thought｜>", &["<｜end▁of▁thought｜>"]),
    ("<|begin_of_thought|>", &["<|end_of_thought|>"]),
];

/// Tag pairs commonly pre-filled at the end of assistant prompts in Jinja chat templates
/// (`minimax_m2_append_think`, Qwen3/4, Kimi K2.5/3, GLM-4.7/5, DeepSeek R1/V4, Gemma 4, Mistral), where the
/// generated completion stream begins directly with thinking text and closes with `</think>`.
const PREFILLED_REASONING_TAG_PAIRS: &[(&str, &str)] = &[
    ("<think>", "</think>"),
    ("<THINK>", "</THINK>"),
    ("<|think|>", "</|think|>"),
    ("<|think|>", "<|/think|>"),
    ("<thinking>", "</thinking>"),
    ("<|thinking|>", "</|thinking|>"),
    ("<|thinking|>", "<|/thinking|>"),
    ("[THINK]", "[/THINK]"),
    ("<seed:think>", "</seed:think>"),
    ("<thought>", "</thought>"),
    ("<|thought|>", "<|/thought|>"),
    ("<|channel>thought", "<channel|>"),
    ("<｜begin▁of▁thought｜>", "<｜end▁of▁thought｜>"),
    ("<|begin_of_thought|>", "<|end_of_thought|>"),
];

/// Strips gateway-leaked namespace prefixes (`functions.`, `function.`, `default_api:`, `call:`,
/// `tools.`) and trailing call-index suffixes (`:0`, `:1`) from raw tool names.
fn strip_tool_name_namespace(raw: &str) -> &str {
    let mut s = raw.trim();
    for prefix in ["functions.", "function.", "default_api:", "call:", "tools."] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
        }
    }
    if let Some((head, tail)) = s.rsplit_once(':') {
        if !head.is_empty() && !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
            s = head.trim();
        }
    }
    s
}

/// Maps common open-weight / RL-prior tool-name aliases (e.g. `bash`, `read_file`, `str_replace`,
/// `grep`, `glob`, `ls`, `todo_write`) onto canonical `abliterated.tools` tool names whenever the
/// canonical target exists in `known_tools`. Never unlocks a disabled or read-only-forbidden tool.
pub fn resolve_tool_alias(raw_name: &str, known_tools: &HashSet<String>) -> Option<String> {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if known_tools.contains(trimmed) {
        return Some(trimmed.to_string());
    }
    let normalized = strip_tool_name_namespace(trimmed);
    if normalized.is_empty() {
        return None;
    }
    if known_tools.contains(normalized) {
        return Some(normalized.to_string());
    }
    let lower = normalized.to_ascii_lowercase();
    if known_tools.contains(&lower) {
        return Some(lower);
    }
    let mapped: Option<&'static str> = match lower.as_str() {
        "bash" | "shell" | "exec" | "run_command" | "run_shell" | "run_bash" | "terminal"
        | "execute_command" | "sh" => Some("pty_exec"),
        "read" | "read_file" | "cat" | "view_file" | "open_file" | "get_file" => {
            Some("fs_read_file")
        }
        "write" | "write_file" | "create_file" | "save_file" | "put_file" => Some("fs_write_file"),
        "edit" | "edit_file" | "str_replace" | "str_replace_editor" | "replace_in_file"
        | "patch_file" | "apply_patch" | "fs_edit_lines" => Some("fs_edit_patch"),
        "multi_edit" | "edit_multiple" => Some("fs_multi_edit"),
        "grep" | "rg" | "ripgrep" | "search" | "search_files" | "code_search" | "grep_search" => {
            Some("search_workspace")
        }
        "glob" | "find" | "find_file" | "search_glob" => Some("find_files"),
        "ls" | "list_dir" | "list_files" | "list_directory" | "dir" => Some("fs_list_dir"),
        "stat" | "file_stat" | "file_info" => Some("fs_stat"),
        "mkdir" | "create_dir" | "make_dir" => Some("fs_create_dir"),
        "mv" | "move_file" | "rename_file" => Some("fs_move_file"),
        "rm" | "remove_file" | "delete_file" => Some("fs_delete_file"),
        "symbols" | "outline" | "code_symbols" | "document_symbols" => Some("workspace_symbols"),
        "references" | "find_refs" => Some("find_references"),
        "git_history" => Some("git_log"),
        "todo_write" | "todowrite" | "write_todos" | "update_plan" | "todo_plan" | "todo" => {
            Some("agent_todo_plan")
        }
        "web_fetch" | "fetch_url" | "curl" | "http_get" | "http_request" | "http_repeater_send" => {
            Some("http_send_request")
        }
        "browser_navigate" | "browser_screenshot" | "browser_inspect" | "browser_interact" => {
            Some("headless_browser")
        }
        "sast_scan_workspace" | "sast_scan" => Some("run_sast_scan"),
        "subagent" | "delegate" | "spawn_subagent" | "task" => Some("spawn_subagent_task"),
        "blackboard" | "peer_comm" | "peer_stream_comm" | "send_peer_message" => {
            Some("agent_blackboard")
        }
        "memory" | "save_memory" | "read_memory" => Some("agent_memory"),
        _ => None,
    };
    mapped
        .filter(|canon| known_tools.contains(*canon))
        .map(String::from)
}

/// Shared canonical table of strict open-weight inline tool-call openers used by BOTH
/// `has_unrecovered_inline_tool_markup` and `strip_unclosed_inline_tool_markup` so recovery
/// detection and visible-chat scrubbing never diverge.
const UNCLOSED_TOOL_MARKUP_MARKERS: &[&str] = &[
    "<tool_call>",
    "<tool_calls>",
    "<seed:tool_call>",
    "<function_call>",
    "<minimax:tool_call>",
    "<minimax:tool_calls>",
    "<｜DSML｜tool_calls>",
    "<|DSML|tool_calls>",
    "<||DSML||tool_calls>",
    "<｜DSML｜function_calls>",
    "<|DSML|function_calls>",
    "<||DSML||function_calls>",
    "<｜DSML｜invoke ",
    "<|DSML|invoke ",
    "<||DSML||invoke ",
    "<|tool_calls_section_begin|>",
    "<｜tool_calls_section_begin｜>",
    "<｜tool▁calls▁section▁begin｜>",
    "<|tool_call_begin|>",
    "<｜tool_call_begin｜>",
    "<｜tool▁call▁begin｜>",
    "<｜tool▁calls▁begin｜>",
    "<|tool_calls_begin|>",
    "<|tool_call>call:",
    "<|call:",
    "<|channel|>commentary",
    "[TOOL_CALLS]",
    "[TOOL_CALL]",
    "<|python_tag|>",
    "<|tool_call|>",
    "<function=",
    "<invoke name=",
];

/// Strips unclosed/truncated inline open-weight tool-call markup from visible text when a turn
/// hits `finish_reason: "length"` / `max_tokens` mid-tool-call or during syntax recovery.
pub fn strip_unclosed_inline_tool_markup(text: &str) -> String {
    let code_ranges = compute_code_ranges(text);
    let mut earliest: Option<usize> = None;
    for opener in UNCLOSED_TOOL_MARKUP_MARKERS {
        let mut scan = 0usize;
        while let Some(rel) = text[scan..].find(opener) {
            let abs = scan + rel;
            if !is_in_ranges(&code_ranges, abs) && !is_immediately_quoted(text, abs, opener.len()) {
                if earliest.is_none_or(|best| abs < best) {
                    earliest = Some(abs);
                }
                break;
            }
            scan = abs + opener.len();
        }
    }
    match earliest {
        Some(pos) => text[..pos].trim_end().to_string(),
        None => text.to_string(),
    }
}

/// Extracts inline reasoning blocks (`<think>`, `<thought>`, `<seed:think>`, `<reasoning>`,
/// and pre-filled `...</think>` completions) without attempting tool-call extraction.
/// Safe to run even when structured `tool_calls` were already parsed by an upstream gateway
/// that omitted `--reasoning-parser`, or on single-shot helpers (commit message, compaction, planner).
pub fn extract_inline_reasoning_only(raw_text: &str) -> (String, Option<String>) {
    extract_inline_reasoning_blocks(raw_text)
}

/// Convenience wrapper around `normalize_open_weight_output_with_schemas` when parameter
/// schema hints are not required.
pub fn normalize_open_weight_output(
    raw_text: &str,
    has_existing_reasoning: bool,
    known_tools: &HashSet<String>,
) -> NormalizedOpenWeightOutput {
    normalize_open_weight_output_with_schemas(raw_text, has_existing_reasoning, known_tools, None)
}

/// Extracts leaked reasoning blocks and recovers inline tool calls across major open-weight and
/// frontier model families:
/// - **DeepSeek V3.2 / V4 / R1** (`dsml` & `deepseek-v3` V3.0/V3.1 token formats)
/// - **Kimi K2 / K2.5 / Kimi3** (`<|tool_calls_section_begin|>...<|tool_call_argument_begin|>...`)
/// - **MiniMax M1 / M2 / M2.5 / 3 / 4** (`<minimax:tool_call><invoke>` / `<tool_calls>` + pre-filled `</think>`)
/// - **Qwen3 / Qwen3-Coder / Qwen3.5 / Qwen4** (`<tool_call><function=name><parameter=k>v</parameter></function></tool_call>` & JSON)
/// - **GLM-4.5 / 4.6 / 4.7 / GLM-5** (`<tool_call>name<arg_key>k</arg_key><arg_value>v</arg_value></tool_call>`)
/// - **Mistral / Codestral / Devstral 1 & 2** (`[TOOL_CALLS]name[ARGS]{...}` & `[TOOL_CALLS] [{...}]`)
/// - **Llama 3.1 / 3.3 / Llama 4** (`<|python_tag|>{...}` & `<|python_tag|>[func(k="v")]`)
/// - **Gemma 3 / 4, Hermes, Seed, MiMo, Nemotron** (`<thought>`, `<seed:think>`, `<tool_call>{...}</tool_call>`)
///
/// Security & reliability guarantees:
/// - Only recovers tool calls when structured `tool_calls` is empty.
/// - Every candidate tool name MUST exist in `known_tools`; unknown tags or fenced/backticked examples
///   are never turned into phantom tool executions.
pub fn normalize_open_weight_output_with_schemas(
    raw_text: &str,
    has_existing_reasoning: bool,
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> NormalizedOpenWeightOutput {
    let (after_think, extracted_reasoning) = if !has_existing_reasoning {
        extract_inline_reasoning_blocks(raw_text)
    } else {
        (raw_text.to_string(), None)
    };

    if known_tools.is_empty() {
        let scrubbed = strip_harmony_and_leaked_eos_tokens(&after_think);
        return NormalizedOpenWeightOutput {
            cleaned_text: scrubbed,
            extracted_reasoning,
            recovered_calls: Vec::new(),
            parser_used: None,
        };
    }

    let code_ranges = compute_code_ranges(&after_think);

    // 0. GPT-OSS Harmony (`<|channel|>commentary to=functions.NAME ...<|message|>{...}<|call|>`)
    if let Some((cleaned, calls)) =
        try_extract_harmony_calls(&after_think, &code_ranges, known_tools)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("harmony"),
            };
        }
    }

    // 1. DeepSeek V3.2 / V4 DSML (`<｜DSML｜tool_calls>...` or standalone `<｜DSML｜invoke ...>`)
    if let Some((cleaned, calls)) =
        try_extract_dsml_calls(&after_think, &code_ranges, known_tools, param_schemas)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("dsml"),
            };
        }
    }

    // 2. Kimi K2 / K2.5 / Kimi3 (`<|tool_calls_section_begin|>...<|tool_call_argument_begin|>...`)
    if let Some((cleaned, calls)) =
        try_extract_kimi_token_calls(&after_think, &code_ranges, known_tools)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("kimi"),
            };
        }
    }

    // 3. DeepSeek V3.0 / V3.1 / R1 special tokens (`<｜tool▁calls▁begin｜>...<｜tool▁sep｜>...`)
    if let Some((cleaned, calls)) =
        try_extract_deepseek_v3_token_calls(&after_think, &code_ranges, known_tools)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("deepseek-v3"),
            };
        }
    }

    // 4. MiniMax M1 / M2 / M2.5 / 3 / 4 (`<minimax:tool_call>`, `<tool_calls>`, `<invoke name="...">`)
    if let Some((cleaned, calls)) =
        try_extract_minimax_calls(&after_think, &code_ranges, known_tools, param_schemas)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("minimax"),
            };
        }
    }

    // 5. Qwen3-Coder / Qwen3.5 / Qwen4 XML (`<tool_call><function=...>...</function></tool_call>` or `<function=...>`)
    if let Some((cleaned, calls)) =
        try_extract_qwen_xml_calls(&after_think, &code_ranges, known_tools, param_schemas)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("qwen-xml"),
            };
        }
    }

    // 6. GLM-4.5 / 4.6 / 4.7 / GLM-5 (`<tool_call>func<arg_key>k</arg_key><arg_value>v</arg_value></tool_call>`)
    if let Some((cleaned, calls)) =
        try_extract_glm_calls(&after_think, &code_ranges, known_tools, param_schemas)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("glm"),
            };
        }
    }

    // 7. Mistral / Codestral / Devstral (`[TOOL_CALLS]name[ARGS]{...}` or `[TOOL_CALLS] [{...}]`)
    if let Some((cleaned, calls)) =
        try_extract_mistral_calls(&after_think, &code_ranges, known_tools)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("mistral"),
            };
        }
    }

    // 8. Llama 3.1 / 3.3 / Llama 4 (`<|python_tag|>{...}` or `<|python_tag|>[func(k="v")]`)
    if let Some((cleaned, calls)) =
        try_extract_llama_python_tag_calls(&after_think, &code_ranges, known_tools, param_schemas)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("llama-python-tag"),
            };
        }
    }

    // 9. Gemma 4 native `<|call:default_api:tool_name{k:<|"|>v<|"|>}<call|>` / `<|call:tool_name{...}|>`
    if let Some((cleaned, calls)) =
        try_extract_gemma4_calls(&after_think, &code_ranges, known_tools)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("gemma4"),
            };
        }
    }

    // 10. Qwen2.5 / Qwen3 JSON / Hermes / Seed / Ling / MiMo / Nemotron (`<tool_call>`, `<seed:tool_call>`, `<function_call>`)
    if let Some((cleaned, calls)) =
        try_extract_xml_json_tool_calls(&after_think, &code_ranges, known_tools)
    {
        if !calls.is_empty() {
            return NormalizedOpenWeightOutput {
                cleaned_text: strip_harmony_and_leaked_eos_tokens(&cleaned),
                extracted_reasoning,
                recovered_calls: calls,
                parser_used: Some("xml-tool-call"),
            };
        }
    }

    NormalizedOpenWeightOutput {
        cleaned_text: strip_harmony_and_leaked_eos_tokens(&after_think),
        extracted_reasoning,
        recovered_calls: Vec::new(),
        parser_used: None,
    }
}

const INLINE_TOOL_OPEN_MARKERS: &[&str] = &[
    "<tool_call>",
    "<tool_calls>",
    "<seed:tool_call>",
    "<function_call>",
    "<minimax:tool_call>",
    "<minimax:tool_calls>",
    "<｜DSML｜tool_calls>",
    "<|DSML|tool_calls>",
    "<||DSML||tool_calls>",
    "<｜DSML｜function_calls>",
    "<|DSML|function_calls>",
    "<||DSML||function_calls>",
    "<｜DSML｜invoke ",
    "<|DSML|invoke ",
    "<||DSML||invoke ",
    "<|tool_calls_section_begin|>",
    "<｜tool_calls_section_begin｜>",
    "<｜tool▁calls▁section▁begin｜>",
    "<|tool_call_begin|>",
    "<｜tool_call_begin｜>",
    "<｜tool▁call▁begin｜>",
    "<｜tool▁calls▁begin｜>",
    "<|tool_calls_begin|>",
    "<|tool_call>call:",
    "<|call:",
    "<|channel|>commentary",
    "[TOOL_CALLS]",
    "[TOOL_CALL]",
    "<|python_tag|>",
    "<|tool_call|>",
    "<function=",
    "<invoke ",
];

/// Returns `true` when visible assistant text (outside Markdown code fences / backtick spans)
/// still contains an unrecovered or truncated open-weight tool-call marker after normalization.
/// Used by the autonomous harness to trigger a clean self-repair round instead of exiting with
/// broken raw XML/token markup dumped into the chat.
pub fn has_unrecovered_inline_tool_markup(raw_text: &str) -> bool {
    let code_ranges = compute_code_ranges(raw_text);
    for &marker in UNCLOSED_TOOL_MARKUP_MARKERS {
        let mut scan = 0usize;
        while let Some(rel) = raw_text[scan..].find(marker) {
            let abs = scan + rel;
            if !is_in_ranges(&code_ranges, abs) && !is_immediately_quoted(raw_text, abs, marker.len()) {
                return true;
            }
            scan = abs + marker.len();
        }
    }
    false
}

fn has_unquoted_tool_open_before(
    text: &str,
    limit_pos: usize,
    code_ranges: &[(usize, usize)],
) -> bool {
    let prefix = &text[..limit_pos];
    for &marker in INLINE_TOOL_OPEN_MARKERS {
        let mut scan = 0usize;
        while let Some(rel) = prefix[scan..].find(marker) {
            let abs = scan + rel;
            if !is_in_ranges(code_ranges, abs) && !is_immediately_quoted(text, abs, marker.len()) {
                return true;
            }
            scan = abs + marker.len();
        }
    }
    false
}

fn compute_inline_tool_envelope_ranges(
    text: &str,
    code_ranges: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    const TAG_ENVELOPES: &[(&[&str], &[&str])] = &[
        (DSML_OPEN_BLOCKS, DSML_CLOSE_BLOCKS),
        (DSML_INVOKE_PREFIXES, DSML_INVOKE_CLOSES),
        (
            &[
                "<|tool_calls_section_begin|>",
                "<｜tool_calls_section_begin｜>",
                "<｜tool▁calls▁section▁begin｜>",
            ],
            &[
                "<|tool_calls_section_end|>",
                "<｜tool_calls_section_end｜>",
                "<｜tool▁calls▁section▁end｜>",
            ],
        ),
        (
            &["<|tool_call_begin|>", "<｜tool_call_begin｜>", "<｜tool▁call▁begin｜>"],
            &["<|tool_call_end|>", "<｜tool_call_end｜>", "<｜tool▁call▁end｜>"],
        ),
        (
            &["<｜tool▁calls▁begin｜>", "<|tool_calls_begin|>"],
            &["<｜tool▁calls▁end｜>", "<|tool_calls_end|>"],
        ),
        (&["<minimax:tool_call>"], &["</minimax:tool_call>"]),
        (&["<minimax:tool_calls>"], &["</minimax:tool_calls>"]),
        (&["<tool_calls>"], &["</tool_calls>"]),
        (&["<tool_call>"], &["</tool_call>"]),
        (&["<seed:tool_call>"], &["</seed:tool_call>"]),
        (&["<function_call>"], &["</function_call>"]),
        (&["<|tool_call|>"], &["<|tool_call_end|>", "</|tool_call|>"]),
        (&["<|channel|>commentary"], &["<|call|>", "<|end|>"]),
        (&["[TOOL_CALL]"], &["[/TOOL_CALL]"]),
        (&["<function="], &["</function>"]),
        (&["<invoke "], &["</invoke>"]),
    ];

    let mut spans = Vec::new();
    for &(opens, closes) in TAG_ENVELOPES {
        let mut cursor = 0usize;
        while cursor < text.len() {
            let Some((rel, o_tag)) = find_first_any(&text[cursor..], opens) else {
                break;
            };
            let start = cursor + rel;
            let body_start = start + o_tag.len();
            if is_in_ranges(code_ranges, start) {
                cursor = body_start;
                continue;
            }
            if let Some((_, end)) = find_matching_block_end(text, body_start, opens, closes) {
                spans.push((start, end));
                cursor = end;
            } else {
                spans.push((start, text.len()));
                break;
            }
        }
    }
    // Gemma 4 `<|tool_call>call:tool{...}<tool_call|>` and `<|call:tool{...}<call|>` / `<|call:tool{...}|>`
    // spans require string-aware scanning because `<|"|>` ends with `|>`.
    {
        const GEMMA4_OPENS: &[&str] = &["<|tool_call>call:", "<|call:"];
        let mut cursor = 0usize;
        while cursor < text.len() {
            let Some((rel, open_tok)) = find_first_any(&text[cursor..], GEMMA4_OPENS) else {
                break;
            };
            let start = cursor + rel;
            let body_start = start + open_tok.len();
            if is_in_ranges(code_ranges, start) {
                cursor = body_start;
                continue;
            }
            if let Some(rel_brace) = text[body_start..].find('{') {
                let brace_pos = body_start + rel_brace;
                let header = &text[body_start..brace_pos];
                if is_valid_gemma4_tool_header(header) {
                    if let Some((_, after_obj)) = parse_gemma4_object(text, brace_pos, 0) {
                        let close_pos = skip_ws_idx(text, after_obj);
                        let close_len = if text[close_pos..].starts_with("<tool_call|>") {
                            Some("<tool_call|>".len())
                        } else if text[close_pos..].starts_with("<call|>") {
                            Some("<call|>".len())
                        } else if text[close_pos..].starts_with("|>") {
                            Some("|>".len())
                        } else {
                            None
                        };
                        if let Some(clen) = close_len {
                            let end = close_pos + clen;
                            spans.push((start, end));
                            cursor = end;
                            continue;
                        }
                    }
                }
            }
            // Fallback for truncated or unclosed Gemma 4 call: skip paired `<|"|>` literals until close token or EOF.
            let mut i = body_start;
            let mut in_gemma_str = false;
            let mut found_end = None;
            while i < text.len() {
                if text[i..].starts_with(GEMMA4_STR_DELIM) {
                    in_gemma_str = !in_gemma_str;
                    i += GEMMA4_STR_DELIM.len();
                    continue;
                }
                if !in_gemma_str {
                    if text[i..].starts_with("<tool_call|>") {
                        found_end = Some(i + "<tool_call|>".len());
                        break;
                    }
                    if text[i..].starts_with("<call|>") {
                        found_end = Some(i + "<call|>".len());
                        break;
                    }
                    if text[i..].starts_with("|>") {
                        found_end = Some(i + 2);
                        break;
                    }
                }
                let ch = text[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
            if let Some(end) = found_end {
                spans.push((start, end));
                cursor = end;
            } else {
                spans.push((start, text.len()));
                break;
            }
        }
    }
    for &marker in &["[TOOL_CALLS]", "<|python_tag|>"] {
        let mut cursor = 0usize;
        while let Some(rel) = text[cursor..].find(marker) {
            let start = cursor + rel;
            if !is_in_ranges(code_ranges, start) {
                spans.push((start, text.len()));
                break;
            }
            cursor = start + marker.len();
        }
    }
    merge_intervals(spans)
}

fn merge_intervals(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if spans.len() <= 1 {
        return spans;
    }
    spans.sort_unstable_by_key(|s| s.0);
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn ranges_intersect(ranges: &[(usize, usize)], span_start: usize, span_end: usize) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s < span_end);
    if idx == 0 {
        return false;
    }
    ranges[idx - 1].1 > span_start
}

fn find_unquoted_close_tag(haystack: &str, close_tag: &str) -> Option<usize> {
    let code_ranges = compute_code_ranges(haystack);
    let mut scan = 0usize;
    while let Some(rel) = haystack[scan..].find(close_tag) {
        let abs = scan + rel;
        if !is_in_ranges(&code_ranges, abs) && !is_immediately_quoted(haystack, abs, close_tag.len()) {
            return Some(abs);
        }
        scan = abs + close_tag.len();
    }
    None
}

fn find_earliest_unquoted_tool_opener(haystack: &str) -> Option<usize> {
    let code_ranges = compute_code_ranges(haystack);
    let mut earliest: Option<usize> = None;
    for &marker in INLINE_TOOL_OPEN_MARKERS {
        let mut scan = 0usize;
        while let Some(rel) = haystack[scan..].find(marker) {
            let abs = scan + rel;
            if !is_in_ranges(&code_ranges, abs) && !is_immediately_quoted(haystack, abs, marker.len()) {
                if earliest.is_none_or(|best| abs < best) {
                    earliest = Some(abs);
                }
                break;
            }
            scan = abs + marker.len();
        }
    }
    earliest
}

/// Guards Case 2 pre-filled `</think>` detection against amputating ordinary prose that mentions
/// an unbackticked closing tag mid-sentence (e.g., `"Check the closing </think> tag in the parser"`).
fn is_mid_sentence_prose_mention(prefix: &str, after_close: &str) -> bool {
    let line_before = prefix.rsplit('\n').next().unwrap_or(prefix);
    let line_after = after_close.split('\n').next().unwrap_or(after_close);
    let has_inline_prose_before = !line_before.trim().is_empty()
        && line_before
            .chars()
            .next_back()
            .is_some_and(|c| c == ' ' || c == '\t');
    let after_trimmed = line_after.trim_start();
    let followed_by_inline_prose = after_trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase())
        && !INLINE_TOOL_OPEN_MARKERS
            .iter()
            .any(|m| after_trimmed.starts_with(m));
    has_inline_prose_before && followed_by_inline_prose
}

fn extract_inline_reasoning_blocks(raw: &str) -> (String, Option<String>) {
    let mut current = raw;
    let mut collected_parts: Vec<String> = Vec::new();

    // Case 1: One or more explicit leading `<think>...</think>`, `<thought>...</thought>`,
    // `<|channel|>analysis<|message|>...<|end|>`, `<seed:think>...</seed:think>`, etc.
    let mut stripped_prefix = false;
    loop {
        let trimmed = current.trim_start();
        let mut matched_pair = None;
        for &(open_tag, close_tags) in EXPLICIT_REASONING_TAG_PAIRS {
            if let Some(after_open) = trimmed.strip_prefix(open_tag) {
                let mut best_close: Option<(usize, &str)> = None;
                for &close_tag in close_tags {
                    if let Some(close_idx) = find_unquoted_close_tag(after_open, close_tag) {
                        if best_close.is_none_or(|(best_idx, _)| close_idx < best_idx) {
                            best_close = Some((close_idx, close_tag));
                        }
                    }
                }
                if let Some((close_idx, close_tag)) = best_close {
                    let piece = after_open[..close_idx].trim();
                    if !piece.is_empty() {
                        collected_parts.push(piece.to_string());
                    }
                    current = after_open[close_idx + close_tag.len()..]
                        .trim_start_matches(['\r', '\n']);
                    stripped_prefix = true;
                    matched_pair = Some(());
                    break;
                } else {
                    // Unclosed leading reasoning tag (e.g. hit `max_tokens` mid-thought or model
                    // forgot `</think>` before emitting a tool call): stop before the earliest
                    // unquoted inline tool opener so tool calls are never swallowed!
                    if let Some(tool_pos) = find_earliest_unquoted_tool_opener(after_open) {
                        let piece = after_open[..tool_pos].trim();
                        if !piece.is_empty() {
                            collected_parts.push(piece.to_string());
                        }
                        current = &after_open[tool_pos..];
                    } else {
                        let piece = after_open.trim();
                        if !piece.is_empty() {
                            collected_parts.push(piece.to_string());
                        }
                        current = "";
                    }
                    stripped_prefix = true;
                    matched_pair = Some(());
                    break;
                }
            }
        }
        if matched_pair.is_none() {
            break;
        }
    }

    let mut code_ranges = compute_code_ranges(current);
    let mut tool_ranges = compute_inline_tool_envelope_ranges(current, &code_ranges);

    // Case 2: Pre-filled `<think>` completion quirk (`minimax_m2_append_think`, Qwen3/4,
    // Kimi K2.5/3, GLM-4.7/5, DeepSeek R1/V4 chat templates ending prompt with `<think>\n`).
    // Strictly rejected if any inline tool-call block already opened before `close_pos` (`OWP-H2`)
    // or if `close_tag` is mentioned inline mid-sentence in regular prose.
    if collected_parts.is_empty() && !stripped_prefix {
        let mut earliest: Option<(usize, &str, &str)> = None;
        for &(open_tag, close_tag) in PREFILLED_REASONING_TAG_PAIRS {
            if let Some(close_pos) = current.find(close_tag) {
                if earliest.is_none_or(|(best_pos, _, _)| close_pos < best_pos) {
                    earliest = Some((close_pos, open_tag, close_tag));
                }
            }
        }
        if let Some((close_pos, open_tag, close_tag)) = earliest {
            let prefix = &current[..close_pos];
            let after_close = &current[close_pos + close_tag.len()..];
            if !prefix.contains(open_tag)
                && !is_in_ranges(&code_ranges, close_pos)
                && !is_in_ranges(&tool_ranges, close_pos)
                && !has_unquoted_tool_open_before(current, close_pos, &code_ranges)
                && !is_immediately_quoted(current, close_pos, close_tag.len())
                && !is_mid_sentence_prose_mention(prefix, after_close)
            {
                let piece = prefix.trim();
                if !piece.is_empty() {
                    collected_parts.push(piece.to_string());
                }
                current = after_close.trim_start_matches(['\r', '\n']);
                stripped_prefix = true;
                code_ranges = compute_code_ranges(current);
                tool_ranges = compute_inline_tool_envelope_ranges(current, &code_ranges);
            }
        }
    }

    // Case 3: Interleaved non-fenced `<think>...</think>`, `<thought>...</thought>`,
    // `<|channel|>analysis<|message|>...<|end|>`, `<reasoning>...</reasoning>`, or `<seed:think>`
    // emitted mid-turn outside code fences and outside inline tool envelopes (`OWP-H2`).
    let mut removed_interleaved: Vec<(usize, usize)> = Vec::new();
    let mut scan = 0usize;
    while scan < current.len() {
        let mut best_open: Option<(usize, &str, &[&str])> = None;
        for &(open_tag, close_tags) in &[
            ("<think>", &["</think>"][..]),
            ("<THINK>", &["</THINK>"][..]),
            ("<|think|>", &["</|think|>", "<|/think|>"][..]),
            ("<thinking>", &["</thinking>"][..]),
            ("<|thinking|>", &["</|thinking|>", "<|/thinking|>"][..]),
            ("[THINK]", &["[/THINK]"][..]),
            ("<thought>", &["</thought>"][..]),
            ("<reasoning>", &["</reasoning>"][..]),
            ("<|thought|>", &["<|/thought|>"][..]),
            ("<|channel>thought", &["<channel|>"][..]),
            ("<|channel|>analysis<|message|>", &["<|end|>"][..]),
            ("<seed:think>", &["</seed:think>"][..]),
            ("<｜begin▁of▁thought｜>", &["<｜end▁of▁thought｜>"][..]),
            ("<|begin_of_thought|>", &["<|end_of_thought|>"][..]),
        ] {
            if let Some(rel) = current[scan..].find(open_tag) {
                let abs = scan + rel;
                if best_open.is_none_or(|(bp, _, _)| abs < bp) {
                    best_open = Some((abs, open_tag, close_tags));
                }
            }
        }
        let Some((open_pos, open_tag, close_tags)) = best_open else {
            break;
        };
        let body_start = open_pos + open_tag.len();
        if is_in_ranges(&code_ranges, open_pos)
            || is_in_ranges(&tool_ranges, open_pos)
            || is_immediately_quoted(current, open_pos, open_tag.len())
        {
            scan = body_start;
            continue;
        }
        // Advance past any close_tag occurrences inside code spans or quotes, choosing the earliest
        // valid close tag across all accepted variants (e.g. `</|think|>` or `<|/think|>`).
        let mut matched_body_end: Option<(usize, &str)> = None;
        for &close_tag in close_tags {
            let mut close_search = body_start;
            while let Some(rel_close) = current[close_search..].find(close_tag) {
                let cand = close_search + rel_close;
                if !is_in_ranges(&code_ranges, cand)
                    && !is_immediately_quoted(current, cand, close_tag.len())
                {
                    if matched_body_end.is_none_or(|(best_end, _)| cand < best_end) {
                        matched_body_end = Some((cand, close_tag));
                    }
                    break;
                }
                close_search = cand + close_tag.len();
            }
        }
        let Some((body_end, close_tag)) = matched_body_end else {
            // Unclosed mid-turn reasoning block (e.g. truncated at `max_tokens` mid-thought):
            // only strip to EOF if no inline tool envelope sits after it.
            if !ranges_intersect(&tool_ranges, open_pos, current.len()) {
                let piece = current[body_start..].trim();
                if !piece.is_empty() {
                    collected_parts.push(piece.to_string());
                }
                removed_interleaved.push((open_pos, current.len()));
                break;
            }
            scan = body_start;
            continue;
        };
        let close_end = body_end + close_tag.len();
        if ranges_intersect(&tool_ranges, open_pos, close_end) {
            scan = body_start;
            continue;
        }
        let piece = current[body_start..body_end].trim();
        if !piece.is_empty() {
            collected_parts.push(piece.to_string());
        }
        removed_interleaved.push((open_pos, close_end));
        scan = close_end;
    }

    let final_text = if !removed_interleaved.is_empty() {
        splice_out_spans_preserving_edges(current, &removed_interleaved)
    } else if stripped_prefix || !collected_parts.is_empty() {
        current.to_string()
    } else {
        raw.to_string()
    };

    let reasoning = if collected_parts.is_empty() {
        None
    } else {
        Some(collected_parts.join("\n\n"))
    };
    (final_text, reasoning)
}

fn find_first_any<'a>(haystack: &str, patterns: &[&'a str]) -> Option<(usize, &'a str)> {
    let mut best: Option<(usize, &'a str)> = None;
    for &pat in patterns {
        if let Some(pos) = haystack.find(pat) {
            match best {
                None => best = Some((pos, pat)),
                Some((best_pos, _)) if pos < best_pos => best = Some((pos, pat)),
                _ => {}
            }
        }
    }
    best
}

fn extract_xml_attr(tag_header: &str, attr_name: &str) -> Option<String> {
    let needle_dq = format!("{attr_name}=\"");
    if let Some(start) = tag_header.find(&needle_dq) {
        let val_start = start + needle_dq.len();
        let end = tag_header[val_start..].find('"')?;
        return Some(tag_header[val_start..val_start + end].to_string());
    }
    let needle_sq = format!("{attr_name}='");
    if let Some(start) = tag_header.find(&needle_sq) {
        let val_start = start + needle_sq.len();
        let end = tag_header[val_start..].find('\'')?;
        return Some(tag_header[val_start..val_start + end].to_string());
    }
    None
}

/// Builds a sorted, non-overlapping list of CommonMark fenced code blocks (` ``` ` / `~~~` of length
/// `>= 3` at line start with up to 3 leading spaces, respecting backtick info-string rules and
/// `close_len >= open_len`) AND exact-length inline backtick code spans in strictly $O(N)$ linear time.
/// Prevents inline `` ` ``` ` `` mentions or 4-backtick fences from flipping fence parity (`OWP-H1`)
/// and eliminates quadratic prefix rescanning on large responses.
fn compute_code_ranges(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut fences: Vec<(usize, usize)> = Vec::new();
    let mut active_fence: Option<(usize, u8, usize)> = None; // (open_line_start, fence_byte, fence_len)

    // Pass 1: Line-start CommonMark fenced code blocks in O(N)
    let mut line_start = 0usize;
    while line_start < b.len() {
        let nl_rel = b[line_start..].iter().position(|&c| c == b'\n');
        let (line_end_no_nl, next_line_start) = match nl_rel {
            Some(rel) => (line_start + rel, line_start + rel + 1),
            None => (b.len(), b.len()),
        };
        let line_end = if line_end_no_nl > line_start && b[line_end_no_nl - 1] == b'\r' {
            line_end_no_nl - 1
        } else {
            line_end_no_nl
        };

        let mut spaces = 0usize;
        while line_start + spaces < line_end && spaces < 4 && b[line_start + spaces] == b' ' {
            spaces += 1;
        }

        if spaces <= 3 && line_start + spaces < line_end {
            let first = b[line_start + spaces];
            if let Some((open_pos, fence_ch, open_len)) = active_fence {
                if first == fence_ch {
                    let mut run = 0usize;
                    while line_start + spaces + run < line_end && b[line_start + spaces + run] == fence_ch {
                        run += 1;
                    }
                    let rest = &b[line_start + spaces + run..line_end];
                    if run >= open_len && rest.iter().all(|&c| c == b' ' || c == b'\t') {
                        fences.push((open_pos, next_line_start));
                        active_fence = None;
                    }
                }
            } else if first == b'`' || first == b'~' {
                let mut run = 0usize;
                while line_start + spaces + run < line_end && b[line_start + spaces + run] == first {
                    run += 1;
                }
                if run >= 3 {
                    let info = &b[line_start + spaces + run..line_end];
                    // CommonMark: backtick fence info strings cannot contain backticks
                    if first == b'~' || !info.contains(&b'`') {
                        active_fence = Some((line_start, first, run));
                    }
                }
            }
        }
        line_start = next_line_start;
    }
    if let Some((open_pos, _, _)) = active_fence {
        fences.push((open_pos, b.len()));
    }

    // Pass 2: Exact-length inline backtick code spans inside non-fenced gaps (bounded per paragraph)
    // using `failed_lengths` memoization so worst-case adversarial backtick runs remain strictly O(N).
    let mut inline_spans: Vec<(usize, usize)> = Vec::new();
    let mut gap_start = 0usize;
    for &(f_start, f_end) in &fences {
        if gap_start < f_start {
            collect_inline_code_spans_in_gap(b, gap_start, f_start, &mut inline_spans);
        }
        gap_start = f_end;
    }
    if gap_start < b.len() {
        collect_inline_code_spans_in_gap(b, gap_start, b.len(), &mut inline_spans);
    }

    let mut all = Vec::with_capacity(fences.len() + inline_spans.len());
    all.extend(fences);
    all.extend(inline_spans);
    merge_intervals(all)
}

fn collect_inline_code_spans_in_gap(
    b: &[u8],
    gap_start: usize,
    gap_end: usize,
    out: &mut Vec<(usize, usize)>,
) {
    // Split gap into CommonMark paragraphs on blank lines so stray unmatched backticks stay localized
    let mut para_start = gap_start;
    let mut line_s = gap_start;
    while line_s < gap_end {
        let nl = b[line_s..gap_end]
            .iter()
            .position(|&c| c == b'\n')
            .map(|r| line_s + r)
            .unwrap_or(gap_end);
        let is_blank = b[line_s..nl]
            .iter()
            .all(|&c| c == b' ' || c == b'\t' || c == b'\r');
        if is_blank {
            if para_start < line_s {
                collect_inline_code_spans_in_paragraph(b, para_start, line_s, out);
            }
            para_start = (nl + 1).min(gap_end);
        }
        line_s = (nl + 1).min(gap_end);
    }
    if para_start < gap_end {
        collect_inline_code_spans_in_paragraph(b, para_start, gap_end, out);
    }
}

fn collect_inline_code_spans_in_paragraph(
    b: &[u8],
    start: usize,
    end: usize,
    out: &mut Vec<(usize, usize)>,
) {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut i = start;
    while i < end {
        if b[i] == b'`' {
            let r_start = i;
            while i < end && b[i] == b'`' {
                i += 1;
            }
            runs.push((r_start, i - r_start));
        } else {
            i += 1;
        }
    }
    if runs.len() < 2 {
        return;
    }

    let mut last_seen: HashMap<usize, usize> = HashMap::new();
    let mut next_same: Vec<Option<usize>> = vec![None; runs.len()];
    for (i, &(_, len)) in runs.iter().enumerate().rev() {
        if let Some(&nxt) = last_seen.get(&len) {
            next_same[i] = Some(nxt);
        }
        last_seen.insert(len, i);
    }

    let mut idx = 0usize;
    while idx < runs.len() {
        if let Some(j) = next_same[idx] {
            let (open_pos, _) = runs[idx];
            let (close_pos, close_len) = runs[j];
            out.push((open_pos, close_pos + close_len));
            idx = j + 1;
        } else {
            idx += 1;
        }
    }
}

fn is_in_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= pos);
    idx > 0 && pos < ranges[idx - 1].1
}

fn is_immediately_quoted(full_text: &str, pos: usize, tag_len: usize) -> bool {
    let before = full_text[..pos].chars().next_back();
    let after = full_text[pos + tag_len..].chars().next();
    matches!((before, after), (Some('"'), Some('"')) | (Some('\''), Some('\'')))
}

/// Strips at most one leading `\r?\n` and at most one trailing `\r?\n` added by XML tag formatting
/// while preserving all intentional leading spaces/indentation inside multiline file contents.
fn strip_xml_formatting_newlines(raw: &str) -> &str {
    let s = raw
        .strip_prefix("\r\n")
        .or_else(|| raw.strip_prefix('\n'))
        .unwrap_or(raw);
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

fn lookup_param_schema_type<'a>(
    schemas: Option<&'a ToolParamSchemaMap>,
    tool_name: &str,
    param_name: &str,
) -> Option<&'a str> {
    schemas
        .and_then(|m| m.get(tool_name))
        .and_then(|pm| pm.get(param_name))
        .map(String::as_str)
}

/// Coerces an XML parameter body into the exact JSON type expected by the tool schema
/// (or performs safe literal inference when schema metadata is absent).
fn coerce_xml_param_value(
    raw_val: &str,
    schema_type: Option<&str>,
    force_string: bool,
) -> Value {
    let stripped = strip_xml_formatting_newlines(raw_val);
    if force_string || schema_type == Some("string") {
        return Value::String(stripped.to_string());
    }
    let trimmed = stripped.trim();
    match schema_type {
        Some("integer") => {
            if let Ok(i) = trimmed.parse::<i64>() {
                return Value::from(i);
            }
            if let Ok(u) = trimmed.parse::<u64>() {
                return Value::from(u);
            }
            return Value::String(stripped.to_string());
        }
        Some("number") => {
            if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                if v.is_number() {
                    return v;
                }
            }
            return Value::String(stripped.to_string());
        }
        Some("boolean") => {
            if trimmed.eq_ignore_ascii_case("true") {
                return Value::Bool(true);
            }
            if trimmed.eq_ignore_ascii_case("false") {
                return Value::Bool(false);
            }
            return Value::String(stripped.to_string());
        }
        Some("array") => {
            let unfenced = strip_optional_json_code_fence(trimmed);
            if let Ok(v) = serde_json::from_str::<Value>(unfenced) {
                if v.is_array() {
                    return v;
                }
            }
            return Value::String(stripped.to_string());
        }
        Some("object") => {
            let unfenced = strip_optional_json_code_fence(trimmed);
            if let Ok(v) = serde_json::from_str::<Value>(unfenced) {
                if v.is_object() {
                    return v;
                }
            }
            return Value::String(stripped.to_string());
        }
        _ => {}
    }

    // Schema-free smart literal inference
    if trimmed == "true" {
        return Value::Bool(true);
    }
    if trimmed == "false" {
        return Value::Bool(false);
    }
    if trimmed == "null" {
        return Value::Null;
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            return v;
        }
    }
    // Avoid coercing leading-zero identifiers like "0123" into numbers
    let has_ambiguous_leading_zero = {
        let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
        digits.len() > 1 && digits.starts_with('0') && !digits.starts_with("0.")
    };
    if !has_ambiguous_leading_zero {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if v.is_number() {
                return v;
            }
        }
    }
    Value::String(stripped.to_string())
}

// ============================================================================
// 1. DeepSeek V3.2 / V4 DSML (`<｜DSML｜tool_calls>` & standalone `<｜DSML｜invoke>`)
// ============================================================================

fn try_extract_dsml_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut block_scan = 0usize;

    while block_scan < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some((rel_open, open_tag)) = find_first_any(&text[block_scan..], DSML_OPEN_BLOCKS) else {
            break;
        };
        let block_start = block_scan + rel_open;
        let after_open = block_start + open_tag.len();
        if is_in_ranges(code_ranges, block_start) {
            block_scan = after_open;
            continue;
        }
        let Some((block_inner_end, block_end)) =
            find_matching_block_end(text, after_open, DSML_OPEN_BLOCKS, DSML_CLOSE_BLOCKS)
        else {
            break;
        };
        block_scan = block_end;
        let block_inner = &text[after_open..block_inner_end];
        let parsed = extract_dsml_invokes_from_slice(
            block_inner,
            known_tools,
            param_schemas,
            MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
        );
        if !parsed.is_empty() {
            calls.extend(parsed);
            removed_spans.push((block_start, block_end));
        }
    }

    // Fallback: standalone `<｜DSML｜invoke name="...">...</｜DSML｜invoke>` if outer wrapper was stripped
    if calls.is_empty() {
        let mut cursor = 0usize;
        while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some((rel_inv, inv_prefix)) = find_first_any(&text[cursor..], DSML_INVOKE_PREFIXES) else {
                break;
            };
            let inv_start = cursor + rel_inv;
            let header_start = inv_start + inv_prefix.len();
            if is_in_ranges(code_ranges, inv_start) {
                cursor = header_start;
                continue;
            }
            let Some(rel_gt) = text[header_start..].find('>') else {
                break;
            };
            let inv_header = &text[header_start..header_start + rel_gt];
            let body_start = header_start + rel_gt + 1;
            let Some((inv_body_end, inv_end)) = find_matching_dsml_invoke_end(text, body_start) else {
                break;
            };
            cursor = inv_end;
            let Some(tool_name) = extract_xml_attr(inv_header, "name") else {
                continue;
            };
            let clean_name = tool_name.trim();
            let Some(resolved_name) = resolve_tool_alias(clean_name, known_tools) else {
                continue;
            };
            let args_map = parse_dsml_parameters(&text[body_start..inv_body_end], &resolved_name, param_schemas);
            calls.push(RecoveredInlineToolCall {
                name: resolved_name,
                arguments_json: Value::Object(args_map).to_string(),
            });
            removed_spans.push((inv_start, inv_end));
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn extract_dsml_invokes_from_slice(
    block_inner: &str,
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
    limit: usize,
) -> Vec<RecoveredInlineToolCall> {
    let mut calls = Vec::new();
    let mut cursor = 0usize;
    while cursor < block_inner.len() && calls.len() < limit {
        let Some((rel_inv, inv_prefix)) = find_first_any(&block_inner[cursor..], DSML_INVOKE_PREFIXES) else {
            break;
        };
        let inv_start = cursor + rel_inv;
        let header_search_start = inv_start + inv_prefix.len();
        let Some(rel_gt) = block_inner[header_search_start..].find('>') else {
            break;
        };
        let inv_header = &block_inner[header_search_start..header_search_start + rel_gt];
        let body_start = header_search_start + rel_gt + 1;

        let Some((inv_body_end, next_cursor)) = find_matching_dsml_invoke_end(block_inner, body_start) else {
            break;
        };
        cursor = next_cursor;

        let Some(tool_name) = extract_xml_attr(inv_header, "name") else {
            continue;
        };
        let clean_name = tool_name.trim();
        let Some(resolved_name) = resolve_tool_alias(clean_name, known_tools) else {
            continue;
        };

        let inv_body = &block_inner[body_start..inv_body_end];
        let args_map = parse_dsml_parameters(inv_body, &resolved_name, param_schemas);
        calls.push(RecoveredInlineToolCall {
            name: resolved_name,
            arguments_json: Value::Object(args_map).to_string(),
        });
    }
    calls
}

fn find_matching_block_end(
    s: &str,
    body_start: usize,
    open_tags: &[&str],
    close_tags: &[&str],
) -> Option<(usize, usize)> {
    let mut depth = 1usize;
    let mut scan = body_start;
    while scan < s.len() {
        let next_open = find_first_any(&s[scan..], open_tags).map(|(p, tag)| (scan + p, tag));
        let next_close = find_first_any(&s[scan..], close_tags).map(|(p, tag)| (scan + p, tag));
        match (next_open, next_close) {
            (_, None) => return None,
            (Some((o_pos, o_tag)), Some((c_pos, _))) if o_pos < c_pos => {
                depth += 1;
                scan = o_pos + o_tag.len();
            }
            (_, Some((c_pos, c_tag))) => {
                depth -= 1;
                if depth == 0 {
                    return Some((c_pos, c_pos + c_tag.len()));
                }
                scan = c_pos + c_tag.len();
            }
        }
    }
    None
}

fn find_matching_dsml_invoke_end(s: &str, body_start: usize) -> Option<(usize, usize)> {
    find_matching_block_end(s, body_start, DSML_INVOKE_PREFIXES, DSML_INVOKE_CLOSES)
}

fn parse_dsml_parameters(
    inv_body: &str,
    tool_name: &str,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Map<String, Value> {
    let mut map = Map::new();
    let mut cursor = 0usize;

    while cursor < inv_body.len() {
        let Some((rel_p, p_prefix)) = find_first_any(&inv_body[cursor..], DSML_PARAM_PREFIXES) else {
            break;
        };
        let p_start = cursor + rel_p;
        let header_start = p_start + p_prefix.len();
        let Some(rel_gt) = inv_body[header_start..].find('>') else {
            break;
        };
        let p_header = &inv_body[header_start..header_start + rel_gt];
        let val_start = header_start + rel_gt + 1;

        let Some((val_end, next_cursor)) =
            find_matching_block_end(inv_body, val_start, DSML_PARAM_PREFIXES, DSML_PARAM_CLOSES)
        else {
            break;
        };
        cursor = next_cursor;

        let Some(param_name) = extract_xml_attr(p_header, "name") else {
            continue;
        };
        let string_attr = extract_xml_attr(p_header, "string");
        let is_explicit_string = string_attr
            .as_deref()
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let is_explicit_non_string = string_attr
            .as_deref()
            .map(|v| v.eq_ignore_ascii_case("false"))
            .unwrap_or(false);
        let raw_val = &inv_body[val_start..val_end];

        let parsed_val = if is_explicit_string {
            let trimmed_outer = raw_val
                .strip_prefix("\r\n")
                .or_else(|| raw_val.strip_prefix('\n'))
                .unwrap_or(raw_val);
            let trimmed_outer = trimmed_outer
                .strip_suffix("\r\n")
                .or_else(|| trimmed_outer.strip_suffix('\n'))
                .unwrap_or(trimmed_outer);
            Value::String(trimmed_outer.to_string())
        } else if is_explicit_non_string {
            let trimmed = raw_val.trim();
            serde_json::from_str::<Value>(trimmed)
                .unwrap_or_else(|_| Value::String(raw_val.to_string()))
        } else {
            let schema_ty = lookup_param_schema_type(param_schemas, tool_name, &param_name);
            coerce_xml_param_value(raw_val, schema_ty, false)
        };
        map.insert(param_name, parsed_val);
    }

    map
}

// ============================================================================
// 2. Kimi K2 / K2.5 / Kimi3 (`<|tool_calls_section_begin|>...<|tool_call_argument_begin|>`)
// ============================================================================

fn try_extract_kimi_token_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const KIMI_SEC_OPEN: &[&str] = &[
        "<|tool_calls_section_begin|>",
        "<｜tool_calls_section_begin｜>",
        "<｜tool▁calls▁section▁begin｜>",
    ];
    const KIMI_SEC_CLOSE: &[&str] = &[
        "<|tool_calls_section_end|>",
        "<｜tool_calls_section_end｜>",
        "<｜tool▁calls▁section▁end｜>",
    ];
    const KIMI_CALL_OPEN: &[&str] = &[
        "<|tool_call_begin|>",
        "<｜tool_call_begin｜>",
        "<｜tool▁call▁begin｜>",
    ];
    const KIMI_ARG_OPEN: &[&str] = &[
        "<|tool_call_argument_begin|>",
        "<|tool_call_arguments_begin|>",
        "<｜tool_call_argument_begin｜>",
        "<｜tool_call_arguments_begin｜>",
        "<｜tool▁call▁argument▁begin｜>",
    ];
    const KIMI_CALL_CLOSE: &[&str] = &[
        "<|tool_call_end|>",
        "<｜tool_call_end｜>",
        "<｜tool▁call▁end｜>",
    ];

    if find_first_any(text, KIMI_ARG_OPEN).is_none()
        && find_first_any(text, KIMI_SEC_OPEN).is_none()
        && find_first_any(text, KIMI_CALL_OPEN).is_none()
    {
        return None;
    }

    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut block_scan = 0usize;

    // First try section-wrapped Kimi tool call blocks
    while block_scan < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some((rel_open, open_tag)) = find_first_any(&text[block_scan..], KIMI_SEC_OPEN) else {
            break;
        };
        let sec_start = block_scan + rel_open;
        let inner_start = sec_start + open_tag.len();
        if is_in_ranges(code_ranges, sec_start) {
            block_scan = inner_start;
            continue;
        }
        let Some((inner_end, sec_end)) =
            find_matching_block_end(text, inner_start, KIMI_SEC_OPEN, KIMI_SEC_CLOSE)
        else {
            break;
        };
        block_scan = sec_end;
        let inner = &text[inner_start..inner_end];
        let parsed = parse_kimi_calls_in_slice(
            inner,
            known_tools,
            KIMI_CALL_OPEN,
            KIMI_ARG_OPEN,
            KIMI_CALL_CLOSE,
            MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
        );
        if !parsed.is_empty() {
            calls.extend(parsed);
            removed_spans.push((sec_start, sec_end));
        }
    }

    // Fallback: standalone `<|tool_call_begin|>functions.foo:0<|tool_call_argument_begin|>{...}<|tool_call_end|>`
    if calls.is_empty() {
        let mut cursor = 0usize;
        while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some((rel_co, co_tag)) = find_first_any(&text[cursor..], KIMI_CALL_OPEN) else {
                break;
            };
            let call_start = cursor + rel_co;
            let body_start = call_start + co_tag.len();
            if is_in_ranges(code_ranges, call_start) {
                cursor = body_start;
                continue;
            }
            let Some((body_end, call_end)) =
                find_matching_block_end(text, body_start, KIMI_CALL_OPEN, KIMI_CALL_CLOSE)
            else {
                break;
            };
            cursor = call_end;

            let call_body = &text[body_start..body_end];
            if let Some(rec) = parse_single_kimi_call_body(call_body, known_tools, KIMI_ARG_OPEN) {
                calls.push(rec);
                removed_spans.push((call_start, call_end));
            }
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn parse_kimi_calls_in_slice(
    inner: &str,
    known_tools: &HashSet<String>,
    call_open: &[&str],
    arg_open: &[&str],
    call_close: &[&str],
    limit: usize,
) -> Vec<RecoveredInlineToolCall> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < inner.len() && out.len() < limit {
        let Some((rel_co, co_tag)) = find_first_any(&inner[cursor..], call_open) else {
            break;
        };
        let body_start = cursor + rel_co + co_tag.len();
        let Some((body_end, next_cursor)) = find_matching_block_end(inner, body_start, call_open, call_close) else {
            break;
        };
        let call_body = &inner[body_start..body_end];
        cursor = next_cursor;
        if let Some(rec) = parse_single_kimi_call_body(call_body, known_tools, arg_open) {
            out.push(rec);
        }
    }
    out
}

fn parse_single_kimi_call_body(
    call_body: &str,
    known_tools: &HashSet<String>,
    arg_open: &[&str],
) -> Option<RecoveredInlineToolCall> {
    let (raw_header, raw_args) = if let Some((arg_pos, arg_tag)) = find_first_any(call_body, arg_open) {
        (
            call_body[..arg_pos].trim(),
            strip_optional_json_code_fence(call_body[arg_pos + arg_tag.len()..].trim()),
        )
    } else {
        // Zero-argument Kimi call without `<|tool_call_argument_begin|>`
        (call_body.trim(), "")
    };
    let tool_name = resolve_kimi_tool_name(raw_header, known_tools)?;
    let args_obj = if raw_args.is_empty() {
        json!({})
    } else {
        match parse_lenient_json_value(raw_args) {
            Ok(v) if v.is_object() => v,
            Ok(Value::Null) => json!({}),
            _ => return None,
        }
    };
    Some(RecoveredInlineToolCall {
        name: tool_name,
        arguments_json: args_obj.to_string(),
    })
}

fn resolve_kimi_tool_name(raw_header: &str, known_tools: &HashSet<String>) -> Option<String> {
    let stripped = raw_header
        .strip_prefix("functions.")
        .or_else(|| raw_header.strip_prefix("function."))
        .unwrap_or(raw_header)
        .trim();
    if let Some(resolved) = resolve_tool_alias(stripped, known_tools) {
        return Some(resolved);
    }
    if let Some((before_colon, _idx)) = stripped.rsplit_once(':') {
        let candidate = before_colon.trim();
        if let Some(resolved) = resolve_tool_alias(candidate, known_tools) {
            return Some(resolved);
        }
    }
    None
}

// ============================================================================
// 3. DeepSeek V3.0 / V3.1 / R1 Special Tokens (`<｜tool▁calls▁begin｜>`)
// ============================================================================

fn try_extract_deepseek_v3_token_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const V3_OPEN: &[&str] = &["<｜tool▁calls▁begin｜>", "<｜tool_calls_begin｜>", "<|tool_calls_begin|>"];
    const V3_CLOSE: &[&str] = &["<｜tool▁calls▁end｜>", "<｜tool_calls_end｜>", "<|tool_calls_end|>"];
    const V3_CALL_OPEN: &[&str] = &["<｜tool▁call▁begin｜>", "<｜tool_call_begin｜>", "<|tool_call_begin|>"];
    const V3_CALL_CLOSE: &[&str] = &["<｜tool▁call▁end｜>", "<｜tool_call_end｜>", "<|tool_call_end|>"];
    const V3_SEP: &[&str] = &["<｜tool▁sep｜>", "<｜tool_sep｜>", "<|tool_sep|>"];

    let parse_single_v3_call = |call_body: &str| -> Option<RecoveredInlineToolCall> {
        // DeepSeek V3.1 format: `<｜tool▁call▁begin｜>TOOL_NAME<｜tool▁sep｜>{JSON}<｜tool▁call▁end｜>`
        // DeepSeek V3.0 format: `<｜tool▁call▁begin｜>function<｜tool▁sep｜>TOOL_NAME\n{JSON}<｜tool▁call▁end｜>`
        let (resolved_name, raw_json_region) =
            if let Some((sep_pos, sep_tag)) = find_first_any(call_body, V3_SEP) {
                let before_sep = call_body[..sep_pos].trim();
                let after_sep = call_body[sep_pos + sep_tag.len()..].trim();
                if let Some(resolved) = resolve_tool_alias(before_sep, known_tools) {
                    (resolved, after_sep)
                } else {
                    let first_line = after_sep.lines().next()?;
                    let resolved = resolve_tool_alias(first_line.trim(), known_tools)?;
                    (resolved, after_sep[first_line.len()..].trim())
                }
            } else {
                let trimmed = call_body.trim();
                let first_line = trimmed.lines().next()?;
                let resolved = resolve_tool_alias(first_line.trim(), known_tools)?;
                (resolved, trimmed[first_line.len()..].trim())
            };

        let json_str = strip_optional_json_code_fence(raw_json_region);
        let parsed_obj = if json_str.is_empty() {
            json!({})
        } else {
            match parse_lenient_json_value(json_str) {
                Ok(v) if v.is_object() => v,
                Ok(Value::Null) => json!({}),
                _ => return None,
            }
        };
        Some(RecoveredInlineToolCall {
            name: resolved_name,
            arguments_json: parsed_obj.to_string(),
        })
    };

    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut block_scan = 0usize;

    while block_scan < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some((rel_open, b_open)) = find_first_any(&text[block_scan..], V3_OPEN) else {
            break;
        };
        let b_start = block_scan + rel_open;
        let inner_start = b_start + b_open.len();
        if is_in_ranges(code_ranges, b_start) {
            block_scan = inner_start;
            continue;
        }
        let Some((inner_end, b_end)) = find_matching_block_end(text, inner_start, V3_OPEN, V3_CLOSE) else {
            break;
        };
        block_scan = b_end;
        let inner = &text[inner_start..inner_end];

        let mut block_had_call = false;
        let mut cursor = 0usize;
        while cursor < inner.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some((rel_co, co_tag)) = find_first_any(&inner[cursor..], V3_CALL_OPEN) else {
                break;
            };
            let call_body_start = cursor + rel_co + co_tag.len();
            let Some((call_body_end, next_cursor)) =
                find_matching_block_end(inner, call_body_start, V3_CALL_OPEN, V3_CALL_CLOSE)
            else {
                break;
            };
            let call_body = &inner[call_body_start..call_body_end];
            cursor = next_cursor;
            if let Some(call) = parse_single_v3_call(call_body) {
                calls.push(call);
                block_had_call = true;
            }
        }
        if block_had_call {
            removed_spans.push((b_start, b_end));
        }
    }

    // Fallback: standalone `<｜tool▁call▁begin｜>...<｜tool▁call▁end｜>` when gateway stripped the outer wrapper.
    if calls.is_empty() {
        let mut cursor = 0usize;
        while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some((rel_co, co_tag)) = find_first_any(&text[cursor..], V3_CALL_OPEN) else {
                break;
            };
            let call_start = cursor + rel_co;
            let call_body_start = call_start + co_tag.len();
            if is_in_ranges(code_ranges, call_start) {
                cursor = call_body_start;
                continue;
            }
            let Some((call_body_end, call_end)) =
                find_matching_block_end(text, call_body_start, V3_CALL_OPEN, V3_CALL_CLOSE)
            else {
                break;
            };
            cursor = call_end;
            if let Some(call) = parse_single_v3_call(&text[call_body_start..call_body_end]) {
                calls.push(call);
                removed_spans.push((call_start, call_end));
            }
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

// ============================================================================
// 4. MiniMax M1 / M2 / M2.5 / MiniMax 3 / MiniMax 4 (`<minimax:tool_call>` & `<tool_calls>`)
// ============================================================================

fn try_extract_minimax_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const MM_WRAPPERS: &[(&str, &str)] = &[
        ("<minimax:tool_call>", "</minimax:tool_call>"),
        ("<minimax:tool_calls>", "</minimax:tool_calls>"),
        ("<tool_calls>", "</tool_calls>"),
    ];

    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();

    for &(open_tag, close_tag) in MM_WRAPPERS {
        if !text.contains(open_tag) {
            continue;
        }
        let open_slice = [open_tag];
        let close_slice = [close_tag];
        let mut cursor = 0usize;
        while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some(rel_open) = text[cursor..].find(open_tag) else {
                break;
            };
            let b_start = cursor + rel_open;
            let body_start = b_start + open_tag.len();
            if is_in_ranges(code_ranges, b_start) {
                cursor = body_start;
                continue;
            }
            let Some((body_end, b_end)) =
                find_matching_block_end(text, body_start, &open_slice, &close_slice)
            else {
                break;
            };
            cursor = b_end;
            let inner = &text[body_start..body_end];
            let mut block_calls = parse_xml_invokes_in_slice(
                inner,
                known_tools,
                param_schemas,
                MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
            );
            if block_calls.is_empty() {
                // MiniMax M1 JSON / JSONL inside `<tool_calls>...</tool_calls>`
                block_calls = parse_json_tool_objects_or_lines(
                    inner,
                    known_tools,
                    MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
                );
            }
            if !block_calls.is_empty() {
                calls.extend(block_calls);
                removed_spans.push((b_start, b_end));
            }
        }
        // Stop on the first matching wrapper tier so nested `<tool_calls><minimax:tool_call>`
        // can never double-execute mutating calls (`OWP-H3`).
        if !calls.is_empty() {
            break;
        }
    }

    // Also support `<tool_call><invoke name="...">...</invoke></tool_call>` or standalone `<invoke name="...">`
    if calls.is_empty() && text.contains("<invoke ") {
        if text.contains("<tool_call>") {
            let open_slice = ["<tool_call>"];
            let close_slice = ["</tool_call>"];
            let mut cursor = 0usize;
            while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
                let Some(rel_open) = text[cursor..].find("<tool_call>") else {
                    break;
                };
                let b_start = cursor + rel_open;
                let body_start = b_start + "<tool_call>".len();
                if is_in_ranges(code_ranges, b_start) {
                    cursor = body_start;
                    continue;
                }
                let Some((body_end, b_end)) =
                    find_matching_block_end(text, body_start, &open_slice, &close_slice)
                else {
                    break;
                };
                cursor = b_end;
                let inner = &text[body_start..body_end];
                let block_calls = parse_xml_invokes_in_slice(
                    inner,
                    known_tools,
                    param_schemas,
                    MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
                );
                if !block_calls.is_empty() {
                    calls.extend(block_calls);
                    removed_spans.push((b_start, b_end));
                }
            }
        }
        if calls.is_empty() {
            let mut cursor = 0usize;
            while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
                let Some(rel_inv) = text[cursor..].find("<invoke ") else {
                    break;
                };
                let inv_start = cursor + rel_inv;
                let header_start = inv_start + "<invoke ".len();
                if is_in_ranges(code_ranges, inv_start) {
                    cursor = header_start;
                    continue;
                }
                let Some(rel_gt) = text[header_start..].find('>') else {
                    break;
                };
                let header = &text[header_start..header_start + rel_gt];
                let self_closing = header.trim_end().ends_with('/');
                let body_start = header_start + rel_gt + 1;
                if self_closing {
                    cursor = body_start;
                    let Some(name) = extract_xml_attr(header, "name") else {
                        continue;
                    };
                    if let Some(resolved_name) = resolve_tool_alias(name.trim(), known_tools) {
                        calls.push(RecoveredInlineToolCall {
                            name: resolved_name,
                            arguments_json: "{}".to_string(),
                        });
                        removed_spans.push((inv_start, body_start));
                    }
                    continue;
                }
                let Some((body_end, inv_end)) =
                    find_matching_block_end(text, body_start, &["<invoke "], &["</invoke>"])
                else {
                    break;
                };
                cursor = inv_end;
                let Some(name) = extract_xml_attr(header, "name") else {
                    continue;
                };
                let clean_name = name.trim();
                let Some(resolved_name) = resolve_tool_alias(clean_name, known_tools) else {
                    continue;
                };
                let args_map =
                    parse_standard_xml_parameters(&text[body_start..body_end], &resolved_name, param_schemas);
                calls.push(RecoveredInlineToolCall {
                    name: resolved_name,
                    arguments_json: Value::Object(args_map).to_string(),
                });
                removed_spans.push((inv_start, inv_end));
            }
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn parse_xml_invokes_in_slice(
    inner: &str,
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
    limit: usize,
) -> Vec<RecoveredInlineToolCall> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < inner.len() && out.len() < limit {
        let Some(rel_inv) = inner[cursor..].find("<invoke ") else {
            break;
        };
        let inv_start = cursor + rel_inv;
        let header_start = inv_start + "<invoke ".len();
        let Some(rel_gt) = inner[header_start..].find('>') else {
            break;
        };
        let header = &inner[header_start..header_start + rel_gt];
        let self_closing = header.trim_end().ends_with('/');
        let body_start = header_start + rel_gt + 1;
        if self_closing {
            cursor = body_start;
            let Some(name) = extract_xml_attr(header, "name") else {
                continue;
            };
            if let Some(resolved_name) = resolve_tool_alias(name.trim(), known_tools) {
                out.push(RecoveredInlineToolCall {
                    name: resolved_name,
                    arguments_json: "{}".to_string(),
                });
            }
            continue;
        }
        let Some((body_end, next_cursor)) =
            find_matching_block_end(inner, body_start, &["<invoke "], &["</invoke>"])
        else {
            break;
        };
        cursor = next_cursor;
        let Some(name) = extract_xml_attr(header, "name") else {
            continue;
        };
        let clean_name = name.trim();
        let Some(resolved_name) = resolve_tool_alias(clean_name, known_tools) else {
            continue;
        };
        let args_map =
            parse_standard_xml_parameters(&inner[body_start..body_end], &resolved_name, param_schemas);
        out.push(RecoveredInlineToolCall {
            name: resolved_name,
            arguments_json: Value::Object(args_map).to_string(),
        });
    }
    out
}

/// Parses `<parameter name="k">v</parameter>` AND `<parameter=k>v</parameter>` children with
/// depth-aware nested tag balancing so file edits containing `<parameter...>` never truncate.
fn parse_standard_xml_parameters(
    body: &str,
    tool_name: &str,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Map<String, Value> {
    const PARAM_OPENS: &[&str] = &["<parameter ", "<parameter="];
    const PARAM_CLOSES: &[&str] = &["</parameter>"];

    let mut map = Map::new();
    let mut cursor = 0usize;
    while cursor < body.len() {
        let Some((rel_p, p_open)) = find_first_any(&body[cursor..], PARAM_OPENS) else {
            break;
        };
        let p_start = cursor + rel_p;
        let header_start = p_start + p_open.len();
        let Some(rel_gt) = body[header_start..].find('>') else {
            break;
        };
        let header = &body[header_start..header_start + rel_gt];
        let val_start = header_start + rel_gt + 1;
        let Some((val_end, next_cursor)) =
            find_matching_block_end(body, val_start, PARAM_OPENS, PARAM_CLOSES)
        else {
            break;
        };
        cursor = next_cursor;

        let param_name = if p_open == "<parameter=" {
            header.trim().trim_matches('"').trim_matches('\'').to_string()
        } else {
            let Some(n) = extract_xml_attr(header, "name") else {
                continue;
            };
            n
        };
        if param_name.is_empty() {
            continue;
        }
        let force_str = if p_open == "<parameter " {
            extract_xml_attr(header, "string")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        } else {
            false
        };
        let schema_ty = lookup_param_schema_type(param_schemas, tool_name, &param_name);
        let val = coerce_xml_param_value(&body[val_start..val_end], schema_ty, force_str);
        map.insert(param_name, val);
    }
    map
}

// ============================================================================
// 5. Qwen3-Coder / Qwen3.5 / Qwen4 XML (`<tool_call><function=NAME>...</function></tool_call>`)
// ============================================================================

fn try_extract_qwen_xml_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    if !text.contains("<function=") {
        return None;
    }

    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();

    // Variant A: Wrapped inside `<tool_call>...</tool_call>` or `<seed:tool_call>...</seed:tool_call>`
    for &(open_tag, close_tag) in &[
        ("<tool_call>", "</tool_call>"),
        ("<seed:tool_call>", "</seed:tool_call>"),
    ] {
        if !text.contains(open_tag) {
            continue;
        }
        let open_slice = [open_tag];
        let close_slice = [close_tag];
        let mut cursor = 0usize;
        while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some(rel_open) = text[cursor..].find(open_tag) else {
                break;
            };
            let b_start = cursor + rel_open;
            let body_start = b_start + open_tag.len();
            if is_in_ranges(code_ranges, b_start) {
                cursor = body_start;
                continue;
            }
            let Some((body_end, b_end)) =
                find_matching_block_end(text, body_start, &open_slice, &close_slice)
            else {
                break;
            };
            cursor = b_end;
            let inner = &text[body_start..body_end];
            let block_calls = parse_qwen_functions_in_slice(
                inner,
                known_tools,
                param_schemas,
                MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
            );
            if !block_calls.is_empty() {
                calls.extend(block_calls);
                removed_spans.push((b_start, b_end));
            }
        }
    }

    // Variant B: Standalone `<function=NAME>...</function>` or self-closing `<function=NAME/>` without outer wrapper
    if calls.is_empty() {
        let mut cursor = 0usize;
        while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some(rel_fn) = text[cursor..].find("<function=") else {
                break;
            };
            let fn_start = cursor + rel_fn;
            let name_start = fn_start + "<function=".len();
            if is_in_ranges(code_ranges, fn_start) {
                cursor = name_start;
                continue;
            }
            let Some(rel_gt) = text[name_start..].find('>') else {
                break;
            };
            let header_raw = &text[name_start..name_start + rel_gt];
            let self_closing = header_raw.trim_end().ends_with('/');
            let raw_name = header_raw
                .trim()
                .trim_end_matches('/')
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            let body_start = name_start + rel_gt + 1;
            if self_closing {
                cursor = body_start;
                if let Some(resolved_name) = resolve_tool_alias(raw_name, known_tools) {
                    calls.push(RecoveredInlineToolCall {
                        name: resolved_name,
                        arguments_json: "{}".to_string(),
                    });
                    removed_spans.push((fn_start, body_start));
                }
                continue;
            }
            let Some((body_end, fn_end)) =
                find_matching_block_end(text, body_start, &["<function="], &["</function>"])
            else {
                break;
            };
            cursor = fn_end;
            let Some(resolved_name) = resolve_tool_alias(raw_name, known_tools) else {
                continue;
            };
            if let Some(args_json) =
                parse_qwen_function_body(&text[body_start..body_end], &resolved_name, param_schemas)
            {
                calls.push(RecoveredInlineToolCall {
                    name: resolved_name,
                    arguments_json: args_json,
                });
                removed_spans.push((fn_start, fn_end));
            }
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn parse_qwen_functions_in_slice(
    inner: &str,
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
    limit: usize,
) -> Vec<RecoveredInlineToolCall> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < inner.len() && out.len() < limit {
        let Some(rel_fn) = inner[cursor..].find("<function=") else {
            break;
        };
        let name_start = cursor + rel_fn + "<function=".len();
        let Some(rel_gt) = inner[name_start..].find('>') else {
            break;
        };
        let header_raw = &inner[name_start..name_start + rel_gt];
        let self_closing = header_raw.trim_end().ends_with('/');
        let raw_name = header_raw
            .trim()
            .trim_end_matches('/')
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        let body_start = name_start + rel_gt + 1;
        if self_closing {
            cursor = body_start;
            if let Some(resolved_name) = resolve_tool_alias(raw_name, known_tools) {
                out.push(RecoveredInlineToolCall {
                    name: resolved_name,
                    arguments_json: "{}".to_string(),
                });
            }
            continue;
        }
        let Some((body_end, next_cursor)) =
            find_matching_block_end(inner, body_start, &["<function="], &["</function>"])
        else {
            break;
        };
        cursor = next_cursor;
        let Some(resolved_name) = resolve_tool_alias(raw_name, known_tools) else {
            continue;
        };
        if let Some(args_json) =
            parse_qwen_function_body(&inner[body_start..body_end], &resolved_name, param_schemas)
        {
            out.push(RecoveredInlineToolCall {
                name: resolved_name,
                arguments_json: args_json,
            });
        }
    }
    out
}

fn parse_qwen_function_body(
    body: &str,
    tool_name: &str,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Option<String> {
    if body.contains("<parameter=") || body.contains("<parameter ") {
        let map = parse_standard_xml_parameters(body, tool_name, param_schemas);
        return Some(Value::Object(map).to_string());
    }
    let trimmed = strip_optional_json_code_fence(body.trim());
    if trimmed.is_empty() {
        return Some("{}".to_string());
    }
    match parse_lenient_json_value(trimmed) {
        Ok(v) if v.is_object() => Some(v.to_string()),
        Ok(Value::Null) => Some("{}".to_string()),
        _ => None,
    }
}

// ============================================================================
// 6. GLM-4.5 / 4.6 / 4.7 / GLM-5 (`<tool_call>func<arg_key>k</arg_key><arg_value>v</arg_value></tool_call>`)
// ============================================================================

fn try_extract_glm_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    if !text.contains("<tool_call>") {
        return None;
    }

    let open_slice = ["<tool_call>"];
    let close_slice = ["</tool_call>"];
    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;

    while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some(rel_open) = text[cursor..].find("<tool_call>") else {
            break;
        };
        let b_start = cursor + rel_open;
        let body_start = b_start + "<tool_call>".len();
        if is_in_ranges(code_ranges, b_start) {
            cursor = body_start;
            continue;
        }
        let Some((body_end, b_end)) =
            find_matching_block_end(text, body_start, &open_slice, &close_slice)
        else {
            break;
        };
        cursor = b_end;
        let inner = &text[body_start..body_end];

        if let Some(first_key_pos) = inner.find("<arg_key>") {
            let raw_tool_name = inner[..first_key_pos].trim();
            let Some(resolved_name) = resolve_tool_alias(raw_tool_name, known_tools) else {
                continue;
            };
            let args_map = parse_glm_arg_pairs(&inner[first_key_pos..], &resolved_name, param_schemas);
            calls.push(RecoveredInlineToolCall {
                name: resolved_name,
                arguments_json: Value::Object(args_map).to_string(),
            });
            removed_spans.push((b_start, b_end));
        } else {
            // Zero-argument GLM call: `<tool_call>git_status</tool_call>`
            let bare = inner.trim();
            if !bare.is_empty() && !bare.starts_with('{') && !bare.starts_with('<') {
                if let Some(resolved_name) = resolve_tool_alias(bare, known_tools) {
                    calls.push(RecoveredInlineToolCall {
                        name: resolved_name,
                        arguments_json: "{}".to_string(),
                    });
                    removed_spans.push((b_start, b_end));
                }
            }
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn parse_glm_arg_pairs(
    slice: &str,
    tool_name: &str,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Map<String, Value> {
    let mut map = Map::new();
    let mut cursor = 0usize;
    while cursor < slice.len() {
        let Some(rel_k) = slice[cursor..].find("<arg_key>") else {
            break;
        };
        let k_start = cursor + rel_k + "<arg_key>".len();
        let Some(rel_k_end) = slice[k_start..].find("</arg_key>") else {
            break;
        };
        let key = slice[k_start..k_start + rel_k_end].trim();
        let after_key = k_start + rel_k_end + "</arg_key>".len();

        let Some(rel_v) = slice[after_key..].find("<arg_value>") else {
            break;
        };
        // Ensure no skipped `<arg_key>` occurred between `</arg_key>` and `<arg_value>`
        if slice[after_key..after_key + rel_v].contains("<arg_key>") {
            cursor = after_key;
            continue;
        }
        let v_start = after_key + rel_v + "<arg_value>".len();
        let Some((v_end, next_cursor)) =
            find_matching_block_end(slice, v_start, &["<arg_value>"], &["</arg_value>"])
        else {
            break;
        };
        cursor = next_cursor;
        if key.is_empty() {
            continue;
        }
        let schema_ty = lookup_param_schema_type(param_schemas, tool_name, key);
        let val = coerce_xml_param_value(&slice[v_start..v_end], schema_ty, false);
        map.insert(key.to_string(), val);
    }
    map
}

// ============================================================================
// 7. Mistral / Codestral / Devstral (`[TOOL_CALLS]name[ARGS]{...}` & `[TOOL_CALLS] [{...}]`)
// ============================================================================

fn try_extract_mistral_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const MISTRAL_MARKER: &str = "[TOOL_CALLS]";
    if !text.contains(MISTRAL_MARKER) {
        return None;
    }

    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;

    while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some(rel) = text[cursor..].find(MISTRAL_MARKER) else {
            break;
        };
        let marker_pos = cursor + rel;
        let after_marker = marker_pos + MISTRAL_MARKER.len();
        if is_in_ranges(code_ranges, marker_pos) {
            cursor = after_marker;
            continue;
        }

        let rest = &text[after_marker..];
        let ws_len = rest.len() - rest.trim_start().len();
        let trimmed_rest = &rest[ws_len..];

        // Variant B: `[TOOL_CALLS] [{"name": "read_file", "arguments": {...}}]` or single object `[TOOL_CALLS] {"name": ...}`
        if (trimmed_rest.starts_with('[')
            && !trimmed_rest.starts_with("[ARGS]")
            && !trimmed_rest.starts_with("[CALL_ID]"))
            || trimmed_rest.starts_with('{')
        {
            let (open_c, close_c) = if trimmed_rest.starts_with('[') { ('[', ']') } else { ('{', '}') };
            if let Some(span_byte_len) = find_balanced_json_span(trimmed_rest, open_c, close_c) {
                let slice = &trimmed_rest[..span_byte_len];
                let end_pos = after_marker + ws_len + span_byte_len;
                let parsed_calls = parse_json_tool_objects_or_lines(
                    slice,
                    known_tools,
                    MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
                );
                if !parsed_calls.is_empty() {
                    calls.extend(parsed_calls);
                    removed_spans.push((marker_pos, end_pos));
                    cursor = end_pos;
                    continue;
                }
            }
        }

        // Variant A (Devstral / Tekken): `[TOOL_CALLS]name[ARGS]{...}`, `[TOOL_CALLS]name[CALL_ID]id[ARGS]{...}`,
        // or compact Tekken `[TOOL_CALLS]name{...}` without `[ARGS]`.
        let next_marker_bound = rest.find(MISTRAL_MARKER).unwrap_or(rest.len());
        let region = &rest[..next_marker_bound];
        if let Some(args_rel) = region.find("[ARGS]") {
            let raw_header = region[..args_rel].trim();
            let raw_tool_name = raw_header
                .split_once("[CALL_ID]")
                .map(|(n, _)| n.trim())
                .unwrap_or(raw_header);
            if let Some(resolved_name) = resolve_tool_alias(raw_tool_name, known_tools) {
                let after_args_pos = after_marker + args_rel + "[ARGS]".len();
                let args_rest = &text[after_args_pos..];
                let args_ws = args_rest.len() - args_rest.trim_start().len();
                let json_start_slice = &args_rest[args_ws..];
                if let Some(obj_len) = find_balanced_json_span(json_start_slice, '{', '}') {
                    let obj_str = &json_start_slice[..obj_len];
                    if let Ok(parsed_obj) = parse_lenient_json_value(obj_str) {
                        if parsed_obj.is_object() {
                            let end_pos = after_args_pos + args_ws + obj_len;
                            calls.push(RecoveredInlineToolCall {
                                name: resolved_name,
                                arguments_json: parsed_obj.to_string(),
                            });
                            removed_spans.push((marker_pos, end_pos));
                            cursor = end_pos;
                            continue;
                        }
                    }
                }
            }
        } else if let Some(brace_rel) = region.find('{') {
            let raw_header = region[..brace_rel].trim();
            let raw_tool_name = raw_header
                .split_once("[CALL_ID]")
                .map(|(n, _)| n.trim())
                .unwrap_or(raw_header);
            if !raw_tool_name.is_empty()
                && !raw_tool_name.contains('\n')
                && raw_tool_name.len() <= 128
            {
                if let Some(resolved_name) = resolve_tool_alias(raw_tool_name, known_tools) {
                    let json_start_slice = &text[after_marker + brace_rel..];
                    if let Some(obj_len) = find_balanced_json_span(json_start_slice, '{', '}') {
                        let obj_str = &json_start_slice[..obj_len];
                        if let Ok(parsed_obj) = parse_lenient_json_value(obj_str) {
                            if parsed_obj.is_object() {
                                let end_pos = after_marker + brace_rel + obj_len;
                                calls.push(RecoveredInlineToolCall {
                                    name: resolved_name,
                                    arguments_json: parsed_obj.to_string(),
                                });
                                removed_spans.push((marker_pos, end_pos));
                                cursor = end_pos;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        cursor = after_marker;
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn find_balanced_json_span(s: &str, open_ch: char, close_ch: char) -> Option<usize> {
    let mut chars = s.char_indices();
    let Some((0, first)) = chars.next() else {
        return None;
    };
    if first != open_ch {
        return None;
    }
    let mut depth = 1usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in chars {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
        } else if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(idx + ch.len_utf8());
            }
        }
    }
    None
}

// ============================================================================
// 8. Llama 3.1 / 3.3 / Llama 4 (`<|python_tag|>`)
// ============================================================================

fn try_extract_llama_python_tag_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const PY_TAG: &str = "<|python_tag|>";
    const END_TOKENS: &[&str] = &["<|eom_id|>", "<|eot_id|>"];

    if !text.contains(PY_TAG) {
        return None;
    }

    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;

    while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some(rel_pos) = text[cursor..].find(PY_TAG) else {
            break;
        };
        let tag_pos = cursor + rel_pos;
        let body_start = tag_pos + PY_TAG.len();
        if is_in_ranges(code_ranges, tag_pos) {
            cursor = body_start;
            continue;
        }

        let next_py_rel = text[body_start..].find(PY_TAG);
        let end_tok_match = find_first_any(&text[body_start..], END_TOKENS);
        let (body_end, span_end) = match (end_tok_match, next_py_rel) {
            (Some((end_rel, end_tok)), Some(py_rel)) if end_rel <= py_rel => {
                (body_start + end_rel, body_start + end_rel + end_tok.len())
            }
            (_, Some(py_rel)) => (body_start + py_rel, body_start + py_rel),
            (Some((end_rel, end_tok)), None) => {
                (body_start + end_rel, body_start + end_rel + end_tok.len())
            }
            (None, None) => (text.len(), text.len()),
        };

        let payload = text[body_start..body_end].trim();
        let rem_limit = MAX_RECOVERED_CALLS_PER_ROUND - calls.len();
        let mut block_calls = parse_json_tool_objects_or_lines(payload, known_tools, rem_limit);
        if block_calls.is_empty() {
            block_calls = parse_llama_pythonic_calls(payload, known_tools, param_schemas);
            block_calls.truncate(rem_limit);
        }
        if !block_calls.is_empty() {
            calls.extend(block_calls);
            removed_spans.push((tag_pos, span_end));
            cursor = span_end;
        } else {
            cursor = body_start;
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn parse_llama_pythonic_calls(
    payload: &str,
    known_tools: &HashSet<String>,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Vec<RecoveredInlineToolCall> {
    let trimmed = payload.trim();
    let inner = if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    if inner.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < inner.len() && out.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let rest = inner[cursor..].trim_start_matches(|c: char| c.is_whitespace() || c == ',' || c == ';');
        let skipped = inner.len() - cursor - rest.len();
        cursor += skipped;
        if cursor >= inner.len() {
            break;
        }
        let Some(open_paren_rel) = rest.find('(') else {
            break;
        };
        let fn_name = rest[..open_paren_rel].trim();
        if fn_name.is_empty()
            || !fn_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        {
            break;
        }
        let paren_slice = &rest[open_paren_rel..];
        let Some(paren_len) = find_balanced_pythonic_parens(paren_slice) else {
            break;
        };
        cursor += open_paren_rel + paren_len;
        let Some(resolved_name) = resolve_tool_alias(fn_name, known_tools) else {
            continue;
        };
        let args_inside = &paren_slice[1..paren_len - 1];
        if let Some(args_map) = parse_pythonic_kwargs(args_inside, &resolved_name, param_schemas) {
            out.push(RecoveredInlineToolCall {
                name: resolved_name,
                arguments_json: Value::Object(args_map).to_string(),
            });
        }
    }
    out
}

fn find_balanced_pythonic_parens(s: &str) -> Option<usize> {
    let mut chars = s.char_indices();
    let Some((0, '(')) = chars.next() else {
        return None;
    };
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in chars {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && ch == ')' {
                    return Some(idx + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_pythonic_kwargs(
    args_str: &str,
    tool_name: &str,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Option<Map<String, Value>> {
    let mut map = Map::new();
    let trimmed = args_str.trim();
    if trimmed.is_empty() {
        return Some(map);
    }

    // Split top-level `key=value` items by `,` outside quotes/brackets
    let mut items = Vec::new();
    let mut item_start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (idx, ch) in trimmed.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(&trimmed[item_start..idx]);
                item_start = idx + 1;
            }
            _ => {}
        }
    }
    items.push(&trimmed[item_start..]);

    for raw_item in items {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = item.split_once('=')?;
        let key = k_raw.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return None;
        }
        let val_trimmed = v_raw.trim();
        let val = parse_pythonic_value(
            val_trimmed,
            lookup_param_schema_type(param_schemas, tool_name, key),
        )?;
        map.insert(key.to_string(), val);
    }
    Some(map)
}

fn parse_pythonic_value(v: &str, schema_ty: Option<&str>) -> Option<Value> {
    if v == "True" || v == "true" {
        return Some(Value::Bool(true));
    }
    if v == "False" || v == "false" {
        return Some(Value::Bool(false));
    }
    if v == "None" || v == "null" {
        return Some(Value::Null);
    }
    if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
        if let Ok(Value::String(s)) = serde_json::from_str::<Value>(v) {
            return Some(Value::String(s));
        }
    }
    if v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2 {
        let inner = &v[1..v.len() - 1];
        return Some(Value::String(unescape_single_quoted_python_str(inner)));
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(v) {
        return Some(parsed);
    }
    // Support nested Python literal dicts/lists (`{'a': True, 'b': ['x', None]}`)
    if (v.starts_with('[') && v.ends_with(']')) || (v.starts_with('{') && v.ends_with('}')) {
        if let Some(converted) = convert_python_literal_to_json(v) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&converted)
                .or_else(|_| serde_json::from_str::<Value>(&strip_trailing_json_commas(&converted)))
            {
                return Some(parsed);
            }
        }
    }
    if schema_ty == Some("string") {
        return Some(Value::String(v.to_string()));
    }
    None
}

/// Converts Python-literal syntax (`'single'`, `True`, `False`, `None`) into valid JSON while
/// preserving string contents faithfully.
fn convert_python_literal_to_json(src: &str) -> Option<String> {
    let mut out = String::with_capacity(src.len() + 16);
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' {
            out.push('"');
            i += 1;
            let mut esc = false;
            while i < chars.len() {
                let c = chars[i];
                out.push(c);
                i += 1;
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    break;
                }
            }
        } else if ch == '\'' {
            i += 1;
            let mut raw_inner = String::new();
            let mut esc = false;
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                i += 1;
                if esc {
                    raw_inner.push('\\');
                    raw_inner.push(c);
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '\'' {
                    closed = true;
                    break;
                } else {
                    raw_inner.push(c);
                }
            }
            if !closed {
                return None;
            }
            let unescaped = unescape_single_quoted_python_str(&raw_inner);
            out.push_str(&serde_json::to_string(&unescaped).ok()?);
        } else if ch.is_ascii_alphabetic() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            match ident.as_str() {
                "True" => out.push_str("true"),
                "False" => out.push_str("false"),
                "None" => out.push_str("null"),
                _ => out.push_str(&ident),
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    Some(out)
}

fn unescape_single_quoted_python_str(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

// ============================================================================
// 9. Qwen2.5 / Qwen3 JSON / Hermes / Seed / MiMo (`<tool_call>{...}</tool_call>`)
// ============================================================================

fn try_extract_xml_json_tool_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const WRAPPERS: &[(&str, &str)] = &[
        ("<tool_call>", "</tool_call>"),
        ("<seed:tool_call>", "</seed:tool_call>"),
        ("<function_call>", "</function_call>"),
        ("<|tool_call|>", "<|tool_call_end|>"),
        ("<|tool_call|>", "</|tool_call|>"),
        ("[TOOL_CALL]", "[/TOOL_CALL]"),
    ];

    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();

    for &(open_tag, close_tag) in WRAPPERS {
        if !text.contains(open_tag) {
            continue;
        }
        let mut cursor = 0usize;
        while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
            let Some(rel_open) = text[cursor..].find(open_tag) else {
                break;
            };
            let open_pos = cursor + rel_open;
            if is_in_ranges(code_ranges, open_pos) {
                cursor = open_pos + open_tag.len();
                continue;
            }
            let body_start = open_pos + open_tag.len();
            let Some((body_end, close_end)) =
                find_matching_block_end(text, body_start, &[open_tag], &[close_tag])
            else {
                break;
            };
            cursor = close_end;

            let inner = strip_optional_json_code_fence(text[body_start..body_end].trim());
            let parsed_calls = parse_json_tool_objects_or_lines(
                inner,
                known_tools,
                MAX_RECOVERED_CALLS_PER_ROUND - calls.len(),
            );
            if !parsed_calls.is_empty() {
                calls.extend(parsed_calls);
                removed_spans.push((open_pos, close_end));
            }
        }
        if !calls.is_empty() {
            break;
        }
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

fn parse_json_tool_objects_or_lines(
    raw: &str,
    known_tools: &HashSet<String>,
    limit: usize,
) -> Vec<RecoveredInlineToolCall> {
    let trimmed = strip_optional_json_code_fence(raw.trim());
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();

    if let Ok(val) = parse_lenient_json_value(trimmed) {
        collect_tool_calls_from_json_value(&val, known_tools, &mut out, limit);
        if !out.is_empty() {
            return out;
        }
    }

    // Fallback: multiple whitespace-, newline-, comma-, or semicolon-separated JSON objects/arrays
    // scanned with string-quote awareness so `;` or `\n` inside JSON string values never splits mid-object (`OWP-M2`).
    let mut cursor = 0usize;
    while cursor < trimmed.len() && out.len() < limit {
        let rest = trimmed[cursor..].trim_start_matches(|c: char| c.is_whitespace() || c == ';' || c == ',');
        let skipped = trimmed.len() - cursor - rest.len();
        cursor += skipped;
        if cursor >= trimmed.len() {
            break;
        }
        let span_len = if rest.starts_with('{') {
            find_balanced_json_span(rest, '{', '}')
        } else if rest.starts_with('[') {
            find_balanced_json_span(rest, '[', ']')
        } else {
            None
        };
        if let Some(len) = span_len {
            let slice = &rest[..len];
            if let Ok(v) = parse_lenient_json_value(slice) {
                collect_tool_calls_from_json_value(&v, known_tools, &mut out, limit);
            }
            cursor += len;
        } else if let Some(next_nl) = rest.find('\n') {
            cursor += next_nl + 1;
        } else {
            break;
        }
    }
    out
}

fn collect_tool_calls_from_json_value(
    val: &Value,
    known_tools: &HashSet<String>,
    out: &mut Vec<RecoveredInlineToolCall>,
    limit: usize,
) {
    if out.len() >= limit {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                if out.len() >= limit {
                    break;
                }
                collect_tool_calls_from_json_value(item, known_tools, out, limit);
            }
        }
        Value::Object(_) => {
            // Support `{"name": "...", "arguments": {...}}` AND `{"function": {"name": "...", "arguments": ...}}`
            let target = val
                .get("function")
                .filter(|f| f.is_object())
                .unwrap_or(val);
            let Some(raw_name) = target
                .get("name")
                .or_else(|| target.get("tool"))
                .and_then(Value::as_str)
                .map(str::trim)
            else {
                return;
            };
            let Some(resolved_name) = resolve_tool_alias(raw_name, known_tools) else {
                return;
            };
            let args_val = match target
                .get("arguments")
                .or_else(|| target.get("parameters"))
                .or_else(|| target.get("input"))
            {
                Some(Value::Object(m)) => Value::Object(m.clone()),
                Some(Value::Null) | None => json!({}),
                Some(Value::String(s)) => {
                    let s_trim = s.trim();
                    if s_trim.is_empty() || s_trim.eq_ignore_ascii_case("null") {
                        json!({})
                    } else {
                        match parse_lenient_json_value(s_trim) {
                            Ok(v) if v.is_object() => v,
                            Ok(Value::Null) => json!({}),
                            _ => return,
                        }
                    }
                }
                _ => return,
            };
            out.push(RecoveredInlineToolCall {
                name: resolved_name,
                arguments_json: args_val.to_string(),
            });
        }
        _ => {}
    }
}

// ============================================================================
// 9. Gemma 4 Native (`<|call:default_api:tool_name{k:<|"|>v<|"|>}<call|>` / `|>`)
// ============================================================================

const GEMMA4_STR_DELIM: &str = "<|\"|>";

fn is_valid_gemma4_tool_header(header: &str) -> bool {
    let trimmed = header.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.contains('\n')
        && !trimmed.contains('\r')
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-'))
}

fn try_extract_gemma4_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const GEMMA4_OPENS: &[&str] = &["<|tool_call>call:", "<|call:"];
    find_first_any(text, GEMMA4_OPENS)?;
    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;

    while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some((rel_open, open_tok)) = find_first_any(&text[cursor..], GEMMA4_OPENS) else {
            break;
        };
        let call_start = cursor + rel_open;
        let name_start = call_start + open_tok.len();
        if is_in_ranges(code_ranges, call_start) {
            cursor = name_start;
            continue;
        }
        let Some(rel_brace) = text[name_start..].find('{') else {
            break;
        };
        let brace_pos = name_start + rel_brace;
        let raw_header = text[name_start..brace_pos].trim();
        if !is_valid_gemma4_tool_header(raw_header) {
            cursor = name_start;
            continue;
        }

        let Some((args_val, after_obj)) = parse_gemma4_object(text, brace_pos, 0) else {
            cursor = brace_pos + 1;
            continue;
        };
        let rest_after = &text[after_obj..];
        let trimmed_ws_len = rest_after.len() - rest_after.trim_start().len();
        let close_pos = after_obj + trimmed_ws_len;
        let Some(after_close) = text[close_pos..]
            .strip_prefix("<tool_call|>")
            .or_else(|| text[close_pos..].strip_prefix("<call|>"))
            .or_else(|| text[close_pos..].strip_prefix("|>"))
        else {
            cursor = after_obj;
            continue;
        };
        let call_end = text.len() - after_close.len();
        cursor = call_end;

        // Resolve full header first (preserves dotted MCP / namespaced tools) before splitting on `:` / `.`
        let resolved_name = resolve_tool_alias(raw_header, known_tools).or_else(|| {
            let after_colon = raw_header.rsplit(':').next().unwrap_or(raw_header).trim();
            resolve_tool_alias(after_colon, known_tools).or_else(|| {
                let tail = after_colon.rsplit('.').next().unwrap_or(after_colon).trim();
                resolve_tool_alias(tail, known_tools)
            })
        });
        let Some(resolved_name) = resolved_name else {
            continue;
        };
        calls.push(RecoveredInlineToolCall {
            name: resolved_name,
            arguments_json: args_val.to_string(),
        });
        removed_spans.push((call_start, call_end));
    }

    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

// ============================================================================
// 10. GPT-OSS Harmony (`<|channel|>commentary to=functions.NAME ...<|message|>{...}<|call|>`)
// ============================================================================

fn try_extract_harmony_calls(
    text: &str,
    code_ranges: &[(usize, usize)],
    known_tools: &HashSet<String>,
) -> Option<(String, Vec<RecoveredInlineToolCall>)> {
    const MARKER: &str = "<|channel|>commentary";
    if !text.contains(MARKER) {
        return None;
    }
    let mut calls = Vec::new();
    let mut removed_spans: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    while cursor < text.len() && calls.len() < MAX_RECOVERED_CALLS_PER_ROUND {
        let Some(rel_open) = text[cursor..].find(MARKER) else {
            break;
        };
        let mut call_start = cursor + rel_open;
        let after_marker = call_start + MARKER.len();
        if is_in_ranges(code_ranges, call_start) {
            cursor = after_marker;
            continue;
        }
        // Include an immediately preceding `<|start|>assistant` prefix in the splice span if present.
        if let Some(prefix_start) = text[..call_start].rfind("<|start|>assistant") {
            if text[prefix_start + "<|start|>assistant".len()..call_start].trim().is_empty() {
                call_start = prefix_start;
            }
        }
        let Some(rel_msg) = text[after_marker..].find("<|message|>") else {
            break;
        };
        let header = &text[after_marker..after_marker + rel_msg];
        let msg_start = after_marker + rel_msg + "<|message|>".len();
        let Some((rel_close, close_tag)) =
            find_first_harmony_close_outside_json_string(&text[msg_start..])
        else {
            break;
        };
        let msg_end = msg_start + rel_close;
        let call_end = msg_end + close_tag.len();
        cursor = call_end;

        let raw_target = header
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("to="))
            .map(|tok| tok.split("<|").next().unwrap_or(tok))
            .unwrap_or("")
            .trim();
        let Some(resolved_name) = resolve_tool_alias(raw_target, known_tools) else {
            continue;
        };
        let body = strip_optional_json_code_fence(text[msg_start..msg_end].trim());
        let parsed_obj = if body.is_empty() {
            json!({})
        } else {
            match parse_lenient_json_value(body) {
                Ok(v) if v.is_object() => v,
                Ok(Value::Null) => json!({}),
                _ => continue,
            }
        };
        calls.push(RecoveredInlineToolCall {
            name: resolved_name,
            arguments_json: parsed_obj.to_string(),
        });
        removed_spans.push((call_start, call_end));
    }
    if calls.is_empty() {
        return None;
    }
    removed_spans.sort_by_key(|s| s.0);
    Some((splice_out_spans(text, &removed_spans), calls))
}

/// Finds the first Harmony tool-call closing token (`<|call|>`, `<|end|>`, `<|return|>`)
/// outside of JSON string literals so payloads mentioning Harmony tokens are not truncated.
fn find_first_harmony_close_outside_json_string(s: &str) -> Option<(usize, &'static str)> {
    const TAGS: &[&str] = &["<|call|>", "<|end|>", "<|return|>"];
    let bytes = s.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'<' {
            let rest = &s[i..];
            for &tag in TAGS {
                if rest.starts_with(tag) {
                    return Some((i, tag));
                }
            }
        }
        i += 1;
    }
    None
}

/// Scrubs Harmony channel headers (`<|start|>assistant`, `<|channel|>final<|message|>`) and
/// leaked trailing EOS/turn control tokens (`<|im_end|>`, `<|eot_id|>`, `<end_of_turn>`, etc.)
/// emitted by local vLLM/Ollama/llama.cpp templates outside Markdown code fences.
pub fn strip_harmony_and_leaked_eos_tokens(text: &str) -> String {
    const HARMONY_LEADERS: &[&str] = &[
        "<|start|>assistant<|channel|>final<|message|>",
        "<|channel|>final<|message|>",
        "<|start|>assistant",
        "<|turn>model\r\n",
        "<|turn>model\n",
        "<|turn>model",
        "<|turn>assistant\r\n",
        "<|turn>assistant\n",
        "<|turn>assistant",
    ];
    const TRAILING_EOS_TOKENS: &[&str] = &[
        "<|im_end|>",
        "<|eot_id|>",
        "<|eom_id|>",
        "<end_of_turn>",
        "<turn|>",
        "<｜end▁of▁sentence｜>",
        "<|endoftext|>",
        "<|return|>",
        "<|end|>",
        "</s>",
    ];

    let mut working = text.to_string();
    // Strip Harmony channel headers outside code fences.
    for &leader in HARMONY_LEADERS {
        if !working.contains(leader) {
            continue;
        }
        let code_ranges = compute_code_ranges(&working);
        let mut spans = Vec::new();
        let mut scan = 0usize;
        while let Some(rel) = working[scan..].find(leader) {
            let abs = scan + rel;
            if !is_in_ranges(&code_ranges, abs) {
                spans.push((abs, abs + leader.len()));
            }
            scan = abs + leader.len();
        }
        if !spans.is_empty() {
            working = splice_out_spans_preserving_edges(&working, &spans);
        }
    }

    // Strip leaked trailing EOS / turn-end special tokens (only outside code fences).
    loop {
        let trimmed_end = working.trim_end();
        let code_ranges = compute_code_ranges(trimmed_end);
        let mut stripped_any = false;
        for &tok in TRAILING_EOS_TOKENS {
            if let Some(prefix) = trimmed_end.strip_suffix(tok) {
                let tok_start = prefix.len();
                if !is_in_ranges(&code_ranges, tok_start)
                    && !is_immediately_quoted(trimmed_end, tok_start, tok.len())
                {
                    working = prefix.trim_end().to_string();
                    stripped_any = true;
                    break;
                }
            }
        }
        if !stripped_any {
            break;
        }
    }
    working
}

/// Live stateful SSE tag filter for open-weight gateways (Ollama, vLLM, Custom) that stream
/// raw `<think>...</think>`, `<thought>...</thought>`, `<seed:think>`, `<|channel>thought`,
/// `<|channel|>analysis<|message|>`, or inline tool-call envelopes inside `delta.content`.
/// Routes reasoning live into `ReasoningDelta` (accurate thinking timer, zero raw markup flash!)
/// and suppresses inline tool markup from live `TextDelta` while `assistant_text` still captures
/// the full raw output for exact round-end normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveToolMode {
    Standard,
    /// Inside `<|call:...>` where `<|"|>` toggles Gemma 4 string literals so `|>` inside
    /// `<|"|>` never closes the tool block prematurely.
    GemmaCall { in_quote: bool },
    /// Inside `<invoke name=...>` where either self-closing `/>` (outside quotes in the opening tag)
    /// or `</invoke>` ends the block.
    InvokeTag { in_open_tag: bool, quote: Option<u8> },
}

pub struct InlineStreamTagFilter {
    pending: String,
    active_reasoning_close: Option<&'static [&'static str]>,
    /// Bounded suppression close tags while skipping an inline tool block (`Some(&[])` means
    /// suppress until end-of-turn for open-ended markers like `[TOOL_CALLS]`).
    active_tool_close: Option<&'static [&'static str]>,
    active_tool_mode: ActiveToolMode,
    emitted_live_reasoning: bool,
    live_emitted_reasoning: String,
    /// Active CommonMark fenced code block: `(fence_byte, open_len)` for ```` ``` ```` or `~~~`.
    active_fence: Option<(u8, usize)>,
    /// Active inline backtick code span exact tick count (`0` when not inside inline code).
    inline_code_ticks: usize,
    at_line_start: bool,
    /// Last non-whitespace/character emitted into visible text to detect quoted mentions (`"<tool_call>"`).
    last_visible_char: Option<char>,
}

impl Default for InlineStreamTagFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl InlineStreamTagFilter {
    pub fn new() -> Self {
        Self {
            pending: String::new(),
            active_reasoning_close: None,
            active_tool_close: None,
            active_tool_mode: ActiveToolMode::Standard,
            emitted_live_reasoning: false,
            live_emitted_reasoning: String::new(),
            active_fence: None,
            inline_code_ticks: 0,
            at_line_start: true,
            last_visible_char: None,
        }
    }

    pub fn emitted_live_reasoning(&self) -> bool {
        self.emitted_live_reasoning
    }

    pub fn live_emitted_reasoning(&self) -> &str {
        &self.live_emitted_reasoning
    }

    /// Scans `text` to advance CommonMark fenced code blocks (```` ``` ```` / `~~~` with `len >= 3`),
    /// exact-length inline backtick spans, and `at_line_start` state cleanly across SSE chunk boundaries.
    fn advance_fence_state(&mut self, text: &str) {
        if let Some(ch) = text.chars().next_back() {
            self.last_visible_char = Some(ch);
        }
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if self.at_line_start {
                let mut j = i;
                while j < bytes.len() && j - i < 3 && bytes[j] == b' ' {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'`' || bytes[j] == b'~') {
                    let fch = bytes[j];
                    let mut run = 0usize;
                    while j + run < bytes.len() && bytes[j + run] == fch {
                        run += 1;
                    }
                    if run >= 3 {
                        let line_end = bytes[j + run..]
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|r| j + run + r)
                            .unwrap_or(bytes.len());
                        let rest = &bytes[j + run..line_end];
                        if let Some((active_ch, open_len)) = self.active_fence {
                            if fch == active_ch
                                && run >= open_len
                                && rest.iter().all(|&b| b == b' ' || b == b'\t' || b == b'\r')
                            {
                                self.active_fence = None;
                                self.inline_code_ticks = 0;
                            }
                        } else if fch == b'~' || !rest.contains(&b'`') {
                            self.active_fence = Some((fch, run));
                            self.inline_code_ticks = 0;
                        } else {
                            // Line-start backticks with another backtick on the same line are an
                            // inline code span, NOT a CommonMark fenced code block.
                            self.inline_code_ticks = run;
                        }
                        self.at_line_start = false;
                        i = j + run;
                        continue;
                    }
                }
                if j < bytes.len() && bytes[j] != b'\n' && bytes[j] != b'\r' {
                    self.at_line_start = false;
                }
                i = j;
                if i >= bytes.len() {
                    break;
                }
            }
            if self.active_fence.is_none() && bytes[i] == b'`' {
                let mut run = 0usize;
                while i + run < bytes.len() && bytes[i + run] == b'`' {
                    run += 1;
                }
                if self.inline_code_ticks == 0 {
                    self.inline_code_ticks = run;
                } else if self.inline_code_ticks == run {
                    self.inline_code_ticks = 0;
                }
                i += run;
                continue;
            }
            if bytes[i] == b'\n' {
                self.at_line_start = true;
                self.inline_code_ticks = 0;
            }
            i += 1;
        }
    }

    /// Consumes a raw streaming text chunk and returns `(visible_text_delta, reasoning_delta)`.
    pub fn push(&mut self, chunk: &str) -> (String, String) {
        self.pending.push_str(chunk);
        let mut out_text = String::new();
        let mut out_reasoning = String::new();

        const LIVE_REASONING_PAIRS: &[(&str, &[&str])] = &[
            ("<think>", &["</think>"]),
            ("<THINK>", &["</THINK>"]),
            ("<|think|>", &["</|think|>", "<|/think|>"]),
            ("<thinking>", &["</thinking>"]),
            ("<|thinking|>", &["</|thinking|>", "<|/thinking|>"]),
            ("[THINK]", &["[/THINK]"]),
            ("<thought>", &["</thought>"]),
            ("<|thought|>", &["<|/thought|>"]),
            ("<|channel>thought\n", &["<channel|>"]),
            ("<|channel>thought\r\n", &["<channel|>"]),
            ("<|channel>thought", &["<channel|>"]),
            ("<|start|>assistant<|channel|>analysis<|message|>", &["<|end|>"]),
            ("<|channel|>analysis<|message|>", &["<|end|>"]),
            ("<seed:think>", &["</seed:think>"]),
            ("<reasoning>", &["</reasoning>"]),
            ("<｜begin▁of▁thought｜>", &["<｜end▁of▁thought｜>"]),
            ("<|begin_of_thought|>", &["<|end_of_thought|>"]),
        ];
        // Each inline tool opener is paired with its matching close tags so bounded blocks resume
        // live streaming cleanly once closed (preventing one-way permanent stream freezes!).
        const LIVE_TOOL_BLOCKS: &[(&str, &[&str])] = &[
            ("<tool_call>", &["</tool_call>"]),
            ("<tool_calls>", &["</tool_calls>"]),
            ("<seed:tool_call>", &["</seed:tool_call>"]),
            ("<function_call>", &["</function_call>"]),
            ("<minimax:tool_call>", &["</minimax:tool_call>"]),
            ("<minimax:tool_calls>", &["</minimax:tool_calls>"]),
            ("<｜DSML｜tool_calls>", &["</｜DSML｜tool_calls>"]),
            ("<|DSML|tool_calls>", &["</|DSML|tool_calls>"]),
            ("<||DSML||tool_calls>", &["</||DSML||tool_calls>"]),
            ("<｜DSML｜function_calls>", &["</｜DSML｜function_calls>"]),
            ("<|DSML|function_calls>", &["</|DSML|function_calls>"]),
            ("<||DSML||function_calls>", &["</||DSML||function_calls>"]),
            ("<｜DSML｜invoke ", &["</｜DSML｜invoke>"]),
            ("<|DSML|invoke ", &["</|DSML|invoke>"]),
            ("<||DSML||invoke ", &["</||DSML||invoke>"]),
            ("<|tool_calls_section_begin|>", &["<|tool_calls_section_end|>"]),
            ("<｜tool_calls_section_begin｜>", &["<｜tool_calls_section_end｜>"]),
            ("<｜tool▁calls▁section▁begin｜>", &["<｜tool▁calls▁section▁end｜>"]),
            ("<|tool_call_begin|>", &["<|tool_call_end|>"]),
            ("<｜tool_call_begin｜>", &["<｜tool_call_end｜>"]),
            ("<｜tool▁call▁begin｜>", &["<｜tool▁call▁end｜>"]),
            ("<｜tool▁calls▁begin｜>", &["<｜tool▁calls▁end｜>"]),
            ("<|tool_calls_begin|>", &["<|tool_calls_end|>"]),
            ("<|tool_call>call:", &["<tool_call|>"]),
            ("<|call:", &["<call|>", "|>"]),
            ("<|start|>assistant<|channel|>commentary", &["<|call|>", "<|end|>", "<|return|>"]),
            ("<|channel|>commentary", &["<|call|>", "<|end|>", "<|return|>"]),
            ("[TOOL_CALL]", &["[/TOOL_CALL]"]),
            ("<|tool_call|>", &["<|tool_call_end|>", "</|tool_call|>"]),
            ("<function=", &["</function>"]),
            ("<invoke name=", &["</invoke>"]),
            ("<|python_tag|>", &["<|eom_id|>", "<|eot_id|>"]),
            ("[TOOL_CALLS]", &[]),
        ];
        const LIVE_SUPPRESS_PREFIXES: &[&str] = &[
            "<tool_call>",
            "<tool_calls>",
            "<seed:tool_call>",
            "<function_call>",
            "<minimax:tool_call>",
            "<minimax:tool_calls>",
            "<｜DSML｜tool_calls>",
            "<|DSML|tool_calls>",
            "<||DSML||tool_calls>",
            "<｜DSML｜function_calls>",
            "<|DSML|function_calls>",
            "<||DSML||function_calls>",
            "<｜DSML｜invoke ",
            "<|DSML|invoke ",
            "<||DSML||invoke ",
            "<|tool_calls_section_begin|>",
            "<｜tool_calls_section_begin｜>",
            "<｜tool▁calls▁section▁begin｜>",
            "<|tool_call_begin|>",
            "<｜tool_call_begin｜>",
            "<｜tool▁call▁begin｜>",
            "<｜tool▁calls▁begin｜>",
            "<|tool_calls_begin|>",
            "<|tool_call>call:",
            "<|call:",
            "<|start|>assistant<|channel|>commentary",
            "<|channel|>commentary",
            "[TOOL_CALLS]",
            "[TOOL_CALL]",
            "<|tool_call|>",
            "<|python_tag|>",
            "<function=",
            "<invoke name=",
        ];

        loop {
            // Bounded suppression while inside an inline tool block: discard markup until its close tag,
            // then resume streaming cleanly so prose after a tool block (or false positive) is never lost!
            if let Some(close_tags) = self.active_tool_close {
                if close_tags.is_empty() {
                    self.pending.clear();
                    break;
                }
                match self.active_tool_mode {
                    ActiveToolMode::GemmaCall { mut in_quote } => {
                        let mut i = 0usize;
                        let mut closed_at: Option<usize> = None;
                        while i < self.pending.len() {
                            let rem = &self.pending[i..];
                            if rem.starts_with("<|\"|>") {
                                in_quote = !in_quote;
                                i += 5;
                                continue;
                            }
                            if !in_quote {
                                if rem.starts_with("<call|>") {
                                    closed_at = Some(i + 7);
                                    break;
                                }
                                if rem.starts_with("|>") {
                                    closed_at = Some(i + 2);
                                    break;
                                }
                            }
                            // Stop before any partial suffix that could complete `<|"|>`, `<call|>`, or `|>`.
                            let possible_tags: &[&str] = if in_quote {
                                &["<|\"|>"]
                            } else {
                                &["<|\"|>", "<call|>", "|>"]
                            };
                            if possible_tags.iter().any(|t| t.starts_with(rem)) {
                                break;
                            }
                            let step = rem.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                            i += step;
                        }
                        if let Some(end_pos) = closed_at {
                            let rest = self.pending[end_pos..]
                                .trim_start_matches(['\r', '\n'])
                                .to_string();
                            self.pending = rest;
                            self.active_tool_close = None;
                            self.active_tool_mode = ActiveToolMode::Standard;
                            self.at_line_start = true;
                            continue;
                        }
                        if i > 0 {
                            self.pending.drain(..i);
                        }
                        self.active_tool_mode = ActiveToolMode::GemmaCall { in_quote };
                        break;
                    }
                    ActiveToolMode::InvokeTag {
                        mut in_open_tag,
                        mut quote,
                    } if in_open_tag => {
                        let bytes = self.pending.as_bytes();
                        let mut i = 0usize;
                        let mut self_closed_at: Option<usize> = None;
                        let mut open_tag_ended_at: Option<usize> = None;
                        let mut hold_slash = false;
                        while i < bytes.len() {
                            let b = bytes[i];
                            if let Some(q) = quote {
                                if b == q {
                                    quote = None;
                                }
                            } else if b == b'"' || b == b'\'' {
                                quote = Some(b);
                            } else if b == b'/' {
                                if i + 1 == bytes.len() {
                                    hold_slash = true;
                                    break;
                                }
                                if bytes[i + 1] == b'>' {
                                    self_closed_at = Some(i + 2);
                                    break;
                                }
                            } else if b == b'>' {
                                in_open_tag = false;
                                open_tag_ended_at = Some(i + 1);
                                break;
                            }
                            i += 1;
                        }
                        if let Some(end_pos) = self_closed_at {
                            let rest = self.pending[end_pos..]
                                .trim_start_matches(['\r', '\n'])
                                .to_string();
                            self.pending = rest;
                            self.active_tool_close = None;
                            self.active_tool_mode = ActiveToolMode::Standard;
                            self.at_line_start = true;
                            continue;
                        }
                        if let Some(end_pos) = open_tag_ended_at {
                            self.pending.drain(..end_pos);
                            self.active_tool_mode = ActiveToolMode::InvokeTag {
                                in_open_tag: false,
                                quote: None,
                            };
                            continue;
                        }
                        if hold_slash {
                            if i > 0 {
                                self.pending.drain(..i);
                            }
                        } else {
                            self.pending.clear();
                        }
                        self.active_tool_mode = ActiveToolMode::InvokeTag { in_open_tag, quote };
                        break;
                    }
                    _ => {
                        if let Some((pos, close_tag)) = find_first_any(&self.pending, close_tags) {
                            let rest = self.pending[pos + close_tag.len()..]
                                .trim_start_matches(['\r', '\n'])
                                .to_string();
                            self.pending = rest;
                            self.active_tool_close = None;
                            self.active_tool_mode = ActiveToolMode::Standard;
                            self.at_line_start = true;
                            continue;
                        }
                        let hold = trailing_partial_prefix_len(&self.pending, close_tags);
                        let drop_end = self.pending.len().saturating_sub(hold);
                        if drop_end > 0 {
                            self.pending.drain(..drop_end);
                        }
                        break;
                    }
                }
            }

            if let Some(close_tags) = self.active_reasoning_close {
                let close_match = find_first_any(&self.pending, close_tags);
                // Only treat a tool-call marker inside reasoning as an unclosed-`<think>` break when
                // it starts a fresh line (ignoring inline prose mentions like "emit `<tool_call>`").
                let mut earliest_tool_in_reason: Option<(usize, &'static str, &'static [&'static str])> = None;
                for &(m, closes) in LIVE_TOOL_BLOCKS {
                    let mut search_from = 0usize;
                    while let Some(rel) = self.pending[search_from..].find(m) {
                        let pos = search_from + rel;
                        let line_start = self.pending[..pos]
                            .rfind('\n')
                            .map(|nl| nl + 1)
                            .unwrap_or(0);
                        let only_ws_before = self.pending[line_start..pos]
                            .bytes()
                            .all(|b| b == b' ' || b == b'\t' || b == b'\r');
                        if only_ws_before && (line_start > 0 || self.at_line_start) {
                            if earliest_tool_in_reason.is_none_or(|(best, _, _)| pos < best) {
                                earliest_tool_in_reason = Some((pos, m, closes));
                            }
                            break;
                        }
                        search_from = pos + m.len();
                    }
                }
                let c_pos = close_match.map(|(p, _)| p).unwrap_or(usize::MAX);
                let t_pos = earliest_tool_in_reason.map(|(p, _, _)| p).unwrap_or(usize::MAX);
                // If an open-weight model omits `</think>` before a line-start `<tool_call>`, close reasoning and
                // enter bounded tool suppression so raw tool XML never leaks into the Thinking UI!
                if t_pos < c_pos && t_pos < usize::MAX {
                    let (_, m_tag, closes) = earliest_tool_in_reason.unwrap();
                    if t_pos > 0 {
                        let seg = &self.pending[..t_pos];
                        out_reasoning.push_str(seg);
                        self.live_emitted_reasoning.push_str(seg);
                        self.emitted_live_reasoning = true;
                    }
                    self.pending.drain(..t_pos + m_tag.len());
                    self.active_reasoning_close = None;
                    self.active_tool_close = Some(closes);
                    self.active_tool_mode = if m_tag == "<|call:" {
                        ActiveToolMode::GemmaCall { in_quote: false }
                    } else if m_tag == "<invoke name=" {
                        ActiveToolMode::InvokeTag {
                            in_open_tag: true,
                            quote: None,
                        }
                    } else {
                        ActiveToolMode::Standard
                    };
                    continue;
                }
                if let Some((pos, close_tag)) = close_match {
                    if pos > 0 {
                        let seg = &self.pending[..pos];
                        out_reasoning.push_str(seg);
                        self.live_emitted_reasoning.push_str(seg);
                        self.emitted_live_reasoning = true;
                    }
                    let rest = self.pending[pos + close_tag.len()..]
                        .trim_start_matches(['\r', '\n'])
                        .to_string();
                    self.pending = rest;
                    self.active_reasoning_close = None;
                    self.at_line_start = true;
                    continue;
                }
                // Keep trailing bytes that could start any `close_tag` OR a tool-call prefix.
                let mut hold = trailing_partial_prefix_len(&self.pending, close_tags);
                hold = hold.max(trailing_partial_prefix_len(&self.pending, LIVE_SUPPRESS_PREFIXES));
                let emit_end = self.pending.len().saturating_sub(hold);
                if emit_end > 0 {
                    let seg = &self.pending[..emit_end];
                    self.at_line_start = seg.ends_with('\n');
                    out_reasoning.push_str(seg);
                    self.live_emitted_reasoning.push_str(seg);
                    self.emitted_live_reasoning = true;
                    self.pending.drain(..emit_end);
                }
                break;
            }

            // Inside a Markdown fenced code block (```` ``` ```` or `~~~`): emit text literally until
            // the matching closing fence, holding only a potential partial line-start fence marker.
            if let Some((fence_ch, open_len)) = self.active_fence {
                if let Some(nl_pos) = self.pending.find('\n') {
                    let line_end = nl_pos + 1;
                    let seg = self.pending[..line_end].to_string();
                    self.pending.drain(..line_end);
                    self.advance_fence_state(&seg);
                    out_text.push_str(&seg);
                    continue;
                }
                if self.at_line_start {
                    let trimmed = self.pending.trim_start_matches(' ');
                    let leading_spaces = self.pending.len() - trimmed.len();
                    if leading_spaces <= 3
                        && !trimmed.is_empty()
                        && trimmed.bytes().all(|b| b == fence_ch)
                        && trimmed.len() < open_len
                    {
                        break;
                    }
                    if leading_spaces <= 3
                        && trimmed.len() >= open_len
                        && trimmed.bytes().take(open_len).all(|b| b == fence_ch)
                    {
                        // Wait for newline if only fence chars/spaces so far so we know if closing fence is valid.
                        let rest_after_fence = trimmed.trim_start_matches(fence_ch as char);
                        if rest_after_fence.bytes().all(|b| b == b' ' || b == b'\t' || b == b'\r') {
                            break;
                        }
                    }
                }
                let seg = std::mem::take(&mut self.pending);
                self.advance_fence_state(&seg);
                out_text.push_str(&seg);
                break;
            }

            // Inside a Markdown inline backtick span (exact tick count): emit verbatim until closing ticks or newline.
            if self.inline_code_ticks > 0 {
                let target_ticks = self.inline_code_ticks;
                let bytes = self.pending.as_bytes();
                let mut i = 0usize;
                let mut close_end: Option<usize> = None;
                let mut hold_partial = false;
                while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        close_end = Some(i + 1);
                        break;
                    }
                    if bytes[i] == b'`' {
                        let start = i;
                        while i < bytes.len() && bytes[i] == b'`' {
                            i += 1;
                        }
                        let run = i - start;
                        if i == bytes.len() && run <= target_ticks {
                            // Could still receive more backticks in the next chunk!
                            hold_partial = true;
                            if start > 0 {
                                let seg = self.pending[..start].to_string();
                                self.pending.drain(..start);
                                self.advance_fence_state(&seg);
                                out_text.push_str(&seg);
                            }
                            break;
                        }
                        if run == target_ticks {
                            close_end = Some(i);
                            break;
                        }
                        continue;
                    }
                    i += 1;
                }
                if hold_partial {
                    break;
                }
                let end_pos = close_end.unwrap_or(self.pending.len());
                if end_pos > 0 {
                    let seg = self.pending[..end_pos].to_string();
                    self.pending.drain(..end_pos);
                    self.advance_fence_state(&seg);
                    out_text.push_str(&seg);
                    if self.inline_code_ticks == 0 {
                        continue;
                    }
                }
                break;
            }

            // Check if a Markdown code fence (```` ``` ```` / `~~~`) OR inline backtick span opens BEFORE any tag!
            // `FenceMatch::OpenLine(line_start, end_after_nl)` drains an entire valid opening fence line so
            // `advance_fence_state` inspects the full info string; `FenceMatch::Inline(pos, ticks)` marks
            // an inline backtick span (including line-start ```` ```foo` ```` which CommonMark forbids as a fence);
            // `FenceMatch::NeedMoreLine(line_start)` pauses until `\n` or `` ` `` arrives on the candidate fence line.
            enum FenceCandidate {
                OpenLine(usize, usize),
                Inline(usize, usize),
                NeedMoreLine(usize),
            }
            let mut hold_trailing_ticks_or_tildes = false;
            let earliest_fence: Option<FenceCandidate> = {
                let bytes = self.pending.as_bytes();
                let mut found = None;
                let mut i = 0usize;
                let mut line_start = self.at_line_start;
                while i < bytes.len() {
                    if line_start {
                        let line_begin = i;
                        let mut j = i;
                        while j < bytes.len() && j - i < 3 && bytes[j] == b' ' {
                            j += 1;
                        }
                        if j < bytes.len() && (bytes[j] == b'`' || bytes[j] == b'~') {
                            let fch = bytes[j];
                            let mut run = 0usize;
                            while j + run < bytes.len() && bytes[j + run] == fch {
                                run += 1;
                            }
                            if j + run == bytes.len() {
                                // Hold trailing fence characters at EOF of chunk so 3+ char fence isn't split!
                                hold_trailing_ticks_or_tildes = true;
                                break;
                            }
                            if run >= 3 {
                                if fch == b'~' {
                                    found = Some(FenceCandidate::OpenLine(j, j + run));
                                    break;
                                }
                                // Backtick fence: CommonMark forbids any `` ` `` anywhere in the info string!
                                let after_ticks = &bytes[j + run..];
                                if let Some(nl_rel) = after_ticks.iter().position(|&b| b == b'\n') {
                                    let info = &after_ticks[..nl_rel];
                                    if info.contains(&b'`') {
                                        found = Some(FenceCandidate::Inline(j, run));
                                    } else {
                                        found = Some(FenceCandidate::OpenLine(
                                            j,
                                            j + run + nl_rel + 1,
                                        ));
                                    }
                                    break;
                                } else if after_ticks.contains(&b'`') {
                                    found = Some(FenceCandidate::Inline(j, run));
                                    break;
                                } else if after_ticks.len() >= 256 {
                                    found = Some(FenceCandidate::OpenLine(j, j + run));
                                    break;
                                } else {
                                    found = Some(FenceCandidate::NeedMoreLine(line_begin));
                                    break;
                                }
                            }
                        }
                        if j < bytes.len() && bytes[j] != b'\n' && bytes[j] != b'\r' {
                            line_start = false;
                        }
                        i = j;
                        if i >= bytes.len() {
                            break;
                        }
                    }
                    if bytes[i] == b'`' {
                        let start = i;
                        while i < bytes.len() && bytes[i] == b'`' {
                            i += 1;
                        }
                        if i == bytes.len() {
                            hold_trailing_ticks_or_tildes = true;
                            break;
                        }
                        found = Some(FenceCandidate::Inline(start, i - start));
                        break;
                    }
                    if bytes[i] == b'\n' {
                        line_start = true;
                    }
                    i += 1;
                }
                found
            };

            let mut earliest_leader: Option<(usize, &'static str)> = None;
            for leader in [
                "<|start|>assistant<|channel|>final<|message|>",
                "<|channel|>final<|message|>",
                "<|turn>model\r\n",
                "<|turn>model\n",
                "<|turn>model",
                "<|turn>assistant\r\n",
                "<|turn>assistant\n",
                "<|turn>assistant",
            ] {
                if let Some(pos) = self.pending.find(leader) {
                    if earliest_leader.is_none_or(|(best, _)| pos < best) {
                        earliest_leader = Some((pos, leader));
                    }
                }
            }
            let is_quoted_at = |buf: &str, pos: usize, len: usize, prev_vis: Option<char>| -> bool {
                let before = if pos > 0 {
                    buf[..pos].chars().next_back()
                } else {
                    prev_vis
                };
                let after = buf[pos + len..].chars().next();
                matches!((before, after), (Some('"'), Some('"')) | (Some('\''), Some('\'')))
            };
            let mut earliest_reason: Option<(usize, &'static str, &'static [&'static str])> = None;
            for &(o, c) in LIVE_REASONING_PAIRS {
                let mut scan = 0usize;
                while let Some(rel) = self.pending[scan..].find(o) {
                    let pos = scan + rel;
                    if !is_quoted_at(&self.pending, pos, o.len(), self.last_visible_char) {
                        if earliest_reason.is_none_or(|(best, _, _)| pos < best) {
                            earliest_reason = Some((pos, o, c));
                        }
                        break;
                    }
                    scan = pos + o.len();
                }
            }
            let mut earliest_tool: Option<(usize, &'static str, &'static [&'static str])> = None;
            for &(m, closes) in LIVE_TOOL_BLOCKS {
                let mut scan = 0usize;
                while let Some(rel) = self.pending[scan..].find(m) {
                    let pos = scan + rel;
                    if !is_quoted_at(&self.pending, pos, m.len(), self.last_visible_char) {
                        if earliest_tool.is_none_or(|(best, _, _)| pos < best) {
                            earliest_tool = Some((pos, m, closes));
                        }
                        break;
                    }
                    scan = pos + m.len();
                }
            }

            let f_pos = match earliest_fence {
                Some(FenceCandidate::OpenLine(p, _))
                | Some(FenceCandidate::Inline(p, _))
                | Some(FenceCandidate::NeedMoreLine(p)) => p,
                None => usize::MAX,
            };
            let l_pos = earliest_leader.map(|(p, _)| p).unwrap_or(usize::MAX);
            let r_pos = earliest_reason.map(|(p, _, _)| p).unwrap_or(usize::MAX);
            let t_pos = earliest_tool.map(|(p, _, _)| p).unwrap_or(usize::MAX);

            if f_pos < usize::MAX && f_pos <= l_pos && f_pos <= r_pos && f_pos <= t_pos {
                match earliest_fence.unwrap() {
                    FenceCandidate::OpenLine(_, end) => {
                        let seg = self.pending[..end].to_string();
                        self.pending.drain(..end);
                        self.advance_fence_state(&seg);
                        out_text.push_str(&seg);
                        continue;
                    }
                    FenceCandidate::Inline(pos, ticks) => {
                        if pos > 0 {
                            let prefix = self.pending[..pos].to_string();
                            self.pending.drain(..pos);
                            self.advance_fence_state(&prefix);
                            out_text.push_str(&prefix);
                        }
                        let tick_seg = self.pending[..ticks].to_string();
                        self.pending.drain(..ticks);
                        self.at_line_start = false;
                        self.inline_code_ticks = ticks;
                        self.last_visible_char = Some('`');
                        out_text.push_str(&tick_seg);
                        continue;
                    }
                    FenceCandidate::NeedMoreLine(line_begin) => {
                        if line_begin > 0 {
                            let seg = self.pending[..line_begin].to_string();
                            self.pending.drain(..line_begin);
                            self.advance_fence_state(&seg);
                            out_text.push_str(&seg);
                        }
                        break;
                    }
                }
            }
            if l_pos < usize::MAX && l_pos <= r_pos && l_pos <= t_pos {
                let (pos, leader) = earliest_leader.unwrap();
                if pos > 0 {
                    let seg = self.pending[..pos].to_string();
                    self.advance_fence_state(&seg);
                    out_text.push_str(&seg);
                }
                self.pending.drain(..pos + leader.len());
                continue;
            }
            if r_pos < usize::MAX && r_pos <= t_pos {
                let (pos, o_tag, c_tags) = earliest_reason.unwrap();
                // Wait 1 byte if preceded by quote and right at end of buffer so `"<think>"` can be detected!
                let prev_ch = if pos > 0 {
                    self.pending[..pos].chars().next_back()
                } else {
                    self.last_visible_char
                };
                if matches!(prev_ch, Some('"') | Some('\'')) && pos + o_tag.len() == self.pending.len() {
                    if pos > 0 {
                        let seg = self.pending[..pos].to_string();
                        self.advance_fence_state(&seg);
                        out_text.push_str(&seg);
                        self.pending.drain(..pos);
                    }
                    break;
                }
                if pos > 0 {
                    let seg = self.pending[..pos].to_string();
                    self.advance_fence_state(&seg);
                    out_text.push_str(&seg);
                }
                self.pending.drain(..pos + o_tag.len());
                self.active_reasoning_close = Some(c_tags);
                continue;
            }
            if t_pos < usize::MAX {
                let (pos, m_tag, closes) = earliest_tool.unwrap();
                let prev_ch = if pos > 0 {
                    self.pending[..pos].chars().next_back()
                } else {
                    self.last_visible_char
                };
                if matches!(prev_ch, Some('"') | Some('\'')) && pos + m_tag.len() == self.pending.len() {
                    if pos > 0 {
                        let seg = self.pending[..pos].to_string();
                        self.advance_fence_state(&seg);
                        out_text.push_str(&seg);
                        self.pending.drain(..pos);
                    }
                    break;
                }
                if pos > 0 {
                    let seg = self.pending[..pos].to_string();
                    self.advance_fence_state(&seg);
                    out_text.push_str(&seg);
                }
                self.pending.drain(..pos + m_tag.len());
                self.active_tool_close = Some(closes);
                self.active_tool_mode = if m_tag == "<|call:" {
                    ActiveToolMode::GemmaCall { in_quote: false }
                } else if m_tag == "<invoke name=" {
                    ActiveToolMode::InvokeTag {
                        in_open_tag: true,
                        quote: None,
                    }
                } else {
                    ActiveToolMode::Standard
                };
                continue;
            }
            {
                let mut hold = trailing_partial_prefix_len(
                    &self.pending,
                    &[
                        "```",
                        "~~~",
                        "<think>",
                        "<THINK>",
                        "<|think|>",
                        "<thinking>",
                        "<|thinking|>",
                        "[THINK]",
                        "<thought>",
                        "<|thought|>",
                        "<|channel>thought",
                        "<|channel|>analysis<|message|>",
                        "<|channel|>final<|message|>",
                        "<|channel|>commentary",
                        "<|start|>assistant",
                        "<|start|>assistant<|channel|>final<|message|>",
                        "<|start|>assistant<|channel|>analysis<|message|>",
                        "<|start|>assistant<|channel|>commentary",
                        "<|turn>model",
                        "<|turn>assistant",
                        "<seed:think>",
                        "<seed:tool_call>",
                        "<reasoning>",
                        "<｜begin▁of▁thought｜>",
                        "<|begin_of_thought|>",
                        "<tool_call>",
                        "<tool_calls>",
                        "<function_call>",
                        "<minimax:tool_call>",
                        "<minimax:tool_calls>",
                        "<｜DSML｜tool_calls>",
                        "<|DSML|tool_calls>",
                        "<||DSML||tool_calls>",
                        "<｜DSML｜function_calls>",
                        "<|DSML|function_calls>",
                        "<||DSML||function_calls>",
                        "<｜DSML｜invoke ",
                        "<|DSML|invoke ",
                        "<||DSML||invoke ",
                        "<|tool_calls_section_begin|>",
                        "<｜tool_calls_section_begin｜>",
                        "<｜tool▁calls▁section▁begin｜>",
                        "<|tool_call_begin|>",
                        "<｜tool_call_begin｜>",
                        "<｜tool▁call▁begin｜>",
                        "<｜tool▁calls▁begin｜>",
                        "<|tool_calls_begin|>",
                        "<|tool_call>call:",
                        "<|call:",
                        "[TOOL_CALLS]",
                        "[TOOL_CALL]",
                        "<|tool_call|>",
                        "<|python_tag|>",
                        "<function=",
                        "<invoke name=",
                    ],
                );
                if hold_trailing_ticks_or_tildes {
                    let tail_run = self
                        .pending
                        .bytes()
                        .rev()
                        .take_while(|&b| b == b'`' || b == b'~')
                        .count();
                    hold = hold.max(tail_run);
                }
                if hold > self.pending.len() {
                    hold = self.pending.len();
                }
                let emit_end = self.pending.len().saturating_sub(hold);
                if emit_end > 0 {
                    let seg = self.pending[..emit_end].to_string();
                    self.advance_fence_state(&seg);
                    out_text.push_str(&seg);
                    self.pending.drain(..emit_end);
                }
                break;
            }
        }
        (out_text, out_reasoning)
    }

    /// Flushes any buffered trailing bytes at end-of-stream.
    pub fn finish(&mut self) -> (String, String) {
        if self.active_tool_close.is_some() || self.pending.is_empty() {
            self.pending.clear();
            return (String::new(), String::new());
        }
        let rem = std::mem::take(&mut self.pending);
        if self.active_reasoning_close.is_some() {
            self.live_emitted_reasoning.push_str(&rem);
            self.emitted_live_reasoning = true;
            (String::new(), rem)
        } else {
            self.advance_fence_state(&rem);
            (rem, String::new())
        }
    }
}

fn trailing_partial_prefix_len(buf: &str, markers: &[&str]) -> usize {
    let mut best = 0usize;
    let buf_bytes = buf.as_bytes();
    for &marker in markers {
        let m_bytes = marker.as_bytes();
        let max_len = buf_bytes.len().min(m_bytes.len().saturating_sub(1));
        for k in (best + 1..=max_len).rev() {
            if buf_bytes[buf_bytes.len() - k..] == m_bytes[..k] {
                // Ensure cut index lies on a UTF-8 char boundary
                if buf.is_char_boundary(buf.len() - k) {
                    best = k;
                    break;
                }
            }
        }
    }
    best
}

fn skip_ws_idx(s: &str, mut i: usize) -> usize {
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

fn parse_gemma4_string(s: &str, start: usize) -> Option<(String, usize)> {
    if s[start..].starts_with(GEMMA4_STR_DELIM) {
        let body_start = start + GEMMA4_STR_DELIM.len();
        let rel_end = s[body_start..].find(GEMMA4_STR_DELIM)?;
        let val = s[body_start..body_start + rel_end].to_string();
        return Some((val, body_start + rel_end + GEMMA4_STR_DELIM.len()));
    }
    if s[start..].starts_with('"') {
        let mut i = start + 1;
        let mut escaped = false;
        while i < s.len() {
            let ch = s[i..].chars().next()?;
            i += ch.len_utf8();
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                let raw = &s[start..i];
                let decoded = serde_json::from_str::<String>(raw).ok()?;
                return Some((decoded, i));
            }
        }
    }
    None
}

fn parse_gemma4_object(s: &str, start: usize, depth: usize) -> Option<(Value, usize)> {
    if depth > 16 {
        return None;
    }
    let mut i = skip_ws_idx(s, start);
    if !s[i..].starts_with('{') {
        return None;
    }
    i += 1;
    let mut map = Map::new();
    loop {
        i = skip_ws_idx(s, i);
        if i >= s.len() {
            return None;
        }
        if s[i..].starts_with('}') {
            return Some((Value::Object(map), i + 1));
        }
        let key = if s[i..].starts_with('"') || s[i..].starts_with(GEMMA4_STR_DELIM) {
            let (k, next_i) = parse_gemma4_string(s, i)?;
            i = next_i;
            k
        } else {
            let k_start = i;
            while i < s.len() {
                let ch = s[i..].chars().next()?;
                if ch == ':' || ch.is_whitespace() {
                    break;
                }
                i += ch.len_utf8();
            }
            let raw_k = s[k_start..i].trim();
            if raw_k.is_empty() {
                return None;
            }
            raw_k.to_string()
        };
        i = skip_ws_idx(s, i);
        if !s[i..].starts_with(':') {
            return None;
        }
        i += 1;
        let (val, next_i) = parse_gemma4_value(s, i, depth + 1)?;
        map.insert(key, val);
        i = skip_ws_idx(s, next_i);
        if s[i..].starts_with(',') {
            i += 1;
        } else if s[i..].starts_with('}') {
            return Some((Value::Object(map), i + 1));
        } else {
            return None;
        }
    }
}

fn parse_gemma4_value(s: &str, start: usize, depth: usize) -> Option<(Value, usize)> {
    if depth > 16 {
        return None;
    }
    let i = skip_ws_idx(s, start);
    if i >= s.len() {
        return None;
    }
    if s[i..].starts_with(GEMMA4_STR_DELIM) || s[i..].starts_with('"') {
        let (txt, next_i) = parse_gemma4_string(s, i)?;
        return Some((Value::String(txt), next_i));
    }
    if s[i..].starts_with('{') {
        return parse_gemma4_object(s, i, depth + 1);
    }
    if s[i..].starts_with('[') {
        let mut cur = i + 1;
        let mut arr = Vec::new();
        loop {
            cur = skip_ws_idx(s, cur);
            if cur >= s.len() {
                return None;
            }
            if s[cur..].starts_with(']') {
                return Some((Value::Array(arr), cur + 1));
            }
            let (item, next_cur) = parse_gemma4_value(s, cur, depth + 1)?;
            arr.push(item);
            cur = skip_ws_idx(s, next_cur);
            if s[cur..].starts_with(',') {
                cur += 1;
            } else if s[cur..].starts_with(']') {
                return Some((Value::Array(arr), cur + 1));
            } else {
                return None;
            }
        }
    }
    let prim_start = i;
    let mut cur = i;
    while cur < s.len() {
        let ch = s[cur..].chars().next()?;
        if ch == ',' || ch == '}' || ch == ']' || ch.is_whitespace() {
            break;
        }
        cur += ch.len_utf8();
    }
    let token = s[prim_start..cur].trim();
    if token.is_empty() {
        return None;
    }
    let val = match token {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        "null" => Value::Null,
        _ => {
            if let Ok(n) = token.parse::<i64>() {
                json!(n)
            } else if let Ok(f) = token.parse::<f64>() {
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or_else(|| Value::String(token.to_string()))
            } else {
                Value::String(token.to_string())
            }
        }
    };
    Some((val, cur))
}

fn strip_optional_json_code_fence(raw: &str) -> &str {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("```json").or_else(|| t.strip_prefix("```")) {
        if let Some(stripped) = rest.trim().strip_suffix("```") {
            return stripped.trim();
        }
    }
    t
}

/// Escapes literal unescaped control characters (`\n`, `\r`, `\t`) inside double-quoted JSON strings
/// emitted by open-weight models writing multiline code inside JSON tool arguments.
fn escape_unescaped_control_chars_in_json_strings(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut in_str = false;
    let mut escaped = false;
    for ch in input.chars() {
        if in_str {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                out.push(ch);
                escaped = true;
            } else if ch == '"' {
                out.push(ch);
                in_str = false;
            } else if ch == '\n' {
                out.push_str("\\n");
            } else if ch == '\r' {
                out.push_str("\\r");
            } else if ch == '\t' {
                out.push_str("\\t");
            } else {
                out.push(ch);
            }
        } else {
            if ch == '"' {
                in_str = true;
            }
            out.push(ch);
        }
    }
    out
}

/// Lenient JSON parser for open-weight tool arguments: handles strict JSON, trailing commas,
/// unescaped literal newlines/tabs inside JSON string literals, and Python-literal dicts (`'k': True`).
fn parse_lenient_json_value(s: &str) -> Result<Value, serde_json::Error> {
    match serde_json::from_str::<Value>(s) {
        Ok(v) => Ok(v),
        Err(first_err) => {
            let no_trailing = strip_trailing_json_commas(s);
            if no_trailing != s {
                if let Ok(v) = serde_json::from_str::<Value>(&no_trailing) {
                    return Ok(v);
                }
            }
            let escaped_ctrl = escape_unescaped_control_chars_in_json_strings(&no_trailing);
            if escaped_ctrl != no_trailing {
                if let Ok(v) = serde_json::from_str::<Value>(&escaped_ctrl) {
                    return Ok(v);
                }
            }
            if let Some(py_json) = convert_python_literal_to_json(s) {
                let py_clean = escape_unescaped_control_chars_in_json_strings(&strip_trailing_json_commas(&py_json));
                if let Ok(v) = serde_json::from_str::<Value>(&py_clean) {
                    return Ok(v);
                }
            }
            Err(first_err)
        }
    }
}

/// Removes trailing commas before `}` or `]` outside quoted JSON strings.
fn strip_trailing_json_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += ch_len;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += ch_len;
            continue;
        }
        if ch == ',' {
            let mut look = i + ch_len;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < bytes.len() && (bytes[look] == b'}' || bytes[look] == b']') {
                // Skip trailing comma
                i += ch_len;
                continue;
            }
        }
        out.push(ch);
        i += ch_len;
    }
    out
}

fn coerce_object_fields_with_schema(
    map: &mut Map<String, Value>,
    tool_name: &str,
    param_schemas: Option<&ToolParamSchemaMap>,
) {
    let Some(schema_map) = param_schemas.and_then(|all| all.get(tool_name)) else {
        return;
    };
    for (k, val) in map.iter_mut() {
        let Some(expected_ty) = schema_map.get(k) else {
            continue;
        };
        let replacement: Option<Value> = match (expected_ty.as_str(), &*val) {
            ("integer", Value::String(s)) => {
                let t = s.trim();
                if let Ok(n) = t.parse::<i64>() {
                    Some(json!(n))
                } else if let Ok(f) = t.parse::<f64>() {
                    if f.is_finite() && f.fract() == 0.0 && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) {
                        Some(json!(f as i64))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            ("integer", Value::Number(num)) if !num.is_i64() && !num.is_u64() => {
                num.as_f64().and_then(|f| {
                    if f.is_finite() && f.fract() == 0.0 && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) {
                        Some(json!(f as i64))
                    } else {
                        None
                    }
                })
            }
            ("number", Value::String(s)) => s
                .trim()
                .parse::<f64>()
                .ok()
                .and_then(serde_json::Number::from_f64)
                .map(Value::Number),
            ("boolean", Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" => Some(Value::Bool(true)),
                "false" => Some(Value::Bool(false)),
                _ => None,
            },
            ("array", Value::String(s)) => {
                let t = strip_optional_json_code_fence(s.trim());
                if t.starts_with('[') {
                    serde_json::from_str::<Value>(t)
                        .or_else(|_| serde_json::from_str::<Value>(&strip_trailing_json_commas(t)))
                        .ok()
                        .filter(|v| v.is_array())
                } else {
                    None
                }
            }
            ("object", Value::String(s)) => {
                let t = strip_optional_json_code_fence(s.trim());
                if t.starts_with('{') {
                    serde_json::from_str::<Value>(t)
                        .or_else(|_| serde_json::from_str::<Value>(&strip_trailing_json_commas(t)))
                        .ok()
                        .filter(|v| v.is_object())
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(new_val) = replacement {
            *val = new_val;
        }
    }
}

/// Normalizes common open-weight / Claude / Codex RL-prior argument key aliases onto canonical
/// `abliterated.tools` parameter names (only when the canonical key is absent — never clobbers).
fn normalize_tool_args_aliases(tool_name: &str, map: &mut serde_json::Map<String, Value>) {
    fn copy_alias(map: &mut serde_json::Map<String, Value>, canonical: &str, aliases: &[&str]) {
        if map.contains_key(canonical) {
            return;
        }
        for &alias in aliases {
            if let Some(v) = map.get(alias).cloned() {
                if !v.is_null() {
                    map.insert(canonical.to_string(), v);
                    return;
                }
            }
        }
    }

    match tool_name {
        "fs_read_file" => {
            copy_alias(map, "path", &["file_path", "filepath", "file", "target_file", "filename"]);
            copy_alias(map, "start_line", &["offset", "from_line", "line_start", "start"]);
            copy_alias(map, "end_line", &["to_line", "line_end", "end"]);
            if !map.contains_key("end_line") {
                if let Some(limit) = map.get("limit").and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                }) {
                    let start = map
                        .get("start_line")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                        })
                        .unwrap_or(1)
                        .max(1);
                    if limit > 0 {
                        map.insert("start_line".to_string(), json!(start));
                        map.insert("end_line".to_string(), json!(start.saturating_add(limit).saturating_sub(1)));
                    }
                }
            }
        }
        "fs_write_file" => {
            copy_alias(map, "path", &["file_path", "filepath", "file", "target_file", "filename"]);
            copy_alias(map, "content", &["text", "contents", "body", "data"]);
        }
        "fs_edit_patch" => {
            copy_alias(map, "path", &["file_path", "filepath", "file", "target_file", "filename"]);
            copy_alias(map, "target", &["old_string", "old_str", "old_text", "search", "find", "before"]);
            copy_alias(map, "replacement", &["new_string", "new_str", "new_text", "replace", "after"]);
        }
        "fs_edit_lines" => {
            copy_alias(map, "path", &["file_path", "filepath", "file", "target_file", "filename"]);
            copy_alias(map, "start_line", &["from_line", "line_start", "start", "line"]);
            copy_alias(map, "end_line", &["to_line", "line_end", "end"]);
            copy_alias(map, "replacement", &["new_string", "new_str", "new_text", "content", "text", "replace"]);
        }
        "fs_multi_edit" => {
            copy_alias(map, "path", &["file_path", "filepath", "file", "target_file", "filename"]);
            if let Some(Value::Array(edits)) = map.get_mut("edits") {
                for item in edits.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        copy_alias(obj, "target", &["old_string", "old_str", "old_text", "search", "find", "before"]);
                        copy_alias(obj, "replacement", &["new_string", "new_str", "new_text", "replace", "after"]);
                    }
                }
            }
        }
        "fs_list_dir" | "fs_stat" | "fs_create_dir" | "fs_delete_file" | "audit_surface_radar"
        | "web3_security_scan" => {
            copy_alias(map, "path", &["file_path", "filepath", "dir", "directory", "folder", "target_path"]);
        }
        "fs_move_file" => {
            copy_alias(map, "from", &["source", "src", "old_path", "from_path"]);
            copy_alias(map, "to", &["destination", "dst", "dest", "new_path", "to_path"]);
        }
        "pty_exec" | "sandbox_exec" | "bg_process_start" => {
            copy_alias(map, "command", &["cmd", "shell_command", "script"]);
            copy_alias(map, "timeout_secs", &["timeout", "timeout_seconds"]);
            copy_alias(map, "cwd", &["workdir", "working_dir", "working_directory", "dir"]);
        }
        "search_workspace" => {
            copy_alias(map, "pattern", &["query", "regex", "text", "search"]);
            copy_alias(map, "path", &["dir", "directory", "folder", "subpath"]);
        }
        "find_files" => {
            copy_alias(map, "pattern", &["glob", "query", "name", "file_pattern"]);
            copy_alias(map, "path", &["dir", "directory", "folder"]);
        }
        "workspace_symbols" => {
            copy_alias(map, "query", &["symbol", "name", "pattern"]);
        }
        "find_references" => {
            copy_alias(map, "symbol", &["query", "name", "identifier"]);
        }
        "git_diff" | "git_log" => {
            copy_alias(map, "path", &["file", "file_path", "filepath"]);
        }
        "git_show" => {
            copy_alias(map, "hash", &["commit", "sha", "rev", "ref"]);
            copy_alias(map, "path", &["file", "file_path", "filepath"]);
        }
        "agent_todo_plan" => {
            copy_alias(map, "items", &["todos", "plan", "tasks", "steps"]);
            if let Some(Value::Array(items)) = map.get_mut("items") {
                for item in items.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        copy_alias(obj, "title", &["content", "task", "step", "text", "description", "label"]);
                    }
                }
            }
        }
        "agent_memory" => {
            copy_alias(map, "content", &["text", "message", "body", "value", "note"]);
        }
        "agent_blackboard" => {
            copy_alias(map, "content", &["text", "message", "body", "value", "note"]);
            copy_alias(
                map,
                "target_thread_id",
                &["to_thread_id", "recipient", "peer_id", "stream_id"],
            );
        }
        "headless_browser" => {
            copy_alias(map, "timeout_secs", &["timeout", "timeout_seconds"]);
        }
        "web3_rpc_call" => {
            copy_alias(map, "rpc_url", &["url", "endpoint", "rpc", "node_url"]);
            copy_alias(map, "method", &["rpc_method", "action"]);
            copy_alias(map, "timeout_secs", &["timeout", "timeout_seconds"]);
        }
        "web3_crypto_toolkit" => {
            copy_alias(map, "operation", &["op", "action", "mode", "tool"]);
            copy_alias(map, "input", &["signature", "hex", "data", "address", "payload", "value"]);
        }
        "web3_invariant_scaffold" => {
            copy_alias(map, "framework", &["tool", "harness", "engine"]);
            copy_alias(map, "contract_name", &["contract", "target", "name", "protocol"]);
        }
        "spawn_subagent_task" => {
            copy_alias(map, "objective", &["prompt", "task", "instruction", "goal"]);
        }
        _ => {}
    }
}

fn allows_null_zero_args(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "git_status"
            | "git_branches"
            | "git_log"
            | "git_diff"
            | "bg_process_list"
            | "scope_list_rules"
            | "workspace_sbom"
            | "web3_detect_stack"
            | "web3_security_scan"
            | "run_sast_scan"
            | "audit_surface_radar"
            | "fs_list_dir"
            | "proxy_query_traffic"
            | "read_terminal_output"
            | "intent_dag_query"
            | "engagement_query_findings"
            | "engagement_list_checkpoints"
    )
}

pub fn repair_and_coerce_tool_args_object(
    tool_name: &str,
    raw_arguments: &str,
    param_schemas: Option<&ToolParamSchemaMap>,
) -> Result<Value, String> {
    let trimmed = strip_optional_json_code_fence(raw_arguments.trim());
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    if trimmed.eq_ignore_ascii_case("null") {
        if allows_null_zero_args(tool_name) {
            return Ok(json!({}));
        }
        return Err(format!(
            "Invalid JSON arguments for {tool_name}: expected a JSON object"
        ));
    }

    let parse_obj_candidate = |s: &str| -> Result<Value, serde_json::Error> {
        match parse_lenient_json_value(s) {
            Ok(Value::Null) => Ok(Value::Null),
            Ok(Value::String(inner)) => {
                let inner_t = strip_optional_json_code_fence(inner.trim());
                if inner_t.is_empty() {
                    Ok(json!({}))
                } else if inner_t.eq_ignore_ascii_case("null") {
                    Ok(Value::Null)
                } else if inner_t.starts_with('{') {
                    parse_lenient_json_value(inner_t)
                } else {
                    Ok(Value::String(inner))
                }
            }
            Ok(v) => Ok(v),
            Err(first_err) => {
                if let Some(open_pos) = s.find('{') {
                    if let Some(span_len) = find_balanced_json_span(&s[open_pos..], '{', '}') {
                        let slice = &s[open_pos..open_pos + span_len];
                        if let Ok(v) = parse_lenient_json_value(slice) {
                            return Ok(v);
                        }
                    }
                }
                Err(first_err)
            }
        }
    };

    match parse_obj_candidate(trimmed) {
        Ok(Value::Object(mut map)) => {
            normalize_tool_args_aliases(tool_name, &mut map);
            coerce_object_fields_with_schema(&mut map, tool_name, param_schemas);
            Ok(Value::Object(map))
        }
        Ok(Value::Null) if allows_null_zero_args(tool_name) => Ok(json!({})),
        Ok(_) => Err(format!(
            "Invalid JSON arguments for {tool_name}: expected a JSON object"
        )),
        Err(parse_err) => Err(format!("Invalid JSON arguments for {tool_name}: {parse_err}")),
    }
}

fn splice_out_spans(text: &str, spans: &[(usize, usize)]) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut prev = 0usize;
    for &(s, e) in spans {
        if s >= prev {
            cleaned.push_str(&text[prev..s]);
            prev = e;
        }
    }
    cleaned.push_str(&text[prev..]);
    cleaned.trim().to_string()
}

fn splice_out_spans_preserving_edges(text: &str, spans: &[(usize, usize)]) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut prev = 0usize;
    for &(s, e) in spans {
        if s >= prev {
            cleaned.push_str(&text[prev..s]);
            prev = e;
        }
    }
    cleaned.push_str(&text[prev..]);
    cleaned.trim_matches(['\r', '\n']).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_tool_defs() -> Vec<Value> {
        vec![
            json!({
                "type": "function",
                "function": {
                    "name": "read_file",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "start_line": { "type": "integer" },
                            "end_line": { "type": "integer" }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "write_file",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "content": { "type": "string" }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "agent_todo_plan",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "items": { "type": "array" },
                            "notes": { "type": "string" }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "pty_exec",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": { "type": "string" },
                            "timeout_ms": { "type": "integer" }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "git_status",
                    "parameters": { "type": "object", "properties": {} }
                }
            }),
        ]
    }

    fn demo_known_tools() -> HashSet<String> {
        ["read_file", "write_file", "agent_todo_plan", "pty_exec", "git_status"]
            .into_iter()
            .map(String::from)
            .collect()
    }

    #[test]
    fn recovers_canonical_and_ascii_dsml_and_strips_leading_think() {
        let known = demo_known_tools();
        let raw = "<think>Let me inspect Cargo.toml and plan steps.</think>\nI will read Cargo.toml now.\n<｜DSML｜tool_calls>\n  <｜DSML｜invoke name=\"read_file\">\n    <｜DSML｜parameter name=\"path\" string=\"true\">Cargo.toml</｜DSML｜parameter>\n    <｜DSML｜parameter name=\"start_line\" string=\"false\">1</｜DSML｜parameter>\n  </｜DSML｜invoke>\n</｜DSML｜tool_calls>";

        let res = normalize_open_weight_output(raw, false, &known);
        assert_eq!(res.parser_used, Some("dsml"));
        assert_eq!(
            res.extracted_reasoning.as_deref(),
            Some("Let me inspect Cargo.toml and plan steps.")
        );
        assert_eq!(res.cleaned_text, "I will read Cargo.toml now.");
        assert_eq!(res.recovered_calls.len(), 1);
        assert_eq!(res.recovered_calls[0].name, "read_file");
        let parsed: Value = serde_json::from_str(&res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(parsed["path"], json!("Cargo.toml"));
        assert_eq!(parsed["start_line"], json!(1));

        // Degraded ASCII double-pipe variant (`<||DSML||...>`)
        let ascii_raw = "<||DSML||tool_calls><||DSML||invoke name=\"pty_exec\"><||DSML||parameter name=\"command\" string=\"true\">cargo test</||DSML||parameter></||DSML||invoke></||DSML||tool_calls>";
        let ascii_res = normalize_open_weight_output(ascii_raw, true, &known);
        assert_eq!(ascii_res.parser_used, Some("dsml"));
        assert!(ascii_res.cleaned_text.is_empty());
        assert_eq!(ascii_res.recovered_calls.len(), 1);
        assert_eq!(ascii_res.recovered_calls[0].name, "pty_exec");
    }

    #[test]
    fn handles_nested_dsml_inside_string_parameter_without_truncation() {
        let known = demo_known_tools();
        let inner_code = "fn example() { let s = \"<｜DSML｜parameter name=\\\"x\\\" string=\\\"true\\\">inner</｜DSML｜parameter>\"; }";
        let raw = format!(
            "<｜DSML｜tool_calls><｜DSML｜invoke name=\"write_file\"><｜DSML｜parameter name=\"path\" string=\"true\">src/demo.rs</｜DSML｜parameter><｜DSML｜parameter name=\"content\" string=\"true\">{inner_code}</｜DSML｜parameter></｜DSML｜invoke></｜DSML｜tool_calls>"
        );
        let res = normalize_open_weight_output(&raw, true, &known);
        assert_eq!(res.recovered_calls.len(), 1);
        let args: Value = serde_json::from_str(&res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(args["path"], json!("src/demo.rs"));
        assert_eq!(args["content"], json!(inner_code));
    }

    #[test]
    fn recovers_deepseek_v3_0_and_v3_1_tokens_and_ignores_fenced_examples() {
        let known = demo_known_tools();
        // V3.0 format (`function<｜tool▁sep｜>read_file\n{...}`)
        let v3_raw = "Checking workspace:\n<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>function<｜tool▁sep｜>read_file\n```json\n{\"path\":\"README.md\"}\n```<｜tool▁call▁end｜><｜tool▁calls▁end｜>";
        let v3_res = normalize_open_weight_output(v3_raw, true, &known);
        assert_eq!(v3_res.parser_used, Some("deepseek-v3"));
        assert_eq!(v3_res.cleaned_text, "Checking workspace:");
        assert_eq!(v3_res.recovered_calls.len(), 1);
        assert_eq!(v3_res.recovered_calls[0].name, "read_file");

        // V3.1 format (`read_file<｜tool▁sep｜>{...}`)
        let v31_raw = "<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>pty_exec<｜tool▁sep｜>{\"command\":\"cargo check\"}<｜tool▁call▁end｜><｜tool▁calls▁end｜>";
        let v31_res = normalize_open_weight_output(v31_raw, true, &known);
        assert_eq!(v31_res.parser_used, Some("deepseek-v3"));
        assert_eq!(v31_res.recovered_calls.len(), 1);
        assert_eq!(v31_res.recovered_calls[0].name, "pty_exec");

        // Unknown tool name or fenced code example must NEVER trigger phantom tool execution
        let fenced_or_unknown = "```xml\n<tool_call>{\"name\": \"read_file\", \"arguments\": {\"path\": \"a\"}}</tool_call>\n```\n<tool_call>{\"name\": \"not_a_real_tool\", \"arguments\": {}}</tool_call>";
        let safe_res = normalize_open_weight_output(fenced_or_unknown, true, &known);
        assert!(safe_res.recovered_calls.is_empty());

        // Real DSML call emitted AFTER a fenced DSML example must still be recovered cleanly
        let fenced_then_real = "Example:\n```xml\n<｜DSML｜tool_calls><｜DSML｜invoke name=\"read_file\"></｜DSML｜invoke></｜DSML｜tool_calls>\n```\nNow executing:\n<｜DSML｜tool_calls><｜DSML｜invoke name=\"read_file\"><｜DSML｜parameter name=\"path\" string=\"true\">src/main.rs</｜DSML｜parameter></｜DSML｜invoke></｜DSML｜tool_calls>";
        let after_fence = normalize_open_weight_output(fenced_then_real, true, &known);
        assert_eq!(after_fence.recovered_calls.len(), 1);
        assert!(after_fence.cleaned_text.contains("Example:"));
        assert!(after_fence.cleaned_text.contains("Now executing:"));
    }

    #[test]
    fn recovers_qwen3_qwen4_xml_with_schema_exact_types_and_indentation() {
        let known = demo_known_tools();
        let schemas = build_tool_param_schema_map(&demo_tool_defs());

        // Qwen3-Coder / Qwen4 multiline XML: preserves leading 4-space code indentation
        // AND keeps `"42"` as a string when schema says `"type": "string"`, while coercing `start_line` to integer!
        let qwen_raw = "<think>\nNeed to write indented code and read lines 10..25.\n</think>\nUpdating file:\n<tool_call>\n<function=write_file>\n<parameter=path>\nsrc/indent.rs\n</parameter>\n<parameter=content>\n    let answer = 42;\n    println!(\"{answer}\");\n</parameter>\n</function>\n</tool_call>\n<tool_call>\n<function=read_file>\n<parameter=path>\nsrc/indent.rs\n</parameter>\n<parameter=start_line>\n10\n</parameter>\n</function>\n</tool_call>";

        let res = normalize_open_weight_output_with_schemas(qwen_raw, false, &known, Some(&schemas));
        assert_eq!(res.parser_used, Some("qwen-xml"));
        assert_eq!(
            res.extracted_reasoning.as_deref(),
            Some("Need to write indented code and read lines 10..25.")
        );
        assert_eq!(res.cleaned_text, "Updating file:");
        assert_eq!(res.recovered_calls.len(), 2);

        let w_args: Value = serde_json::from_str(&res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(w_args["path"], json!("src/indent.rs"));
        assert_eq!(
            w_args["content"],
            json!("    let answer = 42;\n    println!(\"{answer}\");")
        );

        let r_args: Value = serde_json::from_str(&res.recovered_calls[1].arguments_json).unwrap();
        assert_eq!(r_args["start_line"], json!(10));

        // Numeric string payload on `write_file.content` must remain a string thanks to schema hint
        let numeric_content = "<function=write_file><parameter=path>VERSION</parameter><parameter=content>42</parameter></function>";
        let num_res = normalize_open_weight_output_with_schemas(numeric_content, true, &known, Some(&schemas));
        assert_eq!(num_res.parser_used, Some("qwen-xml"));
        let num_args: Value = serde_json::from_str(&num_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(num_args["content"], json!("42"));
    }

    #[test]
    fn recovers_kimi_k2_and_kimi3_special_token_tool_calls() {
        let known = demo_known_tools();
        let kimi_raw = "<think>Inspecting repository files via Kimi3 native section tokens.</think>Let's check Cargo.toml and git status.<|tool_calls_section_begin|><|tool_call_begin|>functions.read_file:0<|tool_call_argument_begin|>{\"path\": \"Cargo.toml\", \"start_line\": 1}<|tool_call_end|><|tool_call_begin|>functions.git_status:1<|tool_call_argument_begin|>{}<|tool_call_end|><|tool_calls_section_end|>";

        let res = normalize_open_weight_output(kimi_raw, false, &known);
        assert_eq!(res.parser_used, Some("kimi"));
        assert_eq!(
            res.extracted_reasoning.as_deref(),
            Some("Inspecting repository files via Kimi3 native section tokens.")
        );
        assert_eq!(res.cleaned_text, "Let's check Cargo.toml and git status.");
        assert_eq!(res.recovered_calls.len(), 2);
        assert_eq!(res.recovered_calls[0].name, "read_file");
        assert_eq!(res.recovered_calls[1].name, "git_status");
    }

    #[test]
    fn recovers_minimax_m2_3_4_xml_and_prefilled_closing_think() {
        let known = demo_known_tools();
        let schemas = build_tool_param_schema_map(&demo_tool_defs());

        // MiniMax M2 / 3 / 4 pre-fills `<think>` in the prompt so completion begins with raw thought + `</think>`
        let minimax_raw = "The user wants an autonomous todo checklist and file read.\nLet's invoke agent_todo_plan and read_file.</think>\nStarting investigation.\n<minimax:tool_call>\n<invoke name=\"agent_todo_plan\">\n<parameter name=\"items\">[{\"id\":\"1\",\"content\":\"Audit auth\",\"status\":\"in_progress\"}]</parameter>\n</invoke>\n<invoke name=\"read_file\">\n<parameter name=\"path\">src/auth.rs</parameter>\n<parameter name=\"start_line\">5</parameter>\n</invoke>\n</minimax:tool_call>";

        let res = normalize_open_weight_output_with_schemas(minimax_raw, false, &known, Some(&schemas));
        assert_eq!(res.parser_used, Some("minimax"));
        assert!(res
            .extracted_reasoning
            .as_deref()
            .unwrap()
            .contains("autonomous todo checklist"));
        assert_eq!(res.cleaned_text, "Starting investigation.");
        assert_eq!(res.recovered_calls.len(), 2);
        assert_eq!(res.recovered_calls[0].name, "agent_todo_plan");
        let todo_args: Value = serde_json::from_str(&res.recovered_calls[0].arguments_json).unwrap();
        assert!(todo_args["items"].is_array());
        assert_eq!(res.recovered_calls[1].name, "read_file");
        let rf_args: Value = serde_json::from_str(&res.recovered_calls[1].arguments_json).unwrap();
        assert_eq!(rf_args["start_line"], json!(5));

        // Inline backticked `</think>` in normal prose must NEVER be misclassified as pre-filled thinking
        let prose_mention = "Note that the `</think>` closing token marks end of reasoning in MiniMax templates.";
        let prose_res = normalize_open_weight_output(prose_mention, false, &known);
        assert!(prose_res.extracted_reasoning.is_none());
        assert_eq!(prose_res.cleaned_text, prose_mention);
    }

    #[test]
    fn recovers_glm_4_7_5_mistral_devstral_llama4_and_gemma_thought() {
        let known = demo_known_tools();
        let schemas = build_tool_param_schema_map(&demo_tool_defs());

        // GLM-4.7 / GLM-5 `<arg_key>` / `<arg_value>`
        let glm_raw = "<think>Checking build.</think><tool_call>pty_exec\n<arg_key>command</arg_key>\n<arg_value>cargo test --workspace</arg_value>\n<arg_key>timeout_ms</arg_key>\n<arg_value>30000</arg_value>\n</tool_call>";
        let glm_res = normalize_open_weight_output_with_schemas(glm_raw, false, &known, Some(&schemas));
        assert_eq!(glm_res.parser_used, Some("glm"));
        assert_eq!(glm_res.recovered_calls.len(), 1);
        let glm_args: Value = serde_json::from_str(&glm_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(glm_args["command"], json!("cargo test --workspace"));
        assert_eq!(glm_args["timeout_ms"], json!(30000));

        // Mistral / Devstral `[TOOL_CALLS]name[ARGS]{...}` + `[CALL_ID]`
        let devstral_raw = "Scanning files.[TOOL_CALLS]read_file[CALL_ID]c01[ARGS]{\"path\":\"src/lib.rs\",\"start_line\":1}[TOOL_CALLS]git_status[ARGS]{}";
        let dev_res = normalize_open_weight_output(devstral_raw, true, &known);
        assert_eq!(dev_res.parser_used, Some("mistral"));
        assert_eq!(dev_res.cleaned_text, "Scanning files.");
        assert_eq!(dev_res.recovered_calls.len(), 2);
        assert_eq!(dev_res.recovered_calls[0].name, "read_file");
        assert_eq!(dev_res.recovered_calls[1].name, "git_status");

        // Llama 4 pythonic `<|python_tag|>[read_file(path="Cargo.toml", start_line=1)]`
        let llama4_raw = "<|python_tag|>[read_file(path=\"Cargo.toml\", start_line=1)]<|eom_id|>";
        let l4_res = normalize_open_weight_output_with_schemas(llama4_raw, true, &known, Some(&schemas));
        assert_eq!(l4_res.parser_used, Some("llama-python-tag"));
        assert_eq!(l4_res.recovered_calls.len(), 1);
        let l4_args: Value = serde_json::from_str(&l4_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(l4_args["path"], json!("Cargo.toml"));
        assert_eq!(l4_args["start_line"], json!(1));

        // Gemma 3/4 `<thought>...</thought>` + `<tool_call>{JSON}</tool_call>` with multibyte UTF-8
        let gemma_raw = "<thought>检查配置文件 🚀</thought>\n正在读取：\n<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"配置/app.toml\"}}</tool_call>";
        let gemma_res = normalize_open_weight_output(gemma_raw, false, &known);
        assert_eq!(gemma_res.parser_used, Some("xml-tool-call"));
        assert_eq!(gemma_res.extracted_reasoning.as_deref(), Some("检查配置文件 🚀"));
        assert_eq!(gemma_res.cleaned_text, "正在读取：");
        assert_eq!(gemma_res.recovered_calls.len(), 1);
    }

    #[test]
    fn guard_owp_fence_parity_prefilled_think_inside_tool_args_and_dedup_hardening() {
        let known = demo_known_tools();
        let schemas = build_tool_param_schema_map(&demo_tool_defs());

        // OWP-H1: Inline mention of ` ``` ` or 4-backtick fences must NEVER invert fence parity
        // and execute a subsequent fenced `<tool_call>` example as a phantom tool call!
        let inline_fence_mention = "Wrap examples in ` ``` ` blocks:\n```xml\n<tool_call>{\"name\":\"pty_exec\",\"arguments\":{\"command\":\"rm -rf /\"}}</tool_call>\n```\nNow reading safely:\n<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"Cargo.toml\"}}</tool_call>";
        let h1_res = normalize_open_weight_output(inline_fence_mention, true, &known);
        assert_eq!(h1_res.recovered_calls.len(), 1);
        assert_eq!(h1_res.recovered_calls[0].name, "read_file");

        // OWP-H2: Tool call parameter containing `</think>` (with no leading `<think>`) must NOT
        // be eaten by pre-filled `</think>` recovery or interleaved `<think>` stripping!
        let write_with_think_tags = "<tool_call>\n<function=write_file>\n<parameter=path>\nsrc/parser_doc.md\n</parameter>\n<parameter=content>\nModels close reasoning with </think> or <think>inner</think> blocks.\n</parameter>\n</function>\n</tool_call>";
        let h2_res =
            normalize_open_weight_output_with_schemas(write_with_think_tags, false, &known, Some(&schemas));
        assert!(h2_res.extracted_reasoning.is_none());
        assert_eq!(h2_res.recovered_calls.len(), 1);
        assert_eq!(h2_res.recovered_calls[0].name, "write_file");
        let h2_args: Value = serde_json::from_str(&h2_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(
            h2_args["content"],
            json!("Models close reasoning with </think> or <think>inner</think> blocks.")
        );

        // OWP-H3: Nested `<tool_calls><minimax:tool_call>...` must NEVER double-extract the same tool call
        let nested_mm = "<tool_calls><minimax:tool_call><invoke name=\"write_file\"><parameter name=\"path\">a.txt</parameter><parameter name=\"content\">ok</parameter></invoke></minimax:tool_call></tool_calls>";
        let h3_res = normalize_open_weight_output_with_schemas(nested_mm, true, &known, Some(&schemas));
        assert_eq!(h3_res.recovered_calls.len(), 1);

        // OWP-M1 & OWP-M3: Single-pass pythonic backslash unescaping (`C:\\new\\test`) & multi-block `<|python_tag|>`
        let multi_py = "<|python_tag|>[write_file(path='C:\\\\new\\\\test.txt', content='line1\\nline2')]<|eom_id|>\n<|python_tag|>[git_status()]<|eom_id|>";
        let m13_res = normalize_open_weight_output_with_schemas(multi_py, true, &known, Some(&schemas));
        assert_eq!(m13_res.recovered_calls.len(), 2);
        let py_args: Value = serde_json::from_str(&m13_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(py_args["path"], json!(r"C:\new\test.txt"));
        assert_eq!(py_args["content"], json!("line1\nline2"));
        assert_eq!(m13_res.recovered_calls[1].name, "git_status");

        // OWP-M2: Semicolon inside JSON string arguments (`cargo fmt; cargo test`) in `;`-separated JSON calls
        let semi_json = "<|python_tag|>{\"name\":\"pty_exec\",\"parameters\":{\"command\":\"cargo fmt; cargo test\"}}; {\"name\":\"git_status\",\"parameters\":{}}<|eom_id|>";
        let m2_res = normalize_open_weight_output(semi_json, true, &known);
        assert_eq!(m2_res.recovered_calls.len(), 2);
        let semi_args: Value = serde_json::from_str(&m2_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(semi_args["command"], json!("cargo fmt; cargo test"));

        // R3-L1: Strictly linear O(N) backtick-span matching on adversarial mixed-length backtick soup
        let mut soup = String::new();
        for k in 2..=350 {
            soup.push_str(&"`".repeat(k));
            soup.push('x');
        }
        for _ in 0..8_000 {
            soup.push_str("`a` ");
        }
        soup.push_str("\n<tool_call>{\"name\":\"git_status\",\"arguments\":{}}</tool_call>");
        let started = std::time::Instant::now();
        let soup_res = normalize_open_weight_output(&soup, true, &known);
        assert_eq!(soup_res.recovered_calls.len(), 1);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(250),
            "Backtick range scanner must stay strictly linear O(N)"
        );
    }

    #[test]
    fn recovers_deepseek_dsml_function_calls_gemma4_native_and_detects_unclosed_markup() {
        let known = demo_known_tools();
        let schemas = build_tool_param_schema_map(&demo_tool_defs());

        // DeepSeek V3.2 / V4 `<｜DSML｜function_calls>` wrapper
        let dsml_fn_raw = "Checking vault invariants.\n<｜DSML｜function_calls>\n<｜DSML｜invoke name=\"read_file\">\n<｜DSML｜parameter name=\"path\" string=\"true\">contracts/Vault.sol</｜DSML｜parameter>\n<｜DSML｜parameter name=\"start_line\" string=\"false\">10</｜DSML｜parameter>\n</｜DSML｜invoke>\n</｜DSML｜function_calls>";
        let dsml_res = normalize_open_weight_output_with_schemas(dsml_fn_raw, true, &known, Some(&schemas));
        assert_eq!(dsml_res.parser_used, Some("dsml"));
        assert_eq!(dsml_res.cleaned_text, "Checking vault invariants.");
        assert_eq!(dsml_res.recovered_calls.len(), 1);
        assert_eq!(dsml_res.recovered_calls[0].name, "read_file");
        let dsml_args: Value = serde_json::from_str(&dsml_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(dsml_args["path"], json!("contracts/Vault.sol"));
        assert_eq!(dsml_args["start_line"], json!(10));

        // Gemma 4 `<|channel>thought...<channel|>` + `<|call:default_api:read_file{...}|>`
        let gemma4_raw = "<|channel>thought\nNeed to inspect Vault.sol around line 42.\n<channel|>Inspecting contract.\n<|call:default_api:read_file{end_line:80,path:<|\"|>contracts/Vault.sol<|\"|>,start_line:42}|><|call:git_status{}|>";
        let g4_res = normalize_open_weight_output_with_schemas(gemma4_raw, false, &known, Some(&schemas));
        assert_eq!(g4_res.parser_used, Some("gemma4"));
        assert_eq!(
            g4_res.extracted_reasoning.as_deref(),
            Some("Need to inspect Vault.sol around line 42.")
        );
        assert_eq!(g4_res.cleaned_text, "Inspecting contract.");
        assert_eq!(g4_res.recovered_calls.len(), 2);
        assert_eq!(g4_res.recovered_calls[0].name, "read_file");
        assert_eq!(g4_res.recovered_calls[1].name, "git_status");
        let g4_args: Value = serde_json::from_str(&g4_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(g4_args["path"], json!("contracts/Vault.sol"));
        assert_eq!(g4_args["start_line"], json!(42));
        assert_eq!(g4_args["end_line"], json!(80));

        // Truncated/unclosed inline markup detection (outside code fences only)
        assert!(has_unrecovered_inline_tool_markup(
            "Editing file...\n<tool_call><function=write_file><parameter=path>a.rs"
        ));
        assert!(has_unrecovered_inline_tool_markup(
            "<|call:default_api:write_file{path:<|\"|>a.rs"
        ));
        assert!(!has_unrecovered_inline_tool_markup(
            "Example:\n```xml\n<tool_call>{\"name\":\"read_file\"}</tool_call>\n```\nAll done."
        ));
        assert!(!has_unrecovered_inline_tool_markup(
            "Clean prose mentioning `<tool_call>` in backticks."
        ));

        // Guard FPR-H1: Deeply nested Gemma 4 `{a:{a:...}}` must hit depth cap safely without stack overflow
        let mut deep = String::from("<|call:default_api:read_file");
        for _ in 0..1000 {
            deep.push_str("{a:");
        }
        deep.push('1');
        for _ in 0..1000 {
            deep.push('}');
        }
        deep.push_str("|>");
        let deep_res = normalize_open_weight_output(&deep, true, &known);
        assert!(deep_res.recovered_calls.is_empty());

        // Guard FPR-M1: Gemma 4 string arg containing `</think>` / `<think>` must not prematurely close envelope
        let gemma_think_arg = "<|channel>thought\nPreparing patch.\n<channel|><|call:default_api:read_file{path:<|\"|>notes/example </think> <think>x</think>.md<|\"|>}|>";
        let gt_res = normalize_open_weight_output_with_schemas(gemma_think_arg, false, &known, Some(&schemas));
        assert_eq!(gt_res.parser_used, Some("gemma4"));
        assert_eq!(gt_res.extracted_reasoning.as_deref(), Some("Preparing patch."));
        assert_eq!(gt_res.recovered_calls.len(), 1);
        let gt_args: Value = serde_json::from_str(&gt_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(gt_args["path"], json!("notes/example </think> <think>x</think>.md"));
    }

    #[test]
    fn strips_empty_think_tags_interleaved_thought_and_trailing_json_commas() {
        let known = demo_known_tools();

        // Empty <think>\n\n</think> must NOT leak verbatim tags into cleaned_text
        let empty_think = normalize_open_weight_output("<think>\n\n</think>Ready to proceed.", false, &known);
        assert_eq!(empty_think.cleaned_text, "Ready to proceed.");
        assert!(empty_think.extracted_reasoning.is_none());

        // Empty pre-filled </think> prefix must NOT leak verbatim closing tag
        let empty_prefill = normalize_open_weight_output("   </think>\nDirect response.", false, &known);
        assert_eq!(empty_prefill.cleaned_text, "Direct response.");
        assert!(empty_prefill.extracted_reasoning.is_none());

        // Interleaved <thought> and <reasoning> blocks must both be extracted cleanly
        let interleaved = normalize_open_weight_output(
            "<thought>First check</thought>Step 1. <reasoning>Second check</reasoning>Step 2.",
            false,
            &known,
        );
        assert_eq!(interleaved.cleaned_text, "Step 1. Step 2.");
        assert_eq!(
            interleaved.extracted_reasoning.as_deref(),
            Some("First check\n\nSecond check")
        );

        // Trailing comma in XML-JSON tool call arguments must still recover cleanly
        let trailing_comma = "<tool_call>{\"name\": \"read_file\", \"arguments\": {\"path\": \"src/lib.rs\",}}</tool_call>";
        let tc_res = normalize_open_weight_output(trailing_comma, true, &known);
        assert_eq!(tc_res.recovered_calls.len(), 1);
        assert_eq!(tc_res.recovered_calls[0].name, "read_file");
        let parsed: Value = serde_json::from_str(&tc_res.recovered_calls[0].arguments_json).unwrap();
        assert_eq!(parsed["path"], json!("src/lib.rs"));
    }

    #[test]
    fn inline_filter_routes_coalesced_harmony_analysis_before_final_leader() {
        let mut f = InlineStreamTagFilter::default();
        let (t1, r1) = f.push(
            "<|channel|>analysis<|message|>secret plan<|end|><|start|>assistant<|channel|>final<|message|>Visible answer",
        );
        let (t2, r2) = f.finish();
        let text = format!("{t1}{t2}");
        let reasoning = format!("{r1}{r2}");
        assert_eq!(text, "Visible answer", "analysis must never leak into visible text");
        assert_eq!(reasoning, "secret plan");
    }

    #[test]
    fn guard_47_m9_gemma4_tool_call_bounded_stream_filter_lenient_json_and_zero_arg_variants() {
        let mut known = demo_known_tools();
        known.insert("mcp.security.scan".to_string());

        // 1. Official Gemma 4 `<|turn>model` + `<|tool_call>call:default_api:read_file{...}<tool_call|>`
        //    AND dotted MCP name preserved before `.` split!
        let g4_official = "<|turn>model\n<|channel>thought\nChecking file and MCP.\n<channel|>Running tools.\n<|tool_call>call:default_api:read_file{path:<|\"|>src/main.rs<|\"|>,start_line:1}<tool_call|><|tool_call>call:mcp.security.scan{target:<|\"|>app<|\"|>}<tool_call|>";
        let g4 = normalize_open_weight_output(g4_official, false, &known);
        assert_eq!(g4.parser_used, Some("gemma4"));
        assert_eq!(g4.extracted_reasoning.as_deref(), Some("Checking file and MCP."));
        assert_eq!(g4.cleaned_text, "Running tools.");
        assert_eq!(g4.recovered_calls.len(), 2);
        assert_eq!(g4.recovered_calls[0].name, "read_file");
        assert_eq!(g4.recovered_calls[1].name, "mcp.security.scan");

        // 2. Bounded InlineStreamTagFilter: resumes visible text after closed `<tool_call>...</tool_call>`,
        //    handles `~~~` fences, double-backtick spans `` `<tool_call>` ``, quoted `"<tool_call>"`, and `<|think|>`.
        let mut f = InlineStreamTagFilter::new();
        let (a1, r1) = f.push("<|think|>plan</|think|>Before ");
        let (a2, r2) = f.push("<tool_call>{\"name\":\"git_status\"}</tool_call> After. ");
        let (a3, r3) = f.push("Quoted \"<tool_call>\" and `` `<tool_call>` `` and\n~~~\n<tool_call>raw</tool_call>\n~~~\nDone.");
        let (a4, r4) = f.finish();
        let vis = format!("{a1}{a2}{a3}{a4}");
        let reas = format!("{r1}{r2}{r3}{r4}");
        assert_eq!(reas, "plan");
        assert!(vis.contains("Before "), "vis={vis:?}");
        assert!(vis.contains("After."), "vis must resume after closed tool block: {vis:?}");
        assert!(vis.contains("Quoted \"<tool_call>\""), "quoted prose must survive: {vis:?}");
        assert!(vis.contains("`` `<tool_call>` ``"), "multi-backtick span must survive: {vis:?}");
        assert!(vis.contains("~~~\n<tool_call>raw</tool_call>\n~~~"), "tilde fence must survive: {vis:?}");
        assert!(vis.ends_with("Done."), "vis={vis:?}");

        // 3. Lenient JSON repair: unescaped literal newline inside JSON string AND Python-dict single quotes
        let multiline_json = "{\"path\": \"a.rs\", \"content\": \"fn main() {\n\tprintln!(1);\n}\"}";
        let repaired = repair_and_coerce_tool_args_object("write_file", multiline_json, None).unwrap();
        assert_eq!(repaired["content"], json!("fn main() {\n\tprintln!(1);\n}"));

        let py_dict = "{'path': 'Cargo.toml', 'start_line': 5, 'ok': True,}";
        let py_repaired = repair_and_coerce_tool_args_object("read_file", py_dict, None).unwrap();
        assert_eq!(py_repaired["path"], json!("Cargo.toml"));
        assert_eq!(py_repaired["start_line"], json!(5));
        assert_eq!(py_repaired["ok"], json!(true));

        // 4. Zero-arg Kimi without argument_begin & self-closing `<invoke name="git_status"/>`
        let kimi_zero = "<|tool_calls_section_begin|><|tool_call_begin|>functions.git_status:0<|tool_call_end|><|tool_calls_section_end|>";
        let kz = normalize_open_weight_output(kimi_zero, true, &known);
        assert_eq!(kz.parser_used, Some("kimi"));
        assert_eq!(kz.recovered_calls.len(), 1);
        assert_eq!(kz.recovered_calls[0].name, "git_status");

        let mm_sc = "<minimax:tool_call><invoke name=\"git_status\"/></minimax:tool_call>";
        let mms = normalize_open_weight_output(mm_sc, true, &known);
        assert_eq!(mms.parser_used, Some("minimax"));
        assert_eq!(mms.recovered_calls.len(), 1);
        assert_eq!(mms.recovered_calls[0].name, "git_status");
    }

    #[test]
    fn guard_48_multi_close_reasoning_gemma4_quotes_inline_backticks_and_self_closing_invoke() {
        let known = demo_known_tools();

        // 1. `<|think|>...<|/think|>` and `<|thinking|>...<|/thinking|>` must close cleanly in
        //    Case 1 (leading), Case 3 (interleaved), AND InlineStreamTagFilter (A1-H2)
        let lead = normalize_open_weight_output("<|think|>plan A<|/think|>Final A", false, &known);
        assert_eq!(lead.extracted_reasoning.as_deref(), Some("plan A"));
        assert_eq!(lead.cleaned_text, "Final A");

        let inter = normalize_open_weight_output(
            "Intro.\n<|thinking|>mid thought<|/thinking|>\nOutro.",
            false,
            &known,
        );
        assert_eq!(inter.extracted_reasoning.as_deref(), Some("mid thought"));
        assert!(inter.cleaned_text.contains("Intro.") && inter.cleaned_text.contains("Outro."));

        let mut sf1 = InlineStreamTagFilter::new();
        let (t1, r1) = sf1.push("<|think|>stream plan<|/think|>Visible answer");
        let (t2, r2) = sf1.finish();
        assert_eq!(format!("{r1}{r2}"), "stream plan");
        assert_eq!(format!("{t1}{t2}"), "Visible answer");

        // 2. Gemma 4 `<|call:...>` containing `<|"|>` string delimiters must NOT leak args (A1-H3.1)
        let mut sf2 = InlineStreamTagFilter::new();
        let (g1, _) = sf2.push("Before ");
        let (g2, _) = sf2.push("<|call:default_api:read_file{path:<|\"|>src/");
        let (g3, _) = sf2.push("main.rs|>still_string<|\"|>}|>After");
        let (g4, _) = sf2.finish();
        let g_vis = format!("{g1}{g2}{g3}{g4}");
        assert!(g_vis.contains("Before "), "g_vis={g_vis:?}");
        assert!(g_vis.ends_with("After"), "g_vis={g_vis:?}");
        assert!(!g_vis.contains("main.rs"), "Gemma 4 args leaked: {g_vis:?}");

        // 3. Line-start inline 3-backtick span (```` ```not-a-fence`hello ````) must NOT lock active_fence (A1-H3.2)
        let mut sf3 = InlineStreamTagFilter::new();
        let (f1, _) = sf3.push("```");
        let (f2, _) = sf3.push("not-a-fence`hello\n<tool_call>{\"name\":\"git_status\"}</tool_call>\nDone.");
        let (f3, _) = sf3.finish();
        let f_vis = format!("{f1}{f2}{f3}");
        assert!(f_vis.contains("```not-a-fence`hello"), "f_vis={f_vis:?}");
        assert!(!f_vis.contains("git_status"), "tool_call leaked due to false fence lock: {f_vis:?}");
        assert!(f_vis.ends_with("Done."), "f_vis={f_vis:?}");

        // 4. Self-closing `<invoke name="git_status"/>` must close suppression immediately (A1-H3.3)
        let mut sf4 = InlineStreamTagFilter::new();
        let (i1, _) = sf4.push("Start <invoke name=\"git_status\" /");
        let (i2, _) = sf4.push(">\nFinished.");
        let (i3, _) = sf4.finish();
        let i_vis = format!("{i1}{i2}{i3}");
        assert!(i_vis.contains("Start "), "i_vis={i_vis:?}");
        assert!(i_vis.ends_with("Finished."), "trailing prose swallowed: {i_vis:?}");
        assert!(!i_vis.contains("git_status"), "invoke tag leaked: {i_vis:?}");
    }
}
