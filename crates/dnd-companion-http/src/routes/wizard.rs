//! `POST /wizard/assist` — the creation-wizard AI assist (spec §4.2).
//!
//! At each wizard step the user can ask for grounded suggestions. The
//! endpoint runs one bounded tool-loop turn with an assist-specific prompt
//! (the model grounds suggestions with `search_rules` and cites them as
//! `[Name|SOURCE]`); the response renders suggestion rows with citation
//! deep links and a "Use" button that fills the form field. **The user
//! always confirms or overrides** — the assistant never writes the sheet
//! here, and the fully manual path is untouched. Offline → the partial
//! says so (the manual path stays first-class).
//!
//! Security: POST under the central CSRF middleware; body is a small form
//! (step/ruleset/context, all size-capped); LLM output is parsed strictly
//! and citations are index-resolved before rendering (CWE-94/79).

use std::time::Duration;

use askama::Template;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form};
use dnd_companion_ai::tool_loop::{ChatContext, ToolExecutors, run_chat};
use dnd_companion_core::RuleRef;
use dnd_companion_core::Ruleset;
use serde::Deserialize;

use crate::middleware::CurrentUser;
use crate::state::AppState;
use crate::templates;

/// Body limit for the assist form.
pub const WIZARD_LIMIT: usize = 8 * 1024;

/// The wizard steps that get AI assist (rules-grounded choices).
pub const STEPS: [&str; 4] = ["species", "class", "background", "spells"];

#[derive(Deserialize)]
pub struct AssistForm {
    step: String,
    ruleset: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    context: String,
}

#[derive(Debug, Clone)]
pub struct SuggestionView {
    /// The `name|source` ref (fills the form field).
    pub label: String,
    pub reason: String,
    /// Docs-panel deep link (only when the citation resolved).
    pub url: Option<String>,
}

#[derive(Template)]
#[template(path = "assist_result.html")]
struct AssistTemplate {
    /// The form field the "Use" button fills.
    fill_target: &'static str,
    /// Textareas append a line instead of replacing.
    fill_append: bool,
    suggestions: Vec<SuggestionView>,
    note: Option<String>,
}

fn assist_prompt(step: &str) -> &'static str {
    match step {
        "species" => {
            "You are assisting character creation (species step). Suggest 5 species \
                      options fitting the character so far, grounded in the rules index. Reply \
                      with exactly 5 lines, each: `- Name|SOURCE — one short reason`. Cite only \
                      entries you retrieved via search_rules."
        }
        "class" => {
            "You are assisting character creation (class step). Suggest 5 class options \
                    fitting the character so far, grounded in the rules index. Reply with \
                    exactly 5 lines, each: `- Name|SOURCE — one short reason`. Cite only entries \
                    you retrieved via search_rules."
        }
        "background" => {
            "You are assisting character creation (background step). Suggest 5 \
                           background options fitting the character so far, grounded in the rules \
                           index. Reply with exactly 5 lines, each: `- Name|SOURCE — one short \
                           reason`. Cite only entries you retrieved via search_rules."
        }
        "spells" => {
            "You are assisting character creation (spells step). Suggest 5 spells a \
                     character like this could know or prepare, grounded in the rules index \
                     (level-appropriate). Reply with exactly 5 lines, each: `- Name|SOURCE — one \
                     short reason`. Cite only entries you retrieved via search_rules."
        }
        _ => "Suggest options as `- Name|SOURCE — reason` lines.",
    }
}

fn fill_target(step: &str) -> &'static str {
    match step {
        "species" => "species",
        "class" => "class_ref",
        "background" => "background",
        "spells" => "spells",
        _ => "name",
    }
}

/// Parses the model's suggestion lines: `- Name|SOURCE — reason`.
fn parse_suggestions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) else {
            continue;
        };
        let (ref_part, reason) = match rest.split_once(" — ") {
            Some((a, b)) => (a, b),
            None => match rest.split_once(" - ") {
                Some((a, b)) => (a, b),
                None => (rest, ""),
            },
        };
        let ref_part = ref_part.trim().trim_matches('`');
        if RuleRef::parse(ref_part).is_ok() {
            out.push((ref_part.to_string(), reason.trim().to_string()));
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

/// `POST /wizard/assist` — grounded suggestions for one wizard step.
pub async fn assist(
    State(state): State<AppState>,
    Extension(CurrentUser(_user)): Extension<CurrentUser>,
    Form(form): Form<AssistForm>,
) -> Response {
    let step = form.step.trim().to_string();
    if !STEPS.contains(&step.as_str()) {
        return (StatusCode::BAD_REQUEST, "unknown step").into_response();
    }
    let fill = fill_target(&step);
    let append = step == "spells";
    let ruleset = match Ruleset::parse(&form.ruleset) {
        Some(r) => r,
        None => return (StatusCode::BAD_REQUEST, "ruleset must be 2014 or 2024").into_response(),
    };
    // Lazy recovery probe when the endpoint was down.
    if !state.ai().status().available {
        state.ai().probe(Duration::from_secs(5)).await;
    }
    let status = state.ai().status();
    if !status.available {
        return templates::render(AssistTemplate {
            fill_target: fill,
            fill_append: append,
            suggestions: Vec::new(),
            note: Some("The AI endpoint is offline — fill this field manually (the manual path is always available).".into()),
        });
    }

    let name: String = form.name.chars().take(128).collect();
    let context: String = form.context.chars().take(1000).collect();
    let user_msg = format!(
        "Ruleset: {}. Character name: {}. So far: {}",
        ruleset.as_str(),
        if name.is_empty() { "(unnamed)" } else { &name },
        if context.is_empty() {
            "(nothing chosen yet)"
        } else {
            &context
        }
    );
    let ctx = ChatContext {
        ruleset,
        sheet: None,
        character_id: None,
        sheet_revision: 0,
        history: Vec::new(),
        tools_enabled: status.tools,
        call_timeout: state.ai().call_timeout,
        system_override: Some(format!(
            "{}\n\nCharacter context: {user_msg}",
            assist_prompt(&step)
        )),
    };
    let exec = ToolExecutors {
        rules: &*state.ai().rules,
        notes: &*state.ai().notes,
    };
    let client: &dyn dnd_companion_ai::LlmClient = &*state.ai().client;
    let ask = format!("Suggest {step} options.");
    let mut noop = |_ev: dnd_companion_ai::tool_loop::LoopEvent| {};
    let turn = run_chat(client, &exec, &ctx, &ask, &mut noop);
    let outcome = match tokio::time::timeout(state.ai().turn_timeout, turn).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            tracing::warn!(%e, "assist turn failed");
            return templates::render(AssistTemplate {
                fill_target: fill,
                fill_append: append,
                suggestions: Vec::new(),
                note: Some(format!(
                    "The assistant could not answer ({e}). Fill this field manually."
                )),
            });
        }
        Err(_) => {
            return templates::render(AssistTemplate {
                fill_target: fill,
                fill_append: append,
                suggestions: Vec::new(),
                note: Some("The assistant timed out. Fill this field manually.".into()),
            });
        }
    };

    // Resolve each suggested ref against the index; unresolved → no link.
    let mut suggestions = Vec::new();
    for (label, reason) in parse_suggestions(&outcome.text) {
        let (name_part, source_part) = label.split_once('|').unwrap_or(("", ""));
        let url = match state
            .ai()
            .rules
            .resolve(ruleset, name_part, source_part)
            .await
        {
            Ok(Some(c)) => Some(c.docs_url()),
            _ => None,
        };
        suggestions.push(SuggestionView { label, reason, url });
    }
    templates::render(AssistTemplate {
        fill_target: fill,
        fill_append: append,
        suggestions,
        note: None,
    })
}
