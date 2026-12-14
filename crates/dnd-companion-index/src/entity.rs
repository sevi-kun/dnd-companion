//! Entity-level extraction from parsed 5etools JSON (spec §5.3, ADR-003).
//!
//! Ingested 5etools JSON is **untrusted input** (spec §8, CWE-94): every
//! field is strictly validated (types, length caps, no control
//! characters, no `|` inside name/source so the `name|source` key stays
//! unambiguous), sizes are bounded per entity, and only the whitelisted
//! text-bearing fields are rendered to plain text. Unknown top-level
//! keys and malformed entities are skipped with a warning count — the
//! ingestion must tolerate new/changed 5e.tools content without code
//! changes (spec §7.3).

use dnd_companion_core::Ruleset;

use crate::hash;
use crate::tags;

/// Maximum length (chars) of an entity name.
pub const MAX_ENTITY_NAME: usize = 256;
/// Maximum length (chars) of an entity source code.
pub const MAX_ENTITY_SOURCE: usize = 64;
/// Maximum length (chars) of the stored plain-text rendering.
pub const MAX_PLAIN_TEXT: usize = 64 * 1024;

/// What one extracted entity looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedEntity {
    pub ruleset: Ruleset,
    pub entity_type: &'static str,
    pub name: String,
    pub source: String,
    /// 5e.tools page, e.g. `spells.html` (never user-controlled).
    pub page_ref: &'static str,
    /// Deep link: `page_ref#hash`, e.g. `spells.html#fireball_phb`.
    pub hash_path: String,
    pub plain_text: String,
}

/// How the deep-link hash is built for a type (5e.tools'
/// `UrlUtil.URL_TO_HASH_BUILDER`): most types are `(name, source)`;
/// class/subclass features and deities carry extra identity parts.
#[derive(Clone, Copy)]
enum HashKind {
    /// `(name, source)`
    NameSource,
    /// `(name, className, classSource, level, source)`
    ClassFeature,
    /// `(name, className, classSource, subclassShortName, subclassSource,
    /// level, source)`
    SubclassFeature,
    /// `(name, pantheon, source)`
    Deity,
    /// Subclass deep links on the site embed an LZ-compressed page-state
    /// part (not reproducible here); link to the parent class instead:
    /// `(className, classSource)` on `classes.html`. Documented decision
    /// in docs/SESSIONS/M3.md.
    ParentClass,
}

/// A known entity type: its JSON top-level key maps to an `entity_type`
/// and a 5e.tools page. Keys cover both editions (they share key names;
/// `creature`/`species` are accepted as defensive renames).
struct TypeSpec {
    entity_type: &'static str,
    page: &'static str,
    hash: HashKind,
}

/// The known top-level JSON array keys → entity types. Types not listed
/// here (fluff, foundry, internal metadata, future keys) are skipped.
const TYPE_SPECS: &[(&str, TypeSpec)] = &[
    ("spell", spec("spell", "spells.html", HashKind::NameSource)),
    (
        "monster",
        spec("monster", "bestiary.html", HashKind::NameSource),
    ),
    (
        "creature",
        spec("monster", "bestiary.html", HashKind::NameSource),
    ),
    ("item", spec("item", "items.html", HashKind::NameSource)),
    (
        "itemGroup",
        spec("itemGroup", "items.html", HashKind::NameSource),
    ),
    (
        "baseitem",
        spec("baseitem", "items.html", HashKind::NameSource),
    ),
    (
        "itemMastery",
        spec("itemMastery", "items.html", HashKind::NameSource),
    ),
    ("class", spec("class", "classes.html", HashKind::NameSource)),
    (
        "subclass",
        spec("subclass", "classes.html", HashKind::ParentClass),
    ),
    (
        "classFeature",
        spec("classFeature", "classes.html", HashKind::ClassFeature),
    ),
    (
        "subclassFeature",
        spec("subclassFeature", "classes.html", HashKind::SubclassFeature),
    ),
    (
        "background",
        spec("background", "backgrounds.html", HashKind::NameSource),
    ),
    ("race", spec("race", "races.html", HashKind::NameSource)),
    ("species", spec("race", "races.html", HashKind::NameSource)),
    (
        "subrace",
        spec("subrace", "races.html", HashKind::NameSource),
    ),
    ("feat", spec("feat", "feats.html", HashKind::NameSource)),
    (
        "condition",
        spec("condition", "conditionsdiseases.html", HashKind::NameSource),
    ),
    (
        "disease",
        spec("disease", "conditionsdiseases.html", HashKind::NameSource),
    ),
    (
        "status",
        spec("status", "conditionsdiseases.html", HashKind::NameSource),
    ),
    (
        "optionalfeature",
        spec(
            "optionalfeature",
            "optionalfeatures.html",
            HashKind::NameSource,
        ),
    ),
    (
        "variantrule",
        spec("variantrule", "variantrules.html", HashKind::NameSource),
    ),
    (
        "psionic",
        spec("psionic", "psionics.html", HashKind::NameSource),
    ),
    (
        "reward",
        spec("reward", "rewards.html", HashKind::NameSource),
    ),
    (
        "action",
        spec("action", "actions.html", HashKind::NameSource),
    ),
    (
        "language",
        spec("language", "languages.html", HashKind::NameSource),
    ),
    (
        "charoption",
        spec(
            "charoption",
            "charcreationoptions.html",
            HashKind::NameSource,
        ),
    ),
    ("skill", spec("skill", "skills.html", HashKind::NameSource)),
    ("sense", spec("sense", "senses.html", HashKind::NameSource)),
    (
        "object",
        spec("object", "objects.html", HashKind::NameSource),
    ),
    (
        "trap",
        spec("trap", "trapshazards.html", HashKind::NameSource),
    ),
    (
        "hazard",
        spec("hazard", "trapshazards.html", HashKind::NameSource),
    ),
    (
        "cult",
        spec("cult", "cultsboons.html", HashKind::NameSource),
    ),
    (
        "boon",
        spec("boon", "cultsboons.html", HashKind::NameSource),
    ),
    ("deity", spec("deity", "deities.html", HashKind::Deity)),
    ("table", spec("table", "tables.html", HashKind::NameSource)),
    (
        "vehicle",
        spec("vehicle", "vehicles.html", HashKind::NameSource),
    ),
    (
        "vehicleUpgrade",
        spec("vehicleUpgrade", "vehicles.html", HashKind::NameSource),
    ),
    (
        "recipe",
        spec("recipe", "recipes.html", HashKind::NameSource),
    ),
    (
        "facility",
        spec("facility", "bastions.html", HashKind::NameSource),
    ),
    (
        "legendaryGroup",
        spec(
            "legendaryGroup",
            "legendarygroups.html",
            HashKind::NameSource,
        ),
    ),
];

const fn spec(entity_type: &'static str, page: &'static str, hash: HashKind) -> TypeSpec {
    TypeSpec {
        entity_type,
        page,
        hash,
    }
}

/// Counters reported by a file's extraction (for run summaries/logs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub entities: usize,
    /// Entities skipped for validation failures (bad name/source, too
    /// large). Duplicate keys are NOT skipped here — they are collected
    /// and resolved by the re-index (richest content wins), because
    /// 5etools ships duplicate copies of entities across files
    /// (Foundry VTT migration stubs, `data/generated/` copies,
    /// reprints) and the canonical copy must not be shadowed by file
    /// order.
    pub skipped: usize,
}

/// The distinct entity types the index knows (the `entity_type` values
/// `TYPE_SPECS` can produce, sorted). The M6 typed-search filter accepts
/// only values from this list — a fixed whitelist, never arbitrary
/// caller text (CWE-94: the filter values end up in SQL as bound
/// parameters, but an unknown type would be a silent empty result; the
/// whitelist turns it into a loud error).
pub fn known_entity_types() -> Vec<&'static str> {
    let mut types: Vec<&'static str> = TYPE_SPECS
        .iter()
        .map(|(_, spec)| spec.entity_type)
        .collect();
    types.sort_unstable();
    types.dedup();
    types
}

/// Extracts all known entities from one parsed 5etools JSON document,
/// appending them to `out`. Top-level keys not in the known-type map
/// are ignored (that map is the tolerance seam for unknown/metadata
/// keys).
pub fn extract_entities(
    file_json: &serde_json::Value,
    ruleset: Ruleset,
    out: &mut Vec<ExtractedEntity>,
) -> ExtractStats {
    let mut stats = ExtractStats::default();
    let Some(object) = file_json.as_object() else {
        return stats;
    };
    for (key, value) in object {
        let Some((_, type_spec)) = TYPE_SPECS.iter().find(|(k, _)| k == key) else {
            continue;
        };
        let Some(array) = value.as_array() else {
            continue;
        };
        for entity_json in array {
            match extract_one(entity_json, ruleset, type_spec) {
                Some(entity) => {
                    out.push(entity);
                    stats.entities += 1;
                }
                None => stats.skipped += 1,
            }
        }
    }
    stats
}

/// Resolves duplicate `(entity_type, name, source)` keys within one
/// ruleset, keeping the entity with the **richest plain text** and
/// dropping the others (counted in `dropped`). 5etools ships duplicate
/// copies across files — Foundry VTT migration stubs (contentless),
/// `data/generated/` copies, reprints — and a contentless stub must
/// never shadow the canonical entry regardless of file order.
/// Deterministic: on equal length the first entity wins.
pub fn resolve_duplicates(
    entities: Vec<ExtractedEntity>,
    dropped: &mut i64,
) -> Vec<ExtractedEntity> {
    let mut kept: std::collections::HashMap<(&'static str, String, String), usize> =
        std::collections::HashMap::new();
    let mut out: Vec<ExtractedEntity> = Vec::with_capacity(entities.len());
    for entity in entities {
        let key = (
            entity.entity_type,
            entity.name.clone(),
            entity.source.clone(),
        );
        match kept.get(&key) {
            Some(&index) => {
                if entity.plain_text.len() > out[index].plain_text.len() {
                    out[index] = entity;
                }
                *dropped += 1;
            }
            None => {
                kept.insert(key, out.len());
                out.push(entity);
            }
        }
    }
    out
}

/// Extracts one entity, validating every field strictly (CWE-94).
fn extract_one(
    entity_json: &serde_json::Value,
    ruleset: Ruleset,
    type_spec: &TypeSpec,
) -> Option<ExtractedEntity> {
    let object = entity_json.as_object()?;
    let name = valid_text(object.get("name")?, MAX_ENTITY_NAME)?;
    let source = valid_text(object.get("source")?, MAX_ENTITY_SOURCE)?;
    let hash = build_hash(type_spec.hash, object, &name, &source)?;
    let plain_text = plain_text(entity_json);
    Some(ExtractedEntity {
        ruleset,
        entity_type: type_spec.entity_type,
        name,
        source,
        page_ref: type_spec.page,
        hash_path: format!("{}#{hash}", type_spec.page),
        plain_text,
    })
}

/// A required non-empty string field, strictly validated: bounded length,
/// no control characters, no `|` (keeps the `name|source` key and the
/// deep-link hash unambiguous), and no `<`/`>` (M6 hardening: homebrew
/// folders make entity names a live untrusted input vector, and a
/// markup-bearing identity field has no legitimate use — every render
/// boundary escapes anyway (CWE-79), but the identity fields are
/// rejected at ingestion too; CWE-94 defense in depth).
fn valid_text(value: &serde_json::Value, max: usize) -> Option<String> {
    let s = value.as_str()?;
    let len = s.chars().count();
    if len == 0
        || len > max
        || s.contains('|')
        || s.contains('<')
        || s.contains('>')
        || s.chars().any(char::is_control)
    {
        return None;
    }
    Some(s.to_string())
}

/// An optional string field used in hash building.
fn hash_field<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    object.get(key)?.as_str()
}

/// The `level` field of class features (an integer in the data); a class
/// feature without a level is malformed data — it must be rejected, not
/// indexed with a wrong deep link.
fn level_field(object: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    object
        .get("level")
        .and_then(serde_json::Value::as_i64)
        .map(|l| l.to_string())
}

/// Builds the deep-link hash for one entity per its type's `HashKind`,
/// exactly as 5e.tools' hash builders do. A hash-bearing field with an
/// invalid value rejects the entity (returns `None` → skipped).
fn build_hash(
    kind: HashKind,
    object: &serde_json::Map<String, serde_json::Value>,
    name: &str,
    source: &str,
) -> Option<String> {
    Some(match kind {
        HashKind::NameSource => hash::encode_array_for_hash(&[name, source]),
        HashKind::ClassFeature => {
            let class_name = hash_field(object, "className")?;
            let class_source = hash_field(object, "classSource")?;
            let level = level_field(object)?;
            hash::encode_array_for_hash(&[name, class_name, class_source, &level, source])
        }
        HashKind::SubclassFeature => {
            let class_name = hash_field(object, "className")?;
            let class_source = hash_field(object, "classSource")?;
            let sc_short = hash_field(object, "subclassShortName")?;
            let sc_source = hash_field(object, "subclassSource")?;
            let level = level_field(object)?;
            hash::encode_array_for_hash(&[
                name,
                class_name,
                class_source,
                sc_short,
                sc_source,
                &level,
                source,
            ])
        }
        HashKind::Deity => {
            let pantheon = object
                .get("pantheon")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            hash::encode_array_for_hash(&[name, pantheon, source])
        }
        HashKind::ParentClass => {
            let class_name = hash_field(object, "className").unwrap_or(name);
            let class_source = hash_field(object, "classSource").unwrap_or(source);
            hash::encode_array_for_hash(&[class_name, class_source])
        }
    })
}

/// Collects the plain-text rendering of an entity from its whitelisted
/// text-bearing fields (the standard 5etools prose containers), with
/// `{@…}` tags stripped to display text (spec §5.3). Bounded by
/// [`MAX_PLAIN_TEXT`].
fn plain_text(entity: &serde_json::Value) -> String {
    let Some(object) = entity.as_object() else {
        return String::new();
    };
    let mut out = String::new();
    let mut budget = MAX_PLAIN_TEXT;
    // Standard prose containers (both editions): `entries` and
    // `entriesHigherLevel` for spells/feats/races/…; monster statblock
    // blocks; feat prerequisites.
    const PROSE_KEYS: &[&str] = &[
        "entries",
        "entriesHigherLevel",
        "prerequisite",
        "trait",
        "action",
        "bonus",
        "reaction",
        "legendary",
        "mythic",
        "variant",
        "spellcasting",
        "lairActions",
        "regionalEffects",
    ];
    for key in PROSE_KEYS {
        let Some(value) = object.get(*key) else {
            continue;
        };
        collect_text(value, &mut out, &mut budget, 0);
        if budget == 0 {
            break;
        }
    }
    out.trim().to_string()
}

/// Depth-bounded recursive walk of a prose structure: strings are
/// stripped and appended; entry objects contribute their `name` heading
/// and recurse into their nested prose arrays.
fn collect_text(value: &serde_json::Value, out: &mut String, budget: &mut usize, depth: usize) {
    const MAX_WALK_DEPTH: usize = 8;
    if depth > MAX_WALK_DEPTH || *budget == 0 {
        return;
    }
    match value {
        serde_json::Value::String(s) => {
            if s.is_empty() {
                return;
            }
            let stripped = tags::strip_tags(s);
            if stripped.trim().is_empty() {
                return;
            }
            push_bounded(out, budget, &stripped);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                if *budget == 0 {
                    return;
                }
                collect_text(item, out, budget, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(name)) = map.get("name")
                && !name.is_empty()
            {
                // Entry headings routinely carry rendering tags (e.g.
                // "Fire Breath {@recharge 5}"); strip them like the rest
                // of the prose (review finding #39).
                push_bounded(out, budget, &tags::strip_tags(name));
            }
            for key in [
                "entries",
                "items",
                "entry",
                "headerEntries",
                "footerEntries",
            ] {
                if let Some(inner) = map.get(key) {
                    collect_text(inner, out, budget, depth + 1);
                }
            }
            // Prose in `prerequisite`-style objects.
            for key in ["other", "text"] {
                if let Some(serde_json::Value::String(s)) = map.get(key)
                    && !s.is_empty()
                {
                    push_bounded(out, budget, s);
                }
            }
        }
        _ => {}
    }
}

/// Appends `text` (tags already stripped) separated by newlines, never
/// exceeding the byte budget and never splitting a UTF-8 character.
fn push_bounded(out: &mut String, budget: &mut usize, text: &str) {
    if *budget == 0 {
        return;
    }
    let mut end = text.len().min(*budget);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &text[..end];
    if slice.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(slice);
    *budget -= slice.len();
}
