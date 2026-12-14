//! M4 embeddings seam tests: the writer (Ollama `/api/embed` via a
//! wiremock mock LLM), `vector_search`, case-insensitive citation
//! resolution (`get_by_ref_ci`), and the re-index stale-vector clear.
//!
//! `#![allow(unwrap/expect)]`: integration tests are test code.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::str::FromStr;
use std::sync::Arc;

use dnd_companion_ai::client::{LlmClient, LlmError, ModelCapabilities};
use dnd_companion_ai::ports::RulesSearch;
use dnd_companion_core::Ruleset;
use dnd_companion_index::provider::SourceProvider;
use dnd_companion_index::{EmbeddingSearch, EmbeddingWriter, IndexRulesSearch, reindex, store};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const FIXTURE_2024: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rules-2024");

async fn test_pool() -> (sqlx::SqlitePool, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::migrate!("../dnd-companion-app/migrations")
        .run(&pool)
        .await
        .unwrap();
    (pool, dir)
}

/// A mock LlmClient whose embed() returns a fixed 2-dim vector derived from
/// the input text (so "fireball" and "zephyr" are distinguishable).
struct MockEmbedClient;

impl MockEmbedClient {
    fn vector_for(text: &str) -> Vec<f32> {
        if text.contains("Lumen") {
            vec![0.0, 1.0]
        } else {
            vec![1.0, 0.0]
        }
    }
}

impl LlmClient for MockEmbedClient {
    fn capabilities(
        &self,
    ) -> dnd_companion_ai::BoxFuture<'static, Result<ModelCapabilities, LlmError>> {
        Box::pin(async { Ok(ModelCapabilities { tools: true }) })
    }
    fn chat_stream(
        &self,
        _req: dnd_companion_ai::ChatRequest,
    ) -> dnd_companion_ai::BoxStream<'static, Result<dnd_companion_ai::StreamEvent, LlmError>> {
        Box::pin(futures::stream::empty())
    }
    fn embed(
        &self,
        input: &[String],
    ) -> dnd_companion_ai::BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>> {
        let texts = input.to_vec();
        Box::pin(async move { Ok(texts.iter().map(|t| Self::vector_for(t)).collect()) })
    }
}

#[tokio::test]
async fn embed_missing_writes_vectors_and_vector_search_finds_them() {
    let (pool, _dir) = test_pool().await;
    let providers = vec![SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()];
    let report = reindex(&pool, &providers, false).await.unwrap();
    let total: i64 = report.rulesets.iter().map(|r| r.entity_count).sum();
    assert!(total > 0);

    let client = MockEmbedClient;
    let writer = EmbeddingWriter::new(&pool, &client, "mock-embed");
    let rep = writer
        .embed_missing(Some(Ruleset::V2024), 100)
        .await
        .unwrap();
    assert_eq!(rep.embedded, total);
    assert!(rep.batches >= 1);

    // vector_search: a query vector close to Lumen's [0,1] finds Lumen first.
    let hits = store::vector_search(&pool, Ruleset::V2024, &[0.0, 1.0], 5)
        .await
        .unwrap();
    assert!(!hits.is_empty());
    assert!(hits[0].name.to_lowercase().contains("lumen"));
    assert!(hits[0].score > 0.99);
    // dims mismatch → empty
    assert!(
        store::vector_search(&pool, Ruleset::V2024, &[1.0, 0.0, 0.0], 5)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn reindex_clears_stale_vectors() {
    let (pool, _dir) = test_pool().await;
    let providers = vec![SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()];
    reindex(&pool, &providers, false).await.unwrap();
    let client = MockEmbedClient;
    let writer = EmbeddingWriter::new(&pool, &client, "mock-embed");
    writer.embed_missing(None, 100).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rules_embeddings")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(n > 0);
    // Force a rebuild → vectors cleared (rowids change).
    reindex(&pool, &providers, true).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rules_embeddings")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn get_by_ref_ci_resolves_case_insensitively() {
    let (pool, _dir) = test_pool().await;
    let providers = vec![SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()];
    reindex(&pool, &providers, false).await.unwrap();
    // Find one entity to probe with.
    let hits = store::search(&pool, Ruleset::V2024, "lumen", 5)
        .await
        .unwrap();
    assert!(!hits.is_empty());
    let hit = &hits[0];
    let ci = store::get_by_ref_ci(
        &pool,
        Ruleset::V2024,
        &hit.name.to_lowercase(),
        &hit.source.to_lowercase(),
    )
    .await
    .unwrap();
    assert!(!ci.is_empty());
    assert_eq!(ci[0].hash_path, hit.hash_path);
    // exact get_by_ref with wrong case finds nothing (exactness preserved)
    let exact = store::get_by_ref(
        &pool,
        Ruleset::V2024,
        &hit.name.to_lowercase(),
        &hit.source.to_lowercase(),
    )
    .await
    .unwrap();
    if hit.name.chars().any(|c| c.is_ascii_uppercase()) {
        assert!(exact.is_empty());
    }
}

/// Review #50: with two case-variant entities in the index (the UNIQUE key
/// is BINARY, so "Foo|phb" and "foo|PHB" can coexist across entity types),
/// an exact-case citation ref must resolve to the exact row, never to the
/// case-colliding one.
#[tokio::test]
async fn citation_resolution_prefers_exact_match_over_case_variant() {
    let (pool, _dir) = test_pool().await;
    // monster "foo|PHB" sorts before spell "Foo|phb" by entity_type, so
    // without exact-first ordering the monster would win the CI query.
    sqlx::query(
        "INSERT INTO rules_entities (ruleset, entity_type, name, source, page_ref, hash_path, plain_text)
         VALUES ('2024','monster','foo','PHB','bestiary.html','bestiary.html#foo_phb','monster text')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO rules_entities (ruleset, entity_type, name, source, page_ref, hash_path, plain_text)
         VALUES ('2024','spell','Foo','phb','spells.html','spells.html#foo_phb','spell text')",
    )
    .execute(&pool)
    .await
    .unwrap();

    // CI query alone: exact (BINARY) name match sorts first.
    let ci = store::get_by_ref_ci(&pool, Ruleset::V2024, "Foo", "phb")
        .await
        .unwrap();
    assert_eq!(ci.len(), 2);
    assert_eq!(ci[0].entity_type, "spell", "exact-case row must win");
    assert_eq!(ci[0].hash_path, "spells.html#foo_phb");

    // The port tries exact get_by_ref first and only falls back to CI.
    let port = IndexRulesSearch::fts_only(pool.clone());
    let cit = port
        .resolve(Ruleset::V2024, "Foo", "phb")
        .await
        .unwrap()
        .expect("must resolve");
    assert_eq!(cit.hash_path, "spells.html#foo_phb", "exact match wins");
    assert_eq!(cit.name, "Foo");
    assert_eq!(cit.source, "phb");

    // A ref matching no exact row still resolves case-insensitively.
    let cit2 = port
        .resolve(Ruleset::V2024, "FOO", "PHB")
        .await
        .unwrap()
        .expect("CI fallback must resolve");
    assert!(
        cit2.hash_path == "bestiary.html#foo_phb" || cit2.hash_path == "spells.html#foo_phb",
        "got {}",
        cit2.hash_path
    );
}

#[tokio::test]
async fn index_rules_search_port_merges_fts_and_resolves_citations() {
    let (pool, _dir) = test_pool().await;
    let providers = vec![SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()];
    reindex(&pool, &providers, false).await.unwrap();
    let client = Arc::new(MockEmbedClient);
    let search = IndexRulesSearch::with_embeddings(
        pool.clone(),
        EmbeddingSearch {
            client,
            model: "mock-embed".into(),
        },
    );
    let chunks = search
        .search(Ruleset::V2024, "lumen step", 5)
        .await
        .unwrap();
    assert!(!chunks.is_empty());
    assert!(chunks[0].excerpt.len() <= dnd_companion_ai::prompt::MAX_CHUNK_EXCERPT_CHARS + 1);
    // resolve: case-insensitive, returns a citation with the persisted hash
    let cit = search
        .resolve(
            Ruleset::V2024,
            &chunks[0].name.to_lowercase(),
            &chunks[0].source.to_lowercase(),
        )
        .await
        .unwrap()
        .expect("citation resolves");
    assert_eq!(cit.hash_path, chunks[0].hash_path);
    assert_eq!(
        cit.docs_url(),
        format!("/docs/2024/{}", chunks[0].hash_path)
    );
    // unresolved → None (never a link)
    assert!(
        search
            .resolve(Ruleset::V2024, "No Such Spell", "XXX")
            .await
            .unwrap()
            .is_none()
    );
    // limit clamped to AI_SEARCH_LIMIT
    let many = search.search(Ruleset::V2024, "the", 200).await.unwrap();
    assert!(many.len() <= dnd_companion_index::AI_SEARCH_LIMIT as usize);
}

#[tokio::test]
async fn embed_against_wiremock_ollama() {
    // The writer talks to the LlmClient port; here the port is the real
    // Ollama impl against a wiremock server, proving the /api/embed
    // wiring end to end.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"embeddings":[[0.1,0.2,0.3],[0.4,0.5,0.6]]}"#),
        )
        .mount(&server)
        .await;
    let client = dnd_companion_ai::ollama::OllamaClient::new(
        url::Url::parse(&server.uri()).unwrap(),
        "m".into(),
        "embed-model".into(),
        std::time::Duration::from_secs(2),
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    let vecs = client.embed(&["a".into(), "b".into()]).await.unwrap();
    assert_eq!(vecs.len(), 2);
    assert_eq!(vecs[0], vec![0.1, 0.2, 0.3]);
}
