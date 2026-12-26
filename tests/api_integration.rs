use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use lascito::api::{build_router, AppState};
use lascito::auth::{generate_recovery_codes, hash_password};
use lascito::config::{load_or_create_master_key, Config};
use lascito::crypto::b64url_encode;
use lascito::db::open_and_migrate;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn build_test_app() -> (tempfile::TempDir, axum::Router, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::for_tests(dir.path());
    cfg.ensure_dirs().unwrap();
    let mk = Arc::new(load_or_create_master_key(&cfg.master_key_file).unwrap());
    let pool = open_and_migrate(&cfg.db_path).await.unwrap();
    let state = AppState::new(pool, cfg, mk);
    state.store.ensure_root().unwrap();
    let router = build_router(state.clone());
    (dir, router, state)
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        b = b.header("x-csrf-token", t);
    }
    let req = if let Some(val) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        b.body(Body::from(val.to_string())).unwrap()
    } else {
        b.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, headers, json_val)
}

fn extract_cookie(headers: &axum::http::HeaderMap) -> String {
    headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

fn build_multipart_body(
    boundary: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
    title: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n{title}\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

#[tokio::test]
async fn end_to_end_api_flows() {
    let (_dir, app, state) = build_test_app().await;

    // 1. Health & security headers
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert!(resp.headers().contains_key("content-security-policy"));

    // 2. Owner setup + CSRF check
    let (st, hdrs, val) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        None,
        Some(json!({
            "username": "nunzio",
            "email": "owner@example.com",
            "simulation_email": "sim@example.com",
            "password": "super-secret-password",
            "locale": "it"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_cookie(&hdrs);
    let csrf = val["csrf_token"].as_str().unwrap().to_string();

    // Missing CSRF rejected on mutating admin call
    let (st_no_csrf, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/arm",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_no_csrf, StatusCode::FORBIDDEN);

    // 3. Tier 1 recipient + letter + multi-chunk encrypted media + Range 206 + ZIP
    let (st, _, rec_val) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Elena",
            "email": "elena-real@example.com",
            "locale": "it",
            "security_tier": "silent_link",
            "intro_message": "Ciao Elena"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rec_id = rec_val["id"].as_str().unwrap().to_string();

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", rec_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Lettera",
            "payload": { "markdown": "# Ciao\nMessaggio di prova" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Upload 150 KB media (3 chunks of 64 KiB)
    let media_data: Vec<u8> = (0usize..150_000)
        .map(|i| (i.wrapping_mul(13) & 0xFF) as u8)
        .collect();
    let boundary = "LascitoBoundaryXYZ";
    let mp_body = build_multipart_body(
        boundary,
        "clip.bin",
        "application/octet-stream",
        &media_data,
        "Clip",
    );
    let mp_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/recipients/{}/media", rec_id))
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={}", boundary),
        )
        .body(Body::from(mp_body))
        .unwrap();
    let mp_resp = app.clone().oneshot(mp_req).await.unwrap();
    assert_eq!(mp_resp.status(), StatusCode::OK);
    let mp_json: Value =
        serde_json::from_slice(&mp_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let media_item_id = mp_json["item_id"].as_str().unwrap().to_string();

    // Preview token -> portal view + Range 206 cross-chunk + ZIP
    let (st, _, pv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/preview-token", rec_id),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let portal_tok = pv["token"].as_str().unwrap().to_string();

    let (st, _, portal_data) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{}", portal_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(portal_data["locked"], false);
    assert_eq!(portal_data["items"].as_array().unwrap().len(), 2);

    // Cross-chunk HTTP Range request (bytes 65500-65600)
    let range_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/portal/{}/media/{}",
            portal_tok, media_item_id
        ))
        .header(header::RANGE, "bytes=65500-65600")
        .body(Body::empty())
        .unwrap();
    let range_resp = app.clone().oneshot(range_req).await.unwrap();
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_resp.headers().get(header::CONTENT_RANGE).unwrap(),
        "bytes 65500-65600/150000"
    );
    let slice = range_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&slice[..], &media_data[65_500..=65_600]);

    // ZIP download
    let zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/portal/{}/download.zip", portal_tok))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    assert_eq!(
        zip_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/zip"
    );
    let zip_bytes = zip_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&zip_bytes[0..2], b"PK");

    // 4. Tier 2 Split-Channel recipient: locked until BOTH halves submitted
    let (st, _, t2) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Marco",
            "email": "marco-real@example.com",
            "security_tier": "split_channel",
            "part_b_hint": "Ticket in wallet"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let t2_id = t2["id"].as_str().unwrap().to_string();
    let part_a = t2["split_part_a"].as_str().unwrap().to_string();
    let part_b = t2["split_part_b"].as_str().unwrap().to_string();

    let (_, _, t2_pv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/preview-token", t2_id),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    let t2_tok = t2_pv["token"].as_str().unwrap();

    let (_, _, locked_portal) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{}", t2_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(locked_portal["locked"], true);
    assert_eq!(locked_portal["reason"], "split_channel_required");

    let (st, t2_hdrs, unlocked_portal) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/portal/{}/unlock", t2_tok),
        None,
        None,
        Some(json!({ "part_a": part_a, "part_b": part_b })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unlocked_portal["locked"], false);

    // Scoped HttpOnly cookie returned by /unlock authorizes ZIP download without headers
    let t2_unlock_cookie = extract_cookie(&t2_hdrs);
    let t2_zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/portal/{}/download.zip", t2_tok))
                .header(header::COOKIE, &t2_unlock_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(t2_zip_resp.status(), StatusCode::OK);
    let t2_zip_bytes = t2_zip_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&t2_zip_bytes[0..2], b"PK");

    // 5. Tier 3b Post-Quantum Hybrid X-Wing invite validation (1216 bytes)
    let (st, _, t3) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Giulia",
            "email": "giulia-real@example.com",
            "security_tier": "e2ee_invite_xwing"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let t3_id = t3["id"].as_str().unwrap();
    let (st, _, inv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/invite", t3_id),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let inv_tok = inv["invite_token"].as_str().unwrap();

    // Reject wrong pubkey size (32B plain X25519 rejected!)
    let (st_bad, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/invite/{}/accept", inv_tok),
        None,
        None,
        Some(json!({ "public_key": b64url_encode(&[0xAAu8; 32]) })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // Accept valid 1216-byte X-Wing public key
    let (st_ok, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/invite/{}/accept", inv_tok),
        None,
        None,
        Some(json!({ "public_key": b64url_encode(&vec![0xBBu8; 1216]) })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);

    // 6. Heartbeat client CRUD & Bearer ingestion
    let (st, _, hb) = send_json(
        &app,
        Method::POST,
        "/api/v1/heartbeats",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "name": "Home Assistant", "kind": "passive_automation" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hb_tok = hb["token"].as_str().unwrap();
    let hb_id = hb["id"].as_str().unwrap();

    // Arm switch first
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/arm",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let hb_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/heartbeat")
        .header(header::AUTHORIZATION, format!("Bearer {}", hb_tok))
        .body(Body::empty())
        .unwrap();
    let hb_resp = app.clone().oneshot(hb_req).await.unwrap();
    assert_eq!(hb_resp.status(), StatusCode::OK);

    // Revoke client -> 403
    send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/heartbeats/{}", hb_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "enabled": false })),
    )
    .await;
    let hb_rev = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/heartbeat")
        .header(header::AUTHORIZATION, format!("Bearer {}", hb_tok))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(hb_rev).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 7. Dry-Run Simulation isolation: only sim@example.com ever targeted!
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/simulation/start",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "send_emails": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for _ in 0..5 {
        let (st, _, _) = send_json(
            &app,
            Method::POST,
            "/api/v1/simulation/step",
            Some(&cookie),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (_, _, sim_status) = send_json(
        &app,
        Method::GET,
        "/api/v1/simulation",
        Some(&cookie),
        None,
        None,
    )
    .await;
    let msgs = sim_status["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 5);
    for m in msgs {
        assert_eq!(m["target_email"], "sim@example.com");
        assert!(m["subject"].as_str().unwrap().starts_with("[SIMULATION]"));
    }
    // Live switch remained ARMED, untouched by simulation!
    let (_, _, sw) = send_json(
        &app,
        Method::GET,
        "/api/v1/switch",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(sw["state"]["state"], "ARMED");

    // 8. DELIVERED_LOCKED read-only guard + emergency unlock with Recovery Code
    let (raw_codes, code_hashes) = generate_recovery_codes();
    sqlx::query(
        "UPDATE owner_account SET recovery_codes_hash_json = ?, password_hash = ? WHERE id = 1",
    )
    .bind(serde_json::to_string(&code_hashes).unwrap())
    .bind(hash_password("super-secret-password").unwrap())
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE switch_state SET state = 'DELIVERED_LOCKED', locked_at = 1700000000 WHERE id = 1",
    )
    .execute(&state.pool)
    .await
    .unwrap();

    let (st_locked, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/arm",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_locked, StatusCode::LOCKED);

    let (st_unlock, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/emergency-unlock",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "recovery_code": raw_codes[0] })),
    )
    .await;
    assert_eq!(st_unlock, StatusCode::OK);

    let (_, _, sw_after) = send_json(
        &app,
        Method::GET,
        "/api/v1/switch",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(sw_after["state"]["state"], "DRAFT");
}
