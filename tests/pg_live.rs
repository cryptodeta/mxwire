use mxwire::auth::{
    compute_cram_md5_digest, generate_cram_md5_challenge, hash_password_argon2id, AuthBackend,
    PgAuthBackend,
};
use sqlx::PgPool;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires live PostgreSQL via DATABASE_URL"]
async fn pg_auth_backend_live_migrations_and_queries() {
    let db_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set when running ignored PostgreSQL tests");

    let pool = PgPool::connect(&db_url)
        .await
        .expect("failed to connect to PostgreSQL");

    let backend = PgAuthBackend::new(pool.clone());
    backend
        .run_migrations()
        .await
        .expect("PgAuthBackend::run_migrations failed");

    let user = format!("pgtest-{}@example.com", Uuid::new_v4());
    let primary_pass = "Primary-Secret-42!";
    let active_app_pass = "App-Secret-Active-99!";
    let revoked_app_pass = "App-Secret-Revoked-00!";
    let cram_secret = "cram-shared-secret-xyz";

    let primary_hash = hash_password_argon2id(primary_pass).unwrap();
    let active_app_hash = hash_password_argon2id(active_app_pass).unwrap();
    let revoked_app_hash = hash_password_argon2id(revoked_app_pass).unwrap();

    sqlx::query(
        "INSERT INTO mailboxes (username, password_hash, cram_md5_secret, active) VALUES ($1, $2, $3, TRUE)",
    )
    .bind(&user)
    .bind(&primary_hash)
    .bind(cram_secret)
    .execute(&pool)
    .await
    .expect("insert mailbox failed");

    sqlx::query(
        "INSERT INTO app_passwords (id, mailbox_username, label, password_hash, active) VALUES ($1, $2, $3, $4, TRUE)",
    )
    .bind(Uuid::new_v4())
    .bind(&user)
    .bind("Thunderbird")
    .bind(&active_app_hash)
    .execute(&pool)
    .await
    .expect("insert active app_password failed");

    sqlx::query(
        "INSERT INTO app_passwords (id, mailbox_username, label, password_hash, active) VALUES ($1, $2, $3, $4, FALSE)",
    )
    .bind(Uuid::new_v4())
    .bind(&user)
    .bind("RevokedDevice")
    .bind(&revoked_app_hash)
    .execute(&pool)
    .await
    .expect("insert inactive app_password failed");

    // Primary password (case-insensitive username)
    assert!(backend
        .verify_password(&user.to_uppercase(), primary_pass)
        .await
        .unwrap());
    // Active app password
    assert!(backend
        .verify_password(&user, active_app_pass)
        .await
        .unwrap());
    // Revoked app password and wrong password rejected
    assert!(!backend
        .verify_password(&user, revoked_app_pass)
        .await
        .unwrap());
    assert!(!backend.verify_password(&user, "wrong-pass").await.unwrap());
    assert!(!backend
        .verify_password("nobody@example.com", primary_pass)
        .await
        .unwrap());

    // CRAM-MD5 challenge/response
    let challenge = generate_cram_md5_challenge("mx.pgtest.local");
    let digest = compute_cram_md5_digest(&challenge, cram_secret);
    assert!(backend
        .verify_cram_md5(&user, &challenge, &digest)
        .await
        .unwrap());
    assert!(!backend
        .verify_cram_md5(&user, &challenge, "00000000000000000000000000000000")
        .await
        .unwrap());

    // Cleanup test row (cascades app_passwords)
    sqlx::query("DELETE FROM mailboxes WHERE username = $1")
        .bind(&user)
        .execute(&pool)
        .await
        .expect("cleanup failed");
}
