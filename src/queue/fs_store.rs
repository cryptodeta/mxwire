use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tracing::warn;
use uuid::Uuid;

use crate::queue::{
    DsnMetadata, EnqueueRequest, QueueError, QueueStats, QueueStatus, QueueStore, QueuedMessage,
};

/// Crash-safe local filesystem queue store.
///
/// Layout:
/// - `<root>/meta/<uuid>.json` — envelope metadata (written atomically via tmp + fsync + rename)
/// - `<root>/body/<uuid>.eml`  — raw RFC 5322 message payload (written atomically)
/// - `<root>/corrupt/`         — quarantined unparseable metadata files
/// - `<root>/tmp/`             — staging directory on the same filesystem for atomic renames
#[derive(Debug, Clone)]
pub struct FsQueueStore {
    root: PathBuf,
}

/// Alias for `FsQueueStore`.
pub type FsQueue = FsQueueStore;

impl FsQueueStore {
    /// Open or initialize a filesystem queue store at `root`.
    pub async fn open(root: impl AsRef<Path>) -> Result<Self, QueueError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("meta")).await?;
        fs::create_dir_all(root.join("body")).await?;
        fs::create_dir_all(root.join("corrupt")).await?;
        fs::create_dir_all(root.join("tmp")).await?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn meta_path(&self, id: Uuid) -> PathBuf {
        self.root.join("meta").join(format!("{id}.json"))
    }

    fn body_path(&self, id: Uuid) -> PathBuf {
        self.root.join("body").join(format!("{id}.eml"))
    }

    async fn atomic_write(&self, dest: &Path, bytes: &[u8]) -> Result<(), QueueError> {
        let tmp_name = format!("{}.tmp", Uuid::new_v4());
        let tmp_path = self.root.join("tmp").join(tmp_name);
        let mut file = fs::File::create(&tmp_path).await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
        drop(file);
        fs::rename(&tmp_path, dest).await?;
        Ok(())
    }

    async fn write_meta(&self, msg: &QueuedMessage) -> Result<(), QueueError> {
        let json = serde_json::to_vec_pretty(msg)?;
        self.atomic_write(&self.meta_path(msg.id), &json).await
    }
}

#[async_trait]
impl QueueStore for FsQueueStore {
    async fn enqueue(&self, req: EnqueueRequest) -> Result<QueuedMessage, QueueError> {
        self.enqueue_with_dsn(req, None).await
    }

    async fn enqueue_with_dsn(
        &self,
        req: EnqueueRequest,
        dsn: Option<DsnMetadata>,
    ) -> Result<QueuedMessage, QueueError> {
        let id = Uuid::new_v4();
        let now = Utc::now();
        let msg = QueuedMessage {
            id,
            sender: req.sender,
            recipients: req.recipients,
            status: QueueStatus::Active,
            attempts: 0,
            created_at: now,
            updated_at: now,
            next_attempt_at: now,
            size_bytes: req.body.len() as u64,
            last_error: None,
            client_ip: req.client_ip,
            auth_user: req.auth_user,
            dsn,
        };

        // Write body before metadata so a crash never leaves metadata pointing to a missing body.
        self.atomic_write(&self.body_path(id), &req.body).await?;
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn fetch_due(
        &self,
        now: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<QueuedMessage>, QueueError> {
        let mut items: Vec<QueuedMessage> = self
            .list()
            .await?
            .into_iter()
            .filter(|m| {
                matches!(m.status, QueueStatus::Active | QueueStatus::Deferred)
                    && m.next_attempt_at <= now
            })
            .collect();
        items.sort_by_key(|m| m.next_attempt_at);
        items.truncate(limit);
        Ok(items)
    }

    async fn get_metadata(&self, id: Uuid) -> Result<QueuedMessage, QueueError> {
        let path = self.meta_path(id);
        let bytes = fs::read(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                QueueError::NotFound(id)
            } else {
                QueueError::Io(e)
            }
        })?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn read_body(&self, id: Uuid) -> Result<Vec<u8>, QueueError> {
        let path = self.body_path(id);
        fs::read(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                QueueError::NotFound(id)
            } else {
                QueueError::Io(e)
            }
        })
    }

    async fn mark_in_flight(&self, id: Uuid) -> Result<QueuedMessage, QueueError> {
        let mut msg = self.get_metadata(id).await?;
        msg.status = QueueStatus::InFlight;
        msg.attempts += 1;
        msg.updated_at = Utc::now();
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn mark_deferred(
        &self,
        id: Uuid,
        next_attempt_at: DateTime<Utc>,
        reason: String,
    ) -> Result<QueuedMessage, QueueError> {
        let mut msg = self.get_metadata(id).await?;
        msg.status = QueueStatus::Deferred;
        msg.next_attempt_at = next_attempt_at;
        msg.last_error = Some(reason);
        msg.updated_at = Utc::now();
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn mark_delivered(&self, id: Uuid) -> Result<QueuedMessage, QueueError> {
        let mut msg = self.get_metadata(id).await?;
        msg.status = QueueStatus::Delivered;
        msg.last_error = None;
        msg.updated_at = Utc::now();
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn mark_bounced(&self, id: Uuid, reason: String) -> Result<QueuedMessage, QueueError> {
        let mut msg = self.get_metadata(id).await?;
        msg.status = QueueStatus::Bounced;
        msg.last_error = Some(reason);
        msg.updated_at = Utc::now();
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn mark_held(
        &self,
        id: Uuid,
        reason: Option<String>,
    ) -> Result<QueuedMessage, QueueError> {
        let mut msg = self.get_metadata(id).await?;
        msg.status = QueueStatus::Held;
        if reason.is_some() {
            msg.last_error = reason;
        }
        msg.updated_at = Utc::now();
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn release_held(&self, id: Uuid) -> Result<QueuedMessage, QueueError> {
        let mut msg = self.get_metadata(id).await?;
        let now = Utc::now();
        msg.status = QueueStatus::Active;
        msg.next_attempt_at = now;
        msg.updated_at = now;
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn mark_corrupt(&self, id: Uuid, reason: String) -> Result<QueuedMessage, QueueError> {
        let mut msg = self.get_metadata(id).await?;
        msg.status = QueueStatus::Corrupt;
        msg.last_error = Some(reason);
        msg.updated_at = Utc::now();
        self.write_meta(&msg).await?;
        Ok(msg)
    }

    async fn flush_deferred(&self) -> Result<usize, QueueError> {
        let now = Utc::now();
        let mut flushed = 0;
        for mut msg in self.list().await? {
            if msg.status == QueueStatus::Deferred {
                msg.status = QueueStatus::Active;
                msg.next_attempt_at = now;
                msg.updated_at = now;
                self.write_meta(&msg).await?;
                flushed += 1;
            }
        }
        Ok(flushed)
    }

    async fn delete(&self, id: Uuid) -> Result<(), QueueError> {
        let meta = self.meta_path(id);
        let body = self.body_path(id);
        if fs::try_exists(&meta).await? {
            fs::remove_file(&meta).await?;
        }
        if fs::try_exists(&body).await? {
            fs::remove_file(&body).await?;
        }
        Ok(())
    }

    async fn list(&self) -> Result<Vec<QueuedMessage>, QueueError> {
        let mut dir = fs::read_dir(self.root.join("meta")).await?;
        let mut out = Vec::new();
        while let Some(entry) = dir.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path).await?;
            match serde_json::from_slice::<QueuedMessage>(&bytes) {
                Ok(msg) => out.push(msg),
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "quarantining corrupt queue metadata");
                    if let Some(fname) = path.file_name() {
                        let _ = fs::rename(&path, self.root.join("corrupt").join(fname)).await;
                    }
                }
            }
        }
        out.sort_by_key(|m| m.created_at);
        Ok(out)
    }

    async fn stats(&self) -> Result<QueueStats, QueueError> {
        let mut stats = QueueStats::default();
        for msg in self.list().await? {
            stats.total_bytes += msg.size_bytes;
            match msg.status {
                QueueStatus::Active => stats.active += 1,
                QueueStatus::Deferred => stats.deferred += 1,
                QueueStatus::InFlight => stats.in_flight += 1,
                QueueStatus::Delivered => stats.delivered += 1,
                QueueStatus::Bounced => stats.bounced += 1,
                QueueStatus::Held => stats.held += 1,
                QueueStatus::Corrupt => stats.corrupt += 1,
            }
        }
        Ok(stats)
    }

    async fn recover_in_flight(&self) -> Result<usize, QueueError> {
        let mut recovered = 0;
        for mut msg in self.list().await? {
            if msg.status == QueueStatus::InFlight {
                msg.status = QueueStatus::Active;
                msg.updated_at = Utc::now();
                self.write_meta(&msg).await?;
                recovered += 1;
            }
        }
        Ok(recovered)
    }
}
