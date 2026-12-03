//! Read-only SharePoint Online connector using Microsoft Graph Delta API.
//!
//! Features:
//! - Entra ID OAuth2 client-credentials token acquisition with in-memory expiry caching.
//! - Incremental sync via `/sites/{site_id}/drives/{drive_id}/root/delta` following
//!   `@odata.nextLink` pagination and persisting `@odata.deltaLink`.
//! - Deleted item pruning (`deleted` facet -> `store.delete_source`).
//! - Site/library permission mapping to GLPI `(entities_id, groups, visibility)`.
//! - Mandatory secret redaction via [`crate::rag::chunk_text`] before storing chunks.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::acl::Visibility;
use crate::connectors::{ConnectorError, SyncReport};
use crate::rag::{ChunkStore, ChunkerConfig, SourceMetadata, chunk_text, sha256_hex, strip_html};

/// Default maximum file size downloaded from SharePoint (2 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Configuration for a read-only SharePoint Online document library source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePointSourceConfig {
    pub name: String,
    pub tenant_id: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    pub site_id: String,
    pub drive_id: String,
    pub entities_id: i64,
    #[serde(default)]
    pub groups: HashSet<i64>,
    #[serde(default = "default_visibility")]
    pub visibility: Visibility,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_graph_base_url")]
    pub graph_base_url: String,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_visibility() -> Visibility {
    Visibility::Internal
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}

fn default_graph_base_url() -> String {
    "https://graph.microsoft.com/v1.0".to_owned()
}

fn default_timeout_secs() -> u64 {
    30
}

impl SharePointSourceConfig {
    pub fn resolved_token_endpoint(&self) -> String {
        self.token_endpoint.clone().unwrap_or_else(|| {
            format!(
                "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                self.tenant_id
            )
        })
    }

    pub fn initial_delta_url(&self) -> String {
        format!(
            "{}/sites/{}/drives/{}/root/delta",
            self.graph_base_url.trim_end_matches('/'),
            self.site_id,
            self.drive_id
        )
    }
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    expires_in: u64,
}

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Debug, Deserialize)]
struct GraphDeltaPage {
    #[serde(default)]
    value: Vec<GraphDriveItem>,
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
    #[serde(rename = "@odata.deltaLink")]
    delta_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphDriveItem {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "webUrl")]
    web_url: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    file: Option<serde_json::Value>,
    #[serde(default)]
    deleted: Option<serde_json::Value>,
    #[serde(rename = "@microsoft.graph.downloadUrl")]
    download_url: Option<String>,
}

/// Read-only Microsoft Graph Delta API connector for SharePoint Online.
pub struct SharePointConnector {
    config: SharePointSourceConfig,
    http: Client,
    token_cache: Option<CachedToken>,
    delta_link: Option<String>,
}

impl SharePointConnector {
    pub fn new(config: SharePointSourceConfig) -> Self {
        let http = Client::builder()
            .user_agent("glpi-hive/0.1")
            .build()
            .expect("build reqwest client");
        Self {
            config,
            http,
            token_cache: None,
            delta_link: None,
        }
    }

    pub fn delta_link(&self) -> Option<&str> {
        self.delta_link.as_deref()
    }

    pub fn set_delta_link(&mut self, link: Option<String>) {
        self.delta_link = link;
    }

    fn source_id(&self, item_id: &str) -> String {
        format!("sharepoint:{}:{item_id}", self.config.name)
    }

    fn is_supported_filename(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        [".txt", ".md", ".csv", ".json", ".log", ".html", ".htm"]
            .iter()
            .any(|ext| lower.ends_with(ext))
    }

    async fn bearer_token(&mut self) -> Result<String, ConnectorError> {
        if let Some(cached) = &self.token_cache
            && Instant::now() < cached.expires_at
        {
            return Ok(cached.access_token.clone());
        }

        let secret = self
            .config
            .client_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConnectorError::Config("sharepoint client_secret must be configured".to_owned())
            })?;

        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", secret),
            ("scope", "https://graph.microsoft.com/.default"),
        ];

        let resp = self
            .http
            .post(self.config.resolved_token_endpoint())
            .timeout(Duration::from_secs(self.config.timeout_secs))
            .form(&form)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::Api { status, body });
        }

        let token: OAuthTokenResponse = resp.json().await?;
        let ttl_secs = token.expires_in.saturating_sub(60).max(10);
        self.token_cache = Some(CachedToken {
            access_token: token.access_token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl_secs),
        });

        Ok(token.access_token)
    }

    async fn download_item_bytes(
        &self,
        item: &GraphDriveItem,
        token: &str,
    ) -> Result<Vec<u8>, ConnectorError> {
        let (url, needs_auth) = if let Some(dl) = &item.download_url {
            (dl.clone(), false)
        } else {
            (
                format!(
                    "{}/sites/{}/drives/{}/items/{}/content",
                    self.config.graph_base_url.trim_end_matches('/'),
                    self.config.site_id,
                    self.config.drive_id,
                    item.id
                ),
                true,
            )
        };

        let mut req = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(self.config.timeout_secs));
        if needs_auth {
            req = req.bearer_auth(token);
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::Api { status, body });
        }
        Ok(resp.bytes().await?.to_vec())
    }

    /// Run an initial or incremental Microsoft Graph Delta sync into `store`.
    pub async fn sync(
        &mut self,
        store: &mut dyn ChunkStore,
        chunker: &ChunkerConfig,
    ) -> Result<SyncReport, ConnectorError> {
        let token = self.bearer_token().await?;
        let mut next_url = self
            .delta_link
            .clone()
            .unwrap_or_else(|| self.config.initial_delta_url());
        let mut report = SyncReport::default();

        loop {
            let resp = self
                .http
                .get(&next_url)
                .timeout(Duration::from_secs(self.config.timeout_secs))
                .bearer_auth(&token)
                .send()
                .await?;

            if !resp.status().is_success() {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                return Err(ConnectorError::Api { status, body });
            }

            let page: GraphDeltaPage = resp.json().await?;

            for item in page.value {
                let source_id = self.source_id(&item.id);

                if item.deleted.is_some() {
                    let removed = store.delete_source(&source_id)?;
                    if removed > 0 {
                        report.pruned_deleted += 1;
                    }
                    continue;
                }

                // Skip folders / non-file items.
                if item.file.is_none() {
                    continue;
                }

                report.scanned += 1;
                let name = item.name.as_deref().unwrap_or("untitled");

                if !Self::is_supported_filename(name) {
                    report.skipped_unsupported += 1;
                    continue;
                }

                if let Some(size) = item.size
                    && size > self.config.max_file_bytes
                {
                    report.skipped_too_large += 1;
                    continue;
                }

                let bytes = self.download_item_bytes(&item, &token).await?;
                if (bytes.len() as u64) > self.config.max_file_bytes {
                    report.skipped_too_large += 1;
                    continue;
                }

                let hash = sha256_hex(&bytes);
                let raw_text = String::from_utf8_lossy(&bytes);
                let text = if name.to_ascii_lowercase().ends_with(".html")
                    || name.to_ascii_lowercase().ends_with(".htm")
                {
                    strip_html(&raw_text)
                } else {
                    raw_text.into_owned()
                };

                let meta = SourceMetadata {
                    source_id: source_id.clone(),
                    title: name.to_owned(),
                    url_or_path: item.web_url.clone().unwrap_or_else(|| {
                        format!("sharepoint://{}/{}", self.config.drive_id, name)
                    }),
                    entities_id: self.config.entities_id,
                    groups: self.config.groups.clone(),
                    visibility: self.config.visibility,
                    content_hash: hash,
                };

                let chunks = chunk_text(&text, &meta, chunker)?;
                store.upsert_source(&source_id, chunks)?;
                report.indexed += 1;
            }

            if let Some(nl) = page.next_link {
                next_url = nl;
            } else {
                if let Some(dl) = page.delta_link {
                    self.delta_link = Some(dl);
                }
                break;
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::acl::AccessScope;
    use crate::rag::InMemoryChunkStore;

    #[tokio::test]
    async fn end_to_end_initial_sync_delta_sync_deletion_and_acl_against_mock_graph_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base = format!("http://{addr}");
        let token_hits = Arc::new(AtomicUsize::new(0));
        let token_hits_srv = token_hits.clone();
        let base_srv = base.clone();

        let server = tokio::spawn(async move {
            // Serve requests until the test completes.
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let Ok(n) = socket.read(&mut buf).await else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                let (status, content_type, body) = match path {
                    "/oauth/token" => {
                        token_hits_srv.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            "application/json",
                            r#"{"access_token":"mock-graph-token","expires_in":3600}"#.to_owned(),
                        )
                    }
                    "/v1.0/sites/site-1/drives/drive-1/root/delta" => (
                        "200 OK",
                        "application/json",
                        format!(
                            r#"{{
                                "value": [
                                    {{"id":"item-1","name":"onboarding.md","size":120,"file":{{}},"webUrl":"https://contoso.sharepoint.com/onboarding.md","@microsoft.graph.downloadUrl":"{base_srv}/dl/item-1"}},
                                    {{"id":"item-2","name":"legacy.txt","size":60,"file":{{}},"webUrl":"https://contoso.sharepoint.com/legacy.txt","@microsoft.graph.downloadUrl":"{base_srv}/dl/item-2"}}
                                ],
                                "@odata.deltaLink": "{base_srv}/v1.0/sites/site-1/drives/drive-1/root/delta?token=delta-2"
                            }}"#
                        ),
                    ),
                    "/v1.0/sites/site-1/drives/drive-1/root/delta?token=delta-2" => (
                        "200 OK",
                        "application/json",
                        format!(
                            r#"{{
                                "value": [
                                    {{"id":"item-2","deleted":{{"state":"deleted"}}}},
                                    {{"id":"item-3","name":"vpn.md","size":90,"file":{{}},"webUrl":"https://contoso.sharepoint.com/vpn.md","@microsoft.graph.downloadUrl":"{base_srv}/dl/item-3"}}
                                ],
                                "@odata.deltaLink": "{base_srv}/v1.0/sites/site-1/drives/drive-1/root/delta?token=delta-3"
                            }}"#
                        ),
                    ),
                    "/dl/item-1" => (
                        "200 OK",
                        "text/plain",
                        "Onboarding procedure for entity 7. api_key=sk-1234567890abcdef".to_owned(),
                    ),
                    "/dl/item-2" => (
                        "200 OK",
                        "text/plain",
                        "Legacy printer instructions to be deleted.".to_owned(),
                    ),
                    "/dl/item-3" => (
                        "200 OK",
                        "text/plain",
                        "WireGuard VPN renewal procedure for technicians.".to_owned(),
                    ),
                    _ => ("404 Not Found", "text/plain", "not found".to_owned()),
                };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let cfg = SharePointSourceConfig {
            name: "corp-kb".to_owned(),
            tenant_id: "tenant-1".to_owned(),
            client_id: "client-1".to_owned(),
            client_secret: Some("super-secret".to_owned()),
            site_id: "site-1".to_owned(),
            drive_id: "drive-1".to_owned(),
            entities_id: 7,
            groups: HashSet::from([30]),
            visibility: Visibility::Internal,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            graph_base_url: format!("{base}/v1.0"),
            token_endpoint: Some(format!("{base}/oauth/token")),
            timeout_secs: 5,
        };

        let mut connector = SharePointConnector::new(cfg);
        let mut store = InMemoryChunkStore::new();
        let chunker = ChunkerConfig::default();

        // 1. Initial sync indexes item-1 and item-2
        let r1 = connector
            .sync(&mut store, &chunker)
            .await
            .expect("initial sync");
        assert_eq!(r1.indexed, 2);
        assert_eq!(r1.pruned_deleted, 0);
        assert!(connector.delta_link().unwrap().contains("token=delta-2"));

        // 2. Incremental delta sync deletes item-2 and adds item-3 (reusing cached OAuth token!)
        let r2 = connector
            .sync(&mut store, &chunker)
            .await
            .expect("delta sync");
        assert_eq!(r2.indexed, 1);
        assert_eq!(r2.pruned_deleted, 1);
        assert!(connector.delta_link().unwrap().contains("token=delta-3"));
        assert_eq!(
            token_hits.load(Ordering::SeqCst),
            1,
            "OAuth2 token must be cached across syncs"
        );

        // 3. Authorized technician sees onboarding (redacted) and vpn, but NOT deleted legacy printer
        let allowed_scope = AccessScope {
            user_id: 1,
            entities: HashSet::from([7]),
            groups: HashSet::from([30]),
            can_see_private: false,
            is_technician: true,
        };
        let onboarding = store.search("onboarding", None, &allowed_scope, 5);
        assert_eq!(onboarding.len(), 1);
        assert!(
            !onboarding[0]
                .item
                .chunk
                .text
                .contains("sk-1234567890abcdef")
        );
        assert!(
            store
                .search("legacy printer", None, &allowed_scope, 5)
                .is_empty()
        );
        assert_eq!(
            store.search("WireGuard VPN", None, &allowed_scope, 5).len(),
            1
        );

        // 4. Unauthorized entity/group cannot see SharePoint chunks (ACL-before-LLM)
        let other_entity = AccessScope {
            user_id: 2,
            entities: HashSet::from([99]),
            groups: HashSet::from([30]),
            can_see_private: true,
            is_technician: true,
        };
        assert!(
            store
                .search("WireGuard VPN", None, &other_entity, 5)
                .is_empty()
        );

        server.abort();
    }
}
