use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use prokrust_connector_sdk::google_source::SourceImpersonation;
use prokrust_connector_sdk::{AttemptContext, Failure, Result};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls_pki_types::{PrivatePkcs8KeyDer, pem::PemObject};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;

use crate::{AuthMode, Config, source_changed, source_not_found};

const CREDENTIALS: &str = "/etc/prokrust/connector/source";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const STORAGE_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_only";
const MAX_CREDENTIAL_BYTES: u64 = 32 * 1024;
const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_TOKEN_BYTES: usize = 16 * 1024;
pub(crate) const MAX_BUCKET_BYTES: usize = 4 * 1024;

pub(crate) struct Source {
    http: Client,
    impersonation: Option<SourceImpersonation>,
    token: Mutex<Option<CachedToken>>,
}

struct CachedToken {
    secret_revision: PathBuf,
    value: String,
    refresh_at: Instant,
}

#[derive(Deserialize)]
struct CredentialFile {
    #[serde(rename = "type")]
    kind: String,
    client_email: String,
    private_key_id: String,
    private_key: String,
    token_uri: String,
    universe_domain: Option<String>,
}

#[derive(Serialize)]
struct Assertion<'a> {
    iss: &'a str,
    scope: &'static str,
    aud: &'static str,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
    token_type: String,
}

impl Source {
    pub fn new(config: &Config) -> Result<Self> {
        let http = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| source_unavailable())?;
        let impersonation = (config.auth_mode == AuthMode::Impersonation)
            .then(|| {
                SourceImpersonation::new(&config.expected_service_account_email, STORAGE_SCOPE)
            })
            .transpose()?;
        Ok(Self {
            http,
            impersonation,
            token: Mutex::new(None),
        })
    }

    pub fn get(&self, url: reqwest::Url) -> RequestBuilder {
        self.http.get(url)
    }

    pub async fn request(
        &self,
        request: RequestBuilder,
        config: &Config,
        pinned: bool,
        context: &AttemptContext,
    ) -> Result<Response> {
        let token = self.token(config, context).await?;
        send(request.bearer_auth(token), pinned, context).await
    }

    async fn token(&self, config: &Config, context: &AttemptContext) -> Result<String> {
        if let Some(source) = &self.impersonation {
            return source.token(context).await;
        }
        let root = Path::new(CREDENTIALS);
        let mut token = self.token.lock().await;
        // Kubernetes projects each Secret rotation through an atomic ..data link.
        // Open the same revision inspected for the cache key.
        let revision = tokio::fs::read_link(root.join("..data"))
            .await
            .map_err(|_| invalid_credentials())?;
        if revision.components().count() != 1
            || !matches!(revision.components().next(), Some(Component::Normal(_)))
        {
            return Err(invalid_credentials());
        }
        if let Some(cached) = token.as_ref()
            && cached.secret_revision == revision
            && Instant::now() < cached.refresh_at
        {
            return Ok(cached.value.clone());
        }

        let file = tokio::fs::File::open(root.join(&revision).join("service-account.json"))
            .await
            .map_err(|_| invalid_credentials())?;
        let mut bytes = Vec::new();
        file.take(MAX_CREDENTIAL_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| invalid_credentials())?;
        if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
            return Err(invalid_credentials());
        }
        let credentials = parse_credentials(&bytes, &config.expected_service_account_email)?;
        let started = Instant::now();
        let assertion = credentials.assertion()?;
        let response = send(
            self.http.post(TOKEN_ENDPOINT).form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ]),
            false,
            context,
        )
        .await?;
        let response: TokenResponse = decode_json(response, MAX_TOKEN_BYTES, context).await?;
        if response.access_token.is_empty()
            || !response.token_type.eq_ignore_ascii_case("bearer")
            || !(61..=3600).contains(&response.expires_in)
            || started.elapsed() >= Duration::from_secs(response.expires_in - 60)
        {
            return Err(invalid_credentials());
        }
        *token = Some(CachedToken {
            secret_revision: revision,
            value: response.access_token.clone(),
            refresh_at: started + Duration::from_secs(response.expires_in - 60),
        });
        Ok(response.access_token)
    }
}

impl CredentialFile {
    fn assertion(&self) -> Result<String> {
        let iat = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid_credentials())?
            .as_secs();
        let header = serde_json::to_vec(&serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
            "kid": self.private_key_id
        }))
        .map_err(|_| invalid_credentials())?;
        let claims = serde_json::to_vec(&Assertion {
            iss: &self.client_email,
            scope: STORAGE_SCOPE,
            aud: TOKEN_ENDPOINT,
            iat,
            exp: iat + 300,
        })
        .map_err(|_| invalid_credentials())?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims),
        );
        let pem = PrivatePkcs8KeyDer::from_pem_slice(self.private_key.as_bytes())
            .map_err(|_| invalid_credentials())?;
        let key =
            RsaKeyPair::from_pkcs8(pem.secret_pkcs8_der()).map_err(|_| invalid_credentials())?;
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut signature,
        )
        .map_err(|_| invalid_credentials())?;
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        ))
    }
}

fn parse_credentials(bytes: &[u8], expected_email: &str) -> Result<CredentialFile> {
    let credentials: CredentialFile =
        serde_json::from_slice(bytes).map_err(|_| invalid_credentials())?;
    if credentials.kind != "service_account"
        || credentials.token_uri != TOKEN_ENDPOINT
        || credentials
            .universe_domain
            .as_deref()
            .is_some_and(|domain| domain != "googleapis.com")
        || credentials.private_key_id.is_empty()
    {
        return Err(invalid_credentials());
    }
    if credentials.client_email != expected_email {
        return Err(Failure::new(
            connectrpc::ErrorCode::PermissionDenied,
            "SOURCE_IDENTITY_MISMATCH",
            "mounted credentials do not match the admitted Google service account",
        ));
    }
    Ok(credentials)
}

async fn send(request: RequestBuilder, pinned: bool, context: &AttemptContext) -> Result<Response> {
    context.source_request()?;
    let response = request.send().await.map_err(|_| source_unavailable())?;
    match response.status() {
        StatusCode::OK => Ok(response),
        StatusCode::NOT_FOUND if pinned => Err(source_changed()),
        StatusCode::NOT_FOUND => Err(source_not_found()),
        StatusCode::PRECONDITION_FAILED => Err(source_changed()),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(Failure::new(
            connectrpc::ErrorCode::PermissionDenied,
            "SOURCE_ACCESS_DENIED",
            "Google rejected the admitted credentials or resource scope",
        )),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT => Err(source_unavailable()),
        status if status.is_server_error() => Err(source_unavailable()),
        _ => Err(Failure::new(
            connectrpc::ErrorCode::FailedPrecondition,
            "SOURCE_REQUEST_REJECTED",
            "Google rejected the source request",
        )),
    }
}

pub(crate) async fn metadata<T: DeserializeOwned>(
    response: Response,
    context: &AttemptContext,
) -> Result<T> {
    decode_json(response, MAX_METADATA_BYTES, context).await
}

pub(crate) async fn decode_json<T: DeserializeOwned>(
    mut response: Response,
    limit: usize,
    context: &AttemptContext,
) -> Result<T> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| source_unavailable())? {
        context.source_bytes(chunk.len() as u64)?;
        if chunk.len() > limit - bytes.len() {
            return Err(Failure::new(
                connectrpc::ErrorCode::ResourceExhausted,
                "SOURCE_METADATA_LIMIT",
                "Google response exceeded the source metadata limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Failure::corrupted("invalid Google source metadata"))
}

fn invalid_credentials() -> Failure {
    Failure::new(
        connectrpc::ErrorCode::FailedPrecondition,
        "SOURCE_CREDENTIALS_UNAVAILABLE",
        "mounted Google service account credentials are invalid or unavailable",
    )
}

pub(crate) fn source_unavailable() -> Failure {
    Failure::unavailable(
        "SOURCE_UNAVAILABLE",
        "Google source request did not complete",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn source_credentials_reject_other_principals_and_token_hosts() {
        const EMAIL: &str = "source@project.iam.gserviceaccount.com";
        let mut input = json!({
            "type": "service_account",
            "client_email": EMAIL,
            "private_key_id": "fake-key-id",
            "private_key": "placeholder",
            "token_uri": TOKEN_ENDPOINT
        });
        let parse = |input: &serde_json::Value, email| {
            parse_credentials(&serde_json::to_vec(input).unwrap(), email)
        };
        assert!(parse(&input, EMAIL).is_ok());
        assert!(parse(&input, "other@project.iam.gserviceaccount.com").is_err());
        input["token_uri"] = json!("https://untrusted.example/token");
        assert!(parse(&input, EMAIL).is_err());
    }
}
