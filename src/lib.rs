mod source;

use std::collections::BTreeSet;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use connectrpc::ErrorCode;
use crc_fast::{CrcAlgorithm, Digest as Crc};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use prokrust_connector_sdk::protocol::sha256_hex;
use prokrust_connector_sdk::wire::*;
use prokrust_connector_sdk::{
    AttemptContext, Failure, OriginalInput, OutputWriter, PartitionWriter, PartitionedSource,
    PlanDefinition, Result, SelectorSchemas, SourceDiscovery, make_selector, now,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use source::{
    MAX_BUCKET_BYTES, MAX_TOKEN_BYTES, Source, decode_json, metadata, source_unavailable,
};

pub const CAPABILITIES: &[&str] = &[
    "probe",
    "browse",
    "inspect",
    "original-files",
    "versioned-membership",
    "source-byte-budget",
    "staged-byte-budget",
    "source-request-budget",
];
pub const SELECTOR_SCHEMA: &str = include_str!("../descriptor/selector-v1.json");
pub const CONNECTION_SCHEMA: &str = include_str!("../descriptor/connection-v1.json");
const STORAGE_ENDPOINT: &str = "https://storage.googleapis.com/storage/v1/b";
const MAX_CURSOR_BYTES: usize = 4096;
const OBJECT_FIELDS: &str = "name,generation,metageneration,size,crc32c,contentEncoding";
const LIST_FIELDS: &str =
    "nextPageToken,prefixes,items(name,generation,metageneration,size,crc32c,contentEncoding)";
const PATH_ESCAPE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'%')
    .add(b'?')
    .add(b'#')
    .add(b'\\')
    .add(b'[')
    .add(b']')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'{')
    .add(b'}');

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    bucket: String,
    prefix: String,
    bucket_project_number: String,
    expected_service_account_email: String,
    #[serde(default)]
    auth_mode: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credentials_secret_ref: Option<SecretReference>,
}

#[derive(Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum AuthMode {
    #[default]
    ServiceAccountKey,
    Impersonation,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretReference {
    name: String,
}

#[derive(Clone, Copy, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
enum SelectionKind {
    Prefix,
    Object,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    kind: SelectionKind,
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bucket {
    name: String,
    project_number: String,
    time_created: String,
    #[serde(default)]
    versioning: Versioning,
}

#[derive(Default, Deserialize)]
struct Versioning {
    #[serde(default)]
    enabled: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Object {
    name: String,
    generation: String,
    metageneration: String,
    size: String,
    crc32c: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_encoding: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    #[serde(default)]
    items: Vec<Object>,
    #[serde(default)]
    prefixes: Vec<String>,
    next_page_token: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlanBinding {
    selection: Selection,
    bucket_created_at: String,
}

pub struct Gcs {
    config: Config,
    source: Source,
    bucket_url: Url,
}

impl Gcs {
    pub fn new(config: Config) -> Result<Self> {
        let schema = SelectorSchemas::new([("config-v1", CONNECTION_SCHEMA)])?;
        let serialized = serde_json::to_value(&config).map_err(|_| invalid_config())?;
        if schema
            .validate(&make_selector("config-v1", &serialized)?)
            .is_err()
            || !key_in_scope("", &config.prefix, true)
            || !positive(&config.bucket_project_number)
            || config
                .credentials_secret_ref
                .as_ref()
                .is_some_and(|reference| {
                    reference.name.starts_with("connector-")
                        || reference
                            .name
                            .starts_with("prokrust-connector-runtime-artifact-")
                })
        {
            return Err(invalid_config());
        }
        let mut bucket_url = Url::parse(STORAGE_ENDPOINT).expect("fixed GCS endpoint");
        bucket_url
            .path_segments_mut()
            .expect("HTTPS URL has path segments")
            .push(&config.bucket);
        Ok(Self {
            source: Source::new(&config)?,
            config,
            bucket_url,
        })
    }

    pub fn schemas() -> Result<SelectorSchemas> {
        SelectorSchemas::new([("v1", SELECTOR_SCHEMA)])
    }

    fn selection(&self, selector: &Selector) -> Result<Selection> {
        let value: Selection =
            serde_json::from_slice(&selector.canonical_json).map_err(|_| invalid_selection())?;
        if key_in_scope(
            &self.config.prefix,
            &value.path,
            value.kind == SelectionKind::Prefix,
        ) {
            Ok(value)
        } else {
            Err(invalid_selection())
        }
    }

    async fn bucket(&self, pinned: bool, context: &AttemptContext) -> Result<Bucket> {
        let request = self.source.get(self.bucket_url.clone()).query(&[(
            "fields",
            "name,projectNumber,timeCreated,versioning(enabled)",
        )]);
        let response = self
            .source
            .request(request, &self.config, pinned, context)
            .await?;
        let bucket: Bucket = decode_json(response, MAX_BUCKET_BYTES, context).await?;
        if bucket.name != self.config.bucket
            || bucket.project_number != self.config.bucket_project_number
            || bucket.time_created.is_empty()
        {
            return Err(Failure::new(
                ErrorCode::PermissionDenied,
                "SOURCE_IDENTITY_MISMATCH",
                "Google bucket does not match the admitted project and bucket identity",
            ));
        }
        Ok(bucket)
    }

    fn objects_url(&self, object: Option<&str>) -> Url {
        let mut url = self.bucket_url.clone();
        let mut segments = url
            .path_segments_mut()
            .expect("HTTPS URL has path segments");
        segments.push("o");
        if let Some(object) = object {
            segments.push(object);
        }
        drop(segments);
        url
    }

    async fn list(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        limit: u32,
        cursor: Option<&str>,
        context: &AttemptContext,
    ) -> Result<Page> {
        let mut request = self.source.get(self.objects_url(None)).query(&[
            ("prefix", prefix),
            ("fields", LIST_FIELDS),
            ("maxResults", &limit.to_string()),
        ]);
        if let Some(delimiter) = delimiter {
            request = request.query(&[("delimiter", delimiter)]);
        }
        if let Some(cursor) = cursor {
            request = request.query(&[("pageToken", cursor)]);
        }
        let response = self
            .source
            .request(request, &self.config, false, context)
            .await?;
        let page: Page = metadata(response, context).await?;
        if page.items.len() + page.prefixes.len() > limit as usize
            || page
                .next_page_token
                .as_deref()
                .is_some_and(|next| !valid_cursor(next) || Some(next) == cursor)
        {
            return Err(Failure::corrupted("invalid GCS object listing page"));
        }
        Ok(page)
    }

    async fn object(&self, path: &str, context: &AttemptContext) -> Result<Object> {
        let request = self
            .source
            .get(self.objects_url(Some(path)))
            .query(&[("fields", OBJECT_FIELDS)]);
        let response = self
            .source
            .request(request, &self.config, false, context)
            .await?;
        let object: Object = metadata(response, context).await?;
        if object.name != path {
            return Err(source_changed());
        }
        Ok(object)
    }

    fn source_identity(&self, binding: &PlanBinding) -> Result<String> {
        let locator = locator(&self.config.bucket, &binding.selection.path);
        let identity = serde_json_canonicalizer::to_vec(&(
            binding,
            &self.config.bucket_project_number,
            &self.config.expected_service_account_email,
        ))
        .map_err(|_| source_changed())?;
        Ok(format!("{locator}#source={}", sha256_hex(&identity)))
    }

    fn source_object(&self, binding: &PlanBinding, object: &Object, size: u64) -> SourceObject {
        let original_locator = locator(&self.config.bucket, &object.name);
        let source_id = sha256_hex(
            format!(
                "{}\0{}\0{original_locator}\0{}",
                self.config.bucket_project_number, binding.bucket_created_at, object.generation
            )
            .as_bytes(),
        );
        SourceObject {
            source_id,
            original_locator,
            version: object.generation.clone(),
            original_size_bytes: Some(size),
            ..Default::default()
        }
    }
}

#[async_trait]
impl SourceDiscovery for Gcs {
    async fn probe(&self, context: &AttemptContext) -> Result<ProbeConnectionResponse> {
        let bucket = self.bucket(false, context).await?;
        self.list(&self.config.prefix, None, 1, None, context)
            .await?;
        Ok(ProbeConnectionResponse {
            usable: bucket.versioning.enabled,
            diagnostics: if bucket.versioning.enabled {
                vec![]
            } else {
                vec![Diagnostic {
                    code: "SOURCE_VERSION_REQUIRED".into(),
                    field_path: "bucket".into(),
                    message: "enable Object Versioning to retain pinned Google object generations"
                        .into(),
                    ..Default::default()
                }]
            },
            ..Default::default()
        })
    }

    async fn browse(
        &self,
        parent: Option<&Selector>,
        page_size: u32,
        cursor: Bytes,
        context: &AttemptContext,
    ) -> Result<BrowseSourcesResponse> {
        let selection = parent.map(|parent| self.selection(parent)).transpose()?;
        if selection
            .as_ref()
            .is_some_and(|value| value.kind == SelectionKind::Object)
        {
            return Ok(BrowseSourcesResponse::default());
        }
        let prefix = selection
            .as_ref()
            .map_or(self.config.prefix.as_str(), |value| value.path.as_str());
        let cursor = match cursor.as_ref() {
            [] => None,
            bytes => {
                let cursor = std::str::from_utf8(bytes).map_err(|_| invalid_selection())?;
                if !valid_cursor(cursor) {
                    return Err(invalid_selection());
                }
                Some(cursor)
            }
        };
        self.bucket(false, context).await?;
        let page = self
            .list(prefix, Some("/"), page_size, cursor, context)
            .await?;
        let mut entries = Vec::new();
        for (path, kind, selectable) in page
            .prefixes
            .into_iter()
            .map(|path| (path, "prefix", true))
            .chain(page.items.into_iter().map(|object| {
                let selectable = object_format(&object).is_some();
                (object.name, "object", selectable)
            }))
        {
            if !key_in_scope(prefix, &path, kind == "prefix") {
                continue;
            }
            entries.push(SourceEntry {
                display_name: path
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or(&path)
                    .into(),
                category: kind.into(),
                selector: make_selector("v1", &json!({"kind": kind, "path": path}))?.into(),
                selectable,
                ..Default::default()
            });
        }
        Ok(BrowseSourcesResponse {
            entries,
            next_page_token: page.next_page_token.unwrap_or_default().into_bytes(),
            ..Default::default()
        })
    }

    async fn inspect(
        &self,
        selector: &Selector,
        context: &AttemptContext,
    ) -> Result<InspectSourceResponse> {
        let selection = self.selection(selector)?;
        self.bucket(false, context).await?;
        let page = match selection.kind {
            SelectionKind::Object => Page {
                items: vec![self.object(&selection.path, context).await?],
                ..Default::default()
            },
            SelectionKind::Prefix => self.list(&selection.path, None, 100, None, context).await?,
        };
        inspect_page(&selection, page)
    }
}

fn inspect_page(selection: &Selection, page: Page) -> Result<InspectSourceResponse> {
    let mut formats = BTreeSet::new();
    let mut bytes = 0u64;
    let mut objects = 0u64;
    for object in page.items {
        if !object.name.ends_with('/') {
            validate_scope(selection, &object)?;
            bytes = bytes
                .checked_add(parse_size(&object)?)
                .ok_or_else(|| Failure::corrupted("GCS size estimate overflow"))?;
            objects += 1;
            if let Some((format, _)) = object_format(&object) {
                formats.insert(format.to_owned());
            }
        }
    }
    let complete = page.next_page_token.is_none();
    Ok(InspectSourceResponse {
        detected_formats: formats.into_iter().collect(),
        metadata: SourceMetadata {
            estimated_bytes: complete.then_some(bytes),
            estimated_objects: complete.then_some(objects),
            basis: "gcs-live-object-metadata".into(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    })
}

#[async_trait]
impl PartitionedSource for Gcs {
    async fn plan(
        &self,
        input: &ExecutionInput,
        partitions: &mut PartitionWriter,
        context: &AttemptContext,
    ) -> Result<PlanDefinition> {
        let consistency = Consistency::VersionedMembership.into();
        if !input
            .planning_options
            .accepted_consistency
            .contains(&consistency)
        {
            return Err(Failure::new(
                ErrorCode::FailedPrecondition,
                "SOURCE_VIEW_UNSUPPORTED",
                "Google Cloud Storage listing provides versioned membership",
            ));
        }
        if !input.planning_options.projected_source_fields.is_empty() {
            return Err(Failure::invalid(
                "PROJECTION_UNSUPPORTED",
                "GCS original-file scans require complete source files",
            ));
        }
        let selection = self.selection(&input.selector)?;
        let bucket = self.bucket(false, context).await?;
        if !bucket.versioning.enabled {
            return Err(Failure::new(
                ErrorCode::FailedPrecondition,
                "SOURCE_VERSION_REQUIRED",
                "enable Object Versioning to retain pinned Google object generations",
            ));
        }
        let binding = PlanBinding {
            selection,
            bucket_created_at: bucket.time_created,
        };
        let mut digest = Sha256::new();
        digest.update(b"prokrust-gcs-membership-v1\0");
        let mut previous_key = None;
        let auth_bytes = match self.config.auth_mode {
            AuthMode::ServiceAccountKey => MAX_TOKEN_BYTES,
            AuthMode::Impersonation => {
                2 * prokrust_connector_sdk::google_source::MAX_TOKEN_RESPONSE_BYTES
            }
        };
        let mut cursor = None;
        loop {
            let page = match binding.selection.kind {
                SelectionKind::Object => Page {
                    items: vec![self.object(&binding.selection.path, context).await?],
                    ..Default::default()
                },
                SelectionKind::Prefix => {
                    self.list(
                        &binding.selection.path,
                        None,
                        1000,
                        cursor.as_deref(),
                        context,
                    )
                    .await?
                }
            };
            for object in page.items {
                if object.name.ends_with('/') {
                    continue;
                }
                validate_scope(&binding.selection, &object)?;
                if previous_key
                    .as_deref()
                    .is_some_and(|previous| previous >= object.name.as_str())
                {
                    return Err(source_changed());
                }
                let size = parse_size(&object)?;
                if !positive(&object.generation) || !positive(&object.metageneration) {
                    return Err(source_changed());
                }
                checksum(&object)?;
                if object_format(&object).is_none() {
                    return Err(Failure::invalid(
                        "SOURCE_FORMAT_UNSUPPORTED",
                        "GCS membership contains a file with unsupported format or compression",
                    ));
                }
                let descriptor =
                    serde_json_canonicalizer::to_vec(&object).map_err(|_| source_changed())?;
                digest.update((descriptor.len() as u64).to_be_bytes());
                digest.update(&descriptor);
                let estimate = size.saturating_add((MAX_BUCKET_BYTES + auth_bytes) as u64);
                partitions.append(descriptor, Some(estimate), None).await?;
                previous_key = Some(object.name);
            }
            cursor = page.next_page_token;
            if cursor.is_none() {
                break;
            }
        }
        let snapshot_descriptor = hex::encode(digest.finalize()).into_bytes();
        let source_identity = self.source_identity(&binding)?;
        let source_view = match input.planning_options.required_source_view.as_option() {
            Some(view)
                if view.consistency == consistency
                    && view.source_identity == source_identity
                    && view.snapshot_descriptor == snapshot_descriptor =>
            {
                view.clone()
            }
            Some(_) => return Err(source_changed()),
            None => SourceView {
                consistency,
                source_identity,
                snapshot_descriptor,
                resolved_at: now().into(),
                ..Default::default()
            },
        };
        Ok(PlanDefinition {
            source_view,
            output_kind: OutputKind::OriginalFiles,
            schema: None,
            max_parallelism: 1024,
            release_descriptor: serde_json_canonicalizer::to_vec(&binding)
                .map_err(|_| source_changed())?
                .into(),
            projected_source_fields: Vec::new(),
        })
    }

    async fn stage(
        &self,
        plan: &ScanPlan,
        partition: &Partition,
        output: &mut OutputWriter,
        context: &AttemptContext,
    ) -> Result<()> {
        let binding: PlanBinding =
            serde_json::from_slice(&plan.release_descriptor).map_err(|_| source_changed())?;
        let object: Object =
            serde_json::from_slice(&partition.read_descriptor).map_err(|_| source_changed())?;
        if !key_in_scope(
            &self.config.prefix,
            &binding.selection.path,
            binding.selection.kind == SelectionKind::Prefix,
        ) || self.source_identity(&binding)? != plan.source_view.source_identity
            || !positive(&object.generation)
            || !positive(&object.metageneration)
        {
            return Err(source_changed());
        }
        validate_scope(&binding.selection, &object)?;
        let size = parse_size(&object)?;
        let expected_crc = checksum(&object)?;
        let (format, compression) = object_format(&object).ok_or_else(source_changed)?;
        let bucket = self.bucket(true, context).await?;
        if bucket.time_created != binding.bucket_created_at {
            return Err(source_changed());
        }
        context.require_source_capacity(size)?;
        let request = self
            .source
            .get(self.objects_url(Some(&object.name)))
            .query(&[
                ("alt", "media"),
                ("generation", object.generation.as_str()),
                ("ifGenerationMatch", object.generation.as_str()),
                ("ifMetagenerationMatch", object.metageneration.as_str()),
            ])
            // Suppress GCS's gzip transcoding and preserve original bytes.
            .header(reqwest::header::ACCEPT_ENCODING, "gzip");
        let mut response = self
            .source
            .request(request, &self.config, true, context)
            .await?;
        if response
            .content_length()
            .is_some_and(|length| length != size)
        {
            return Err(source_changed());
        }
        let source = self.source_object(&binding, &object, size);
        output
            .original(
                OriginalInput { source, format: format.into(), compression: compression.into() },
                Box::pin(async_stream::try_stream! {
                    let mut crc = Crc::new(CrcAlgorithm::Crc32Iscsi);
                    let mut read = 0u64;
                    while let Some(chunk) = response.chunk().await.map_err(|_| source_unavailable())? {
                        context.source_bytes(chunk.len() as u64)?;
                        read = read.checked_add(chunk.len() as u64).ok_or_else(source_changed)?;
                        if read > size {
                            Err(source_changed())?;
                        }
                        crc.update(&chunk);
                        yield chunk;
                    }
                    if read != size || crc.finalize() != u64::from(expected_crc) {
                        Err(source_changed())?;
                    }
                }),
            )
            .await
    }

    async fn release(&self, _input: &ExecutionInput, _plan: Option<&ScanPlan>) -> Result<()> {
        // Pinned generations create no upstream resources.
        Ok(())
    }
}

fn key_in_scope(root: &str, key: &str, prefix: bool) -> bool {
    let stem = key.strip_suffix('/').unwrap_or(key);
    let canonical = key.len() <= 1024
        && !key.contains(['\0', '\\', '\n', '\r'])
        && (key.is_empty()
            || stem
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."));
    canonical
        && key.starts_with(root)
        && if prefix {
            key.is_empty() || key.ends_with('/')
        } else {
            !key.is_empty() && !key.ends_with('/')
        }
}

fn validate_scope(selection: &Selection, object: &Object) -> Result<()> {
    let valid = match selection.kind {
        SelectionKind::Prefix => key_in_scope(&selection.path, &object.name, false),
        SelectionKind::Object => selection.path == object.name,
    };
    if valid { Ok(()) } else { Err(source_changed()) }
}

fn valid_cursor(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_CURSOR_BYTES && !value.contains(char::is_control)
}

fn positive(value: &str) -> bool {
    value.as_bytes().first().is_some_and(|byte| *byte != b'0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

fn parse_size(object: &Object) -> Result<u64> {
    object.size.parse().map_err(|_| source_changed())
}

fn checksum(object: &Object) -> Result<u32> {
    let bytes = STANDARD
        .decode(&object.crc32c)
        .map_err(|_| source_changed())?;
    let bytes = bytes.try_into().map_err(|_| source_changed())?;
    Ok(u32::from_be_bytes(bytes))
}

fn locator(bucket: &str, key: &str) -> String {
    format!("gs://{bucket}/{}", utf8_percent_encode(key, PATH_ESCAPE))
}

fn object_format(object: &Object) -> Option<(&'static str, &'static str)> {
    let key = object.name.to_ascii_lowercase();
    let (stem, gzip_suffix) = key
        .strip_suffix(".gz")
        .map_or((key.as_str(), false), |stem| (stem, true));
    let gzip = match object.content_encoding.as_deref() {
        None | Some("identity") => gzip_suffix,
        Some(value) if value.eq_ignore_ascii_case("gzip") => true,
        _ => return None,
    };
    let format = match stem.rsplit_once('.')?.1 {
        "csv" => "csv",
        "tsv" => "tsv",
        "parquet" if !gzip => "parquet",
        _ => return None,
    };
    Some((format, if gzip { "gzip" } else { "none" }))
}

fn invalid_config() -> Failure {
    Failure::invalid(
        "SOURCE_CONFIG_INVALID",
        "invalid immutable GCS connection configuration",
    )
}

fn invalid_selection() -> Failure {
    Failure::invalid(
        "SELECTOR_INVALID",
        "GCS selector is outside the admitted prefix or has an invalid path",
    )
}

fn source_changed() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_CHANGED",
        "Google bucket or pinned object generation changed",
    )
}

fn source_not_found() -> Failure {
    Failure::new(
        ErrorCode::NotFound,
        "SOURCE_NOT_FOUND",
        "configured Google bucket or selected object is missing",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        serde_json::from_value(json!({
            "bucket": "test-data",
            "prefix": "tenant/",
            "bucketProjectNumber": "1234567890",
            "expectedServiceAccountEmail": "source@example-project.iam.gserviceaccount.com",
            "credentialsSecretRef": {"name": "source-credentials"}
        }))
        .unwrap()
    }

    #[test]
    fn source_authentication_modes_are_exclusive() {
        let mut settings = serde_json::to_value(config()).unwrap();
        settings["authMode"] = json!("impersonation");
        let source = |value| Gcs::new(serde_json::from_value(value).unwrap());
        assert!(
            source(settings.clone()).is_err(),
            "impersonation forbids a source Secret"
        );
        settings
            .as_object_mut()
            .unwrap()
            .remove("credentialsSecretRef");
        assert!(source(settings.clone()).is_ok());
        settings["authMode"] = json!("serviceAccountKey");
        assert!(
            source(settings).is_err(),
            "key authentication requires a source Secret"
        );
    }

    fn object(name: &str, generation: &str) -> Object {
        Object {
            name: name.into(),
            generation: generation.into(),
            metageneration: "1".into(),
            size: "9".into(),
            crc32c: "4waSgw==".into(),
            content_encoding: None,
        }
    }

    #[test]
    fn locators_and_pinned_source_identity_distinguish_generation_and_bucket_incarnation() {
        let source = Gcs::new(config()).unwrap();
        let name = "tenant/2026/file ?#%.csv.gz";
        let url = source.objects_url(Some(name));
        assert_eq!(
            url.as_str(),
            "https://storage.googleapis.com/storage/v1/b/test-data/o/tenant%2F2026%2Ffile%20%3F%23%25.csv.gz"
        );
        let mut binding = PlanBinding {
            selection: Selection {
                kind: SelectionKind::Object,
                path: name.into(),
            },
            bucket_created_at: "2026-01-01T00:00:00Z".into(),
        };
        let mut object = object(name, "123");
        let initial = source.source_object(&binding, &object, 9);
        let identity = source.source_identity(&binding).unwrap();
        assert_eq!(
            initial.original_locator,
            "gs://test-data/tenant/2026/file%20%3F%23%25.csv.gz"
        );
        assert_eq!(initial.version, "123");
        object.generation = "124".into();
        assert_ne!(
            source.source_object(&binding, &object, 9).source_id,
            initial.source_id
        );
        object.generation = "123".into();
        binding.bucket_created_at = "2026-01-02T00:00:00Z".into();
        assert_ne!(
            source.source_object(&binding, &object, 9).source_id,
            initial.source_id
        );
        assert_ne!(source.source_identity(&binding).unwrap(), identity);
    }

    #[test]
    fn selectors_require_a_canonical_path_inside_the_admitted_prefix() {
        let source = Gcs::new(config()).unwrap();
        for path in [
            "tenant-other/data.csv",
            "tenant/../data.csv",
            "tenant//data.csv",
            "tenant/",
        ] {
            let selector = make_selector("v1", &json!({"kind": "object", "path": path})).unwrap();
            assert!(source.selection(&selector).is_err(), "{path}");
        }
        assert!(!key_in_scope("tenant/", "tenant//", true));
        assert!(key_in_scope("tenant/", "tenant/new/", true));
        assert!(key_in_scope("tenant/", "tenant/new.csv", false));
    }

    #[test]
    fn inspection_marks_only_complete_estimates_and_detects_gzip_metadata() {
        let mut csv = object("tenant/data.csv", "123");
        csv.content_encoding = Some("gzip".into());
        assert_eq!(object_format(&csv), Some(("csv", "gzip")));
        assert!(object_format(&object("tenant/data.parquet.gz", "124")).is_none());
        let selection = Selection {
            kind: SelectionKind::Prefix,
            path: "tenant/".into(),
        };
        let page = Page {
            items: vec![csv],
            ..Default::default()
        };
        let response = inspect_page(&selection, page).unwrap();
        assert_eq!(response.detected_formats, ["csv"]);
        assert_eq!(response.metadata.estimated_bytes, Some(9));
        assert_eq!(response.metadata.estimated_objects, Some(1));
        let response = inspect_page(
            &selection,
            Page {
                next_page_token: Some("more".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(response.metadata.estimated_bytes, None);
        assert_eq!(response.metadata.estimated_objects, None);
    }

    #[test]
    fn object_checksums_use_the_gcs_big_endian_crc32c_representation() {
        let object = object("tenant/data.csv", "123");
        let mut crc = Crc::new(CrcAlgorithm::Crc32Iscsi);
        crc.update(b"1234");
        crc.update(b"56789");
        assert_eq!(crc.finalize(), u64::from(checksum(&object).unwrap()));
    }
}
