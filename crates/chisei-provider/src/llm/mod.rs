pub mod anthropic;
pub mod ollama;
pub mod openai;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::env;
use std::pin::Pin;
use std::time::Duration;
use tracing::{Instrument, warn};

use crate::content::{ContentChatRequest, ContentKind, validate_resolved_part};
use futures_util::{Stream, StreamExt, stream};

const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_READ_TIMEOUT_SECS: u64 = 60;
const DEFAULT_POOL_IDLE_TIMEOUT_SECS: u64 = 90;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 120;
pub(crate) const MAX_PROVIDER_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Accumulates raw stream bytes and yields complete SSE events as text.
/// Bytes are decoded only once an event is complete, so a multi-byte UTF-8
/// character split across network chunks arrives intact. Events end at
/// `\n\n` or `\r\n\r\n`, whichever comes first.
#[derive(Default)]
pub(super) struct SseFrames(Vec<u8>);

impl SseFrames {
    pub(super) fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Removes and returns the next complete event, if one is buffered.
    pub(super) fn next_event(&mut self) -> Option<String> {
        let (index, delimiter) = self.0.windows(2).enumerate().find_map(|(i, pair)| {
            if pair == b"\n\n" {
                Some((i, 2))
            } else if pair == b"\r\n" && self.0[i + 2..].starts_with(b"\r\n") {
                Some((i, 4))
            } else {
                None
            }
        })?;
        let event = String::from_utf8_lossy(&self.0[..index]).into_owned();
        self.0.drain(..index + delimiter);
        Some(event)
    }

    /// The unterminated tail left when the stream ends.
    pub(super) fn tail(&self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}

#[cfg(test)]
mod sse_frames_tests {
    use super::SseFrames;

    #[test]
    fn multibyte_character_split_across_chunks_arrives_intact() {
        let body = "data: 日本\n\n".as_bytes();
        // Split inside the 3-byte "日".
        let split = "data: ".len() + 1;
        let mut frames = SseFrames::default();
        frames.push(&body[..split]);
        assert_eq!(frames.next_event(), None);
        frames.push(&body[split..]);
        assert_eq!(frames.next_event().as_deref(), Some("data: 日本"));
        assert!(frames.tail().is_empty());
    }

    #[test]
    fn crlf_events_are_split_incrementally() {
        let mut frames = SseFrames::default();
        frames.push(b"data: a\r\n\r\ndata: b\r\n\r\ndata: c");
        assert_eq!(frames.next_event().as_deref(), Some("data: a"));
        assert_eq!(frames.next_event().as_deref(), Some("data: b"));
        assert_eq!(frames.next_event(), None);
        assert_eq!(frames.tail(), "data: c");
    }
}

pub(super) fn event_data_values(event: &str) -> Vec<String> {
    let mut values = Vec::new();
    for line in event.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(value) = line.strip_prefix("data:") {
            values.push(value.trim_start().to_string());
        }
    }
    values
}

pub(super) fn ensure_declared_response_size(
    content_length: Option<u64>,
    context: &str,
) -> Result<(), String> {
    ensure_declared_size_within(content_length, context, MAX_PROVIDER_RESPONSE_BYTES)
}

fn ensure_declared_size_within(
    content_length: Option<u64>,
    context: &str,
    limit: usize,
) -> Result<(), String> {
    if content_length.is_some_and(|length| length > limit as u64) {
        Err(format!(
            "{context} exceeded the {limit} byte response limit"
        ))
    } else {
        Ok(())
    }
}

pub(crate) async fn read_bounded_response(
    response: reqwest::Response,
    context: &str,
) -> Result<Vec<u8>, String> {
    read_response_within(response, context, MAX_PROVIDER_RESPONSE_BYTES).await
}

/// Read the whole body, failing as soon as it would exceed `limit` bytes.
pub(super) async fn read_response_within(
    response: reqwest::Response,
    context: &str,
    limit: usize,
) -> Result<Vec<u8>, String> {
    ensure_declared_size_within(response.content_length(), context, limit)?;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| classify_reqwest_error(context, error))?;
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(format!(
                "{context} exceeded the {limit} byte response limit"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod response_limit_tests {
    use super::{MAX_PROVIDER_RESPONSE_BYTES, ensure_declared_response_size, event_data_values};

    #[test]
    fn rejects_declared_provider_responses_above_the_limit() {
        let error = ensure_declared_response_size(
            Some(MAX_PROVIDER_RESPONSE_BYTES as u64 + 1),
            "provider response",
        )
        .unwrap_err();
        assert!(error.contains("exceeded"));
        ensure_declared_response_size(
            Some(MAX_PROVIDER_RESPONSE_BYTES as u64),
            "provider response",
        )
        .unwrap();
    }

    #[test]
    fn event_data_values_keeps_data_lines_and_strips_cr() {
        assert_eq!(
            event_data_values("event: message\r\ndata: {\"ok\":true}\r\ndata: [DONE]\r\n"),
            vec!["{\"ok\":true}".to_string(), "[DONE]".to_string()]
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpTimeouts {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub request_timeout: Duration,
}

impl HttpTimeouts {
    pub fn from_env() -> Self {
        Self {
            connect_timeout: duration_env(
                "LLM_HTTP_CONNECT_TIMEOUT_SECS",
                DEFAULT_CONNECT_TIMEOUT_SECS,
            ),
            read_timeout: duration_env("LLM_HTTP_READ_TIMEOUT_SECS", DEFAULT_READ_TIMEOUT_SECS),
            pool_idle_timeout: duration_env(
                "LLM_HTTP_POOL_IDLE_TIMEOUT_SECS",
                DEFAULT_POOL_IDLE_TIMEOUT_SECS,
            ),
            request_timeout: duration_env(
                "LLM_HTTP_REQUEST_TIMEOUT_SECS",
                DEFAULT_REQUEST_TIMEOUT_SECS,
            ),
        }
    }

    /// Provider HTTP client. It never follows redirects: a provider origin,
    /// including an operator-allowlisted customer-hosted one, cannot bounce
    /// control-plane traffic or its bearer credential to another URL (#1188).
    #[expect(
        clippy::expect_used,
        reason = "fails only when the TLS backend cannot start; no provider call works then"
    )]
    pub fn client(self) -> reqwest::Client {
        self.client_builder()
            .build()
            .expect("valid reqwest timeout configuration")
    }

    pub fn gateway_client(self) -> reqwest::Client {
        self.client()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the one place that sets the provider client policy"
    )]
    fn client_builder(self) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .connect_timeout(self.connect_timeout)
            .read_timeout(self.read_timeout)
            .pool_idle_timeout(self.pool_idle_timeout)
            .redirect(reqwest::redirect::Policy::none())
    }
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            read_timeout: Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS),
            pool_idle_timeout: Duration::from_secs(DEFAULT_POOL_IDLE_TIMEOUT_SECS),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }
}

fn duration_env(key: &str, default_secs: u64) -> Duration {
    match env::var(key) {
        Ok(value) => match value.trim().parse::<u64>() {
            Ok(secs) if secs > 0 => Duration::from_secs(secs),
            Ok(_) => {
                warn!(key, default_secs, "zero timeout is invalid; using default");
                Duration::from_secs(default_secs)
            }
            Err(err) => {
                warn!(key, value = %value, default_secs, error = %err, "invalid timeout; using default");
                Duration::from_secs(default_secs)
            }
        },
        Err(_) => Duration::from_secs(default_secs),
    }
}

pub(crate) fn classify_reqwest_error(context: &str, err: reqwest::Error) -> String {
    if err.is_timeout() {
        format!("{context} timed out: {err}")
    } else {
        format!("{context} failed: {err}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: String,
    pub tool_call_id: String,
    pub tool_calls: Vec<ToolCall>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub args: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub model: String,
    pub system: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDef>,
    pub max_tokens: i32,
    /// Internal execution intent. Public LLM/gateway requests leave this disabled;
    /// governed native execution may opt into provider-owned breakpoint placement.
    pub prompt_cache: PromptCacheIntent,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SamplingOptions {
    pub temperature_millis: Option<u32>,
    pub top_p_millionths: Option<u32>,
    pub seed: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PromptCacheIntent {
    pub enabled: bool,
    /// Messages before this index are stable conversation history. The
    /// remaining messages contain current, governed request context.
    pub cacheable_message_count: usize,
}

#[derive(Debug, Clone)]
pub struct ChatResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub stop_reason: String,
    pub cache_read_input_tokens: i32,
    pub cache_creation_input_tokens: i32,
}

#[derive(Debug, Clone)]
pub struct ChatStreamChunk {
    pub content_delta: String,
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub stop_reason: String,
    pub done: bool,
    pub cache_read_input_tokens: i32,
    pub cache_creation_input_tokens: i32,
}

impl ChatStreamChunk {
    pub fn from_response(resp: ChatResponse) -> Self {
        Self {
            content_delta: resp.content.clone(),
            content: resp.content,
            tool_calls: resp.tool_calls,
            input_tokens: resp.input_tokens,
            output_tokens: resp.output_tokens,
            stop_reason: resp.stop_reason,
            done: true,
            cache_read_input_tokens: resp.cache_read_input_tokens,
            cache_creation_input_tokens: resp.cache_creation_input_tokens,
        }
    }
}

pub type ChatStream = Pin<Box<dyn Stream<Item = Result<ChatStreamChunk, String>> + Send>>;

#[derive(Debug)]
pub enum ProviderError {
    Precondition(String),
    Unavailable(String),
    Upstream(String),
}

const PRECONDITION_ERROR_PREFIX: &str = "chisei-provider-error:precondition:";
const UNAVAILABLE_ERROR_PREFIX: &str = "chisei-provider-error:unavailable:";

pub fn encode_provider_error(error: ProviderError) -> String {
    match error {
        ProviderError::Precondition(message) => format!("{PRECONDITION_ERROR_PREFIX}{message}"),
        ProviderError::Unavailable(message) => format!("{UNAVAILABLE_ERROR_PREFIX}{message}"),
        ProviderError::Upstream(message) => message,
    }
}

pub fn decode_provider_error(error: String) -> ProviderError {
    if let Some(message) = error.strip_prefix(PRECONDITION_ERROR_PREFIX) {
        ProviderError::Precondition(message.to_string())
    } else if let Some(message) = error.strip_prefix(UNAVAILABLE_ERROR_PREFIX) {
        ProviderError::Unavailable(message.to_string())
    } else {
        ProviderError::Upstream(error)
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Precondition(message) | Self::Unavailable(message) | Self::Upstream(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for ProviderError {}

impl From<String> for ProviderError {
    fn from(message: String) -> Self {
        Self::Upstream(message)
    }
}

#[async_trait::async_trait]
pub trait Provider: Send + Sync {
    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, String>;

    /// Additive provider-neutral bounded content path. Providers must override
    /// this method explicitly; unsupported content never falls back to text.
    async fn content_chat(&self, _req: &ContentChatRequest) -> Result<ChatResponse, String> {
        Err(encode_provider_error(ProviderError::Precondition(
            "provider does not implement bounded content input".into(),
        )))
    }

    async fn content_chat_stream(&self, req: &ContentChatRequest) -> Result<ChatStream, String> {
        let resp = self.content_chat(req).await?;
        Ok(Box::pin(stream::once(async move {
            Ok(ChatStreamChunk::from_response(resp))
        })))
    }

    /// Additive provider-neutral sampling path used by governed stochastic
    /// evaluation. Existing callers and providers retain `chat` unchanged.
    async fn chat_with_sampling(
        &self,
        req: &ChatRequest,
        sampling: SamplingOptions,
    ) -> Result<ChatResponse, String> {
        if sampling != SamplingOptions::default() {
            return Err("provider does not implement explicit sampling controls".into());
        }
        self.chat(req).await
    }

    async fn chat_stream(&self, req: &ChatRequest) -> Result<ChatStream, String> {
        let resp = self.chat(req).await?;
        Ok(Box::pin(stream::once(async move {
            Ok(ChatStreamChunk::from_response(resp))
        })))
    }
}

struct ResolvedModelProvider {
    inner: Box<dyn Provider>,
    /// Route provider id, reported as the GenAI provider name.
    provider: String,
    upstream_model: String,
    canonical_model: String,
    registry_state_path: Option<std::path::PathBuf>,
    /// The request-scoped hosted profile this provider was built from. The
    /// persisted registry never holds it, so capability re-checks add it back.
    hosted_profile: Option<crate::provider_profile::ProviderProfile>,
}

#[async_trait::async_trait]
impl Provider for ResolvedModelProvider {
    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, String> {
        self.chat_with_sampling(req, SamplingOptions::default())
            .await
    }

    async fn chat_with_sampling(
        &self,
        req: &ChatRequest,
        sampling: SamplingOptions,
    ) -> Result<ChatResponse, String> {
        self.enforce_current_capabilities(req, false)
            .await
            .map_err(encode_provider_error)?;
        let mut request = req.clone();
        request.model.clone_from(&self.upstream_model);
        let span = self.genai_span();
        traced_response(
            &span,
            self.inner
                .chat_with_sampling(&request, sampling)
                .instrument(span.clone())
                .await,
        )
    }

    async fn content_chat(&self, req: &ContentChatRequest) -> Result<ChatResponse, String> {
        self.enforce_current_content_capabilities(req, false)
            .await
            .map_err(encode_provider_error)?;
        let mut request = req.clone();
        request.model.clone_from(&self.upstream_model);
        let span = self.genai_span();
        traced_response(
            &span,
            self.inner
                .content_chat(&request)
                .instrument(span.clone())
                .await,
        )
    }

    async fn content_chat_stream(&self, req: &ContentChatRequest) -> Result<ChatStream, String> {
        self.enforce_current_content_capabilities(req, true)
            .await
            .map_err(encode_provider_error)?;
        let mut request = req.clone();
        request.model.clone_from(&self.upstream_model);
        let span = self.genai_span();
        traced_stream(
            span.clone(),
            self.inner
                .content_chat_stream(&request)
                .instrument(span)
                .await,
        )
    }

    async fn chat_stream(&self, req: &ChatRequest) -> Result<ChatStream, String> {
        self.enforce_current_capabilities(req, true)
            .await
            .map_err(encode_provider_error)?;
        let mut request = req.clone();
        request.model.clone_from(&self.upstream_model);
        let span = self.genai_span();
        traced_stream(
            span.clone(),
            self.inner.chat_stream(&request).instrument(span).await,
        )
    }
}

/// Record a finished call's usage, finish reason, or error class on its span.
fn traced_response(
    span: &tracing::Span,
    result: Result<ChatResponse, String>,
) -> Result<ChatResponse, String> {
    match &result {
        Ok(response) => {
            crate::genai::record_usage(
                span,
                response.input_tokens.into(),
                response.output_tokens.into(),
            );
            crate::genai::record_finish_reason(span, &response.stop_reason);
        }
        Err(error) => crate::genai::record_error(span, crate::genai::provider_error_type(error)),
    }
    result
}

/// Keep the span open for the life of the stream and record the terminal
/// chunk or the first error on it.
fn traced_stream(
    span: tracing::Span,
    result: Result<ChatStream, String>,
) -> Result<ChatStream, String> {
    let stream = match result {
        Ok(stream) => stream,
        Err(error) => {
            crate::genai::record_error(&span, crate::genai::provider_error_type(&error));
            return Err(error);
        }
    };
    Ok(Box::pin(stream.inspect(move |item| match item {
        Ok(chunk) if chunk.done => {
            crate::genai::record_usage(
                &span,
                chunk.input_tokens.into(),
                chunk.output_tokens.into(),
            );
            crate::genai::record_finish_reason(&span, &chunk.stop_reason);
        }
        Ok(_) => {}
        Err(error) => crate::genai::record_error(&span, crate::genai::provider_error_type(error)),
    })))
}

impl ResolvedModelProvider {
    fn genai_span(&self) -> tracing::Span {
        crate::genai::client_span(&self.provider, &self.upstream_model, None)
    }

    async fn enforce_current_capabilities(
        &self,
        request: &ChatRequest,
        streaming: bool,
    ) -> Result<(), ProviderError> {
        let mut registry =
            crate::provider_resolution::snapshot_for_execution(self.registry_state_path.as_deref())
                .await
                .map_err(ProviderError::Unavailable)?;
        if let Some(hosted) = &self.hosted_profile {
            registry
                .profiles
                .retain(|profile| profile.provider != hosted.provider);
            registry.profiles.push(hosted.clone());
        }
        let resolved = registry
            .resolve_model(&self.canonical_model)
            .map_err(ProviderError::Precondition)?;
        let capabilities = registry
            .effective_profile(&resolved.provider)
            .ok_or_else(|| {
                ProviderError::Precondition(format!(
                    "provider profile {:?} is not registered",
                    resolved.provider
                ))
            })?
            .capabilities;
        enforce_chat_capabilities(request, streaming, &capabilities)
            .map_err(ProviderError::Precondition)
    }

    async fn enforce_current_content_capabilities(
        &self,
        request: &ContentChatRequest,
        streaming: bool,
    ) -> Result<(), ProviderError> {
        let mut registry =
            crate::provider_resolution::snapshot_for_execution(self.registry_state_path.as_deref())
                .await
                .map_err(ProviderError::Unavailable)?;
        if let Some(hosted) = &self.hosted_profile {
            registry
                .profiles
                .retain(|profile| profile.provider != hosted.provider);
            registry.profiles.push(hosted.clone());
        }
        let resolved = registry
            .resolve_model(&self.canonical_model)
            .map_err(ProviderError::Precondition)?;
        let capabilities = registry
            .effective_profile(&resolved.provider)
            .ok_or_else(|| {
                ProviderError::Precondition(format!(
                    "provider profile {:?} is not registered",
                    resolved.provider
                ))
            })?
            .capabilities;
        enforce_content_capabilities(request, streaming, &capabilities)
            .map_err(ProviderError::Precondition)
    }
}

fn enforce_chat_capabilities(
    request: &ChatRequest,
    streaming: bool,
    capabilities: &crate::provider_profile::ProviderCapabilities,
) -> Result<(), String> {
    let requirements = crate::provider_profile::CapabilityRequirements {
        streaming,
        tools: !request.tools.is_empty()
            || request
                .messages
                .iter()
                .any(|message| !message.tool_calls.is_empty() || !message.tool_call_id.is_empty()),
        modalities: vec!["text".into()],
        max_output_tokens: (request.max_tokens > 0).then_some(request.max_tokens as u64),
        ..Default::default()
    };
    let missing = requirements.unsupported_by(capabilities);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "provider cannot preserve required capabilities: {}",
            missing.join(", ")
        ))
    }
}

fn enforce_content_capabilities(
    request: &ContentChatRequest,
    streaming: bool,
    capabilities: &crate::provider_profile::ProviderCapabilities,
) -> Result<(), String> {
    let mut modalities = Vec::new();
    for part in request.messages.iter().flat_map(|message| &message.parts) {
        validate_resolved_part(part)?;
        let modality = part.descriptor.kind.modality().to_string();
        if !modalities.contains(&modality) {
            modalities.push(modality);
        }
    }
    if modalities.is_empty() {
        return Err("content request requires at least one accepted resolved part".into());
    }
    if request
        .messages
        .iter()
        .flat_map(|message| &message.parts)
        .any(|part| {
            matches!(
                part.descriptor.kind,
                ContentKind::Audio | ContentKind::Document
            )
        })
    {
        return Err("provider does not support audio or document content input".into());
    }
    let requirements = crate::provider_profile::CapabilityRequirements {
        streaming,
        tools: !request.tools.is_empty()
            || request
                .messages
                .iter()
                .any(|message| !message.tool_calls.is_empty() || !message.tool_call_id.is_empty()),
        modalities,
        max_output_tokens: (request.max_tokens > 0).then_some(request.max_tokens as u64),
        ..Default::default()
    };
    let missing = requirements.unsupported_by(capabilities);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "provider cannot preserve required content capabilities: {}",
            missing.join(", ")
        ))
    }
}

/// Resolve a model name to the appropriate provider.
pub fn resolve(
    model: &str,
    anthropic_key: Option<&str>,
    openai_key: Option<&str>,
    ollama_url: &str,
    native_url: Option<&str>,
) -> Result<Box<dyn Provider>, String> {
    let registry = crate::provider_profile::provider_registry_snapshot();
    resolve_with_registry(
        model,
        &registry,
        None,
        anthropic_key,
        openai_key,
        ollama_url,
        native_url,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_with_registry(
    model: &str,
    registry: &crate::provider_profile::ProviderRegistry,
    registry_state_path: Option<&std::path::Path>,
    anthropic_key: Option<&str>,
    openai_key: Option<&str>,
    ollama_url: &str,
    native_url: Option<&str>,
) -> Result<Box<dyn Provider>, String> {
    resolve_with_registry_and_provider_credential(
        model,
        registry,
        registry_state_path,
        anthropic_key,
        openai_key,
        ollama_url,
        native_url,
        None,
    )
}

/// Resolve a provider while allowing a credential already selected by an
/// authenticated server-side resolver to override process-wide provider keys.
///
/// The override is deliberately untyped secret material scoped to the provider
/// selected by `model`; it is never returned by this module or attached to
/// receipts and diagnostics.
#[allow(clippy::too_many_arguments)]
pub fn resolve_with_registry_and_provider_credential(
    model: &str,
    registry: &crate::provider_profile::ProviderRegistry,
    registry_state_path: Option<&std::path::Path>,
    anthropic_key: Option<&str>,
    openai_key: Option<&str>,
    ollama_url: &str,
    native_url: Option<&str>,
    provider_credential: Option<&str>,
) -> Result<Box<dyn Provider>, String> {
    let resolved = registry.resolve_model(model)?;
    let endpoint = execution_endpoint(&resolved, registry, ollama_url, native_url)?;
    let inner: Box<dyn Provider> = match resolved.provider.as_str() {
        "anthropic" => {
            let key = provider_credential
                .or(anthropic_key)
                .ok_or("ANTHROPIC_API_KEY not set")?;
            Box::new(anthropic::Anthropic::new(key))
        }
        "openai" => {
            let key = provider_credential
                .or(openai_key)
                .ok_or("OPENAI_API_KEY not set")?;
            Box::new(openai::OpenAI::new(key, Some(&endpoint)))
        }
        "ollama" | "native" => Box::new(openai::OpenAI::new("", Some(&endpoint))),
        "xai" | "meta" => {
            let key_env = registry
                .effective_profile(&resolved.provider)
                .and_then(|profile| profile.endpoint.api_key_env)
                .ok_or_else(|| format!("provider {:?} has no API key source", resolved.provider))?;
            let process_key = std::env::var(&key_env)
                .ok()
                .filter(|value| !value.trim().is_empty());
            let key = provider_credential
                .or(process_key.as_deref())
                .ok_or_else(|| format!("{key_env} not set"))?;
            Box::new(openai::OpenAI::new(key, Some(&endpoint)))
        }
        provider if crate::provider_profile::is_hosted_provider(provider) => {
            // A hosted route authenticates only with the credential its
            // profile references; process-wide provider keys never apply.
            let key = provider_credential
                .ok_or_else(|| format!("hosted route {provider:?} credential unavailable"))?;
            Box::new(openai::OpenAI::new(key, Some(&endpoint)))
        }
        provider => return Err(format!("unsupported provider {provider:?}")),
    };
    let hosted_profile = crate::provider_profile::is_hosted_provider(&resolved.provider)
        .then(|| registry.effective_profile(&resolved.provider))
        .flatten();
    Ok(Box::new(ResolvedModelProvider {
        inner,
        provider: resolved.provider,
        upstream_model: resolved.upstream_model,
        canonical_model: resolved.canonical_model,
        registry_state_path: registry_state_path.map(std::path::Path::to_path_buf),
        hosted_profile,
    }))
}

/// The gateway a native call egresses through when the gateway, not this
/// process, holds the provider key (ADR 0152, #2700).
#[derive(Clone, Copy)]
pub struct GatewayEgress<'a> {
    /// Gateway origin; a trailing `/v1` is accepted and stripped.
    pub base_url: &'a str,
    /// Gateway client key this process presents as an ordinary principal.
    pub key: &'a str,
}

impl GatewayEgress<'_> {
    /// Origin the provider clients append their API paths to.
    pub fn origin(&self) -> &str {
        openai_compatible_api_root(self.base_url)
    }
}

/// Providers whose request shape the gateway serves for native egress.
pub fn gateway_serves_provider(provider: &str) -> bool {
    matches!(provider, "openai" | "anthropic")
}

/// Resolve `model` to a provider client that sends its request to the gateway
/// with the gateway key. The request keeps the provider's own shape, so the
/// gateway routes it and swaps in the provider key it holds.
pub fn resolve_through_gateway(
    model: &str,
    registry: &crate::provider_profile::ProviderRegistry,
    registry_state_path: Option<&std::path::Path>,
    gateway: GatewayEgress<'_>,
) -> Result<Box<dyn Provider>, String> {
    let resolved = registry.resolve_model(model)?;
    let inner: Box<dyn Provider> = match resolved.provider.as_str() {
        "anthropic" => Box::new(anthropic::Anthropic::with_base_url_and_timeouts(
            gateway.key,
            gateway.origin(),
            HttpTimeouts::from_env(),
        )),
        "openai" => Box::new(openai::OpenAI::new(gateway.key, Some(gateway.origin()))),
        provider => {
            return Err(format!(
                "provider {provider:?} cannot egress through the gateway"
            ));
        }
    };
    Ok(Box::new(ResolvedModelProvider {
        inner,
        provider: resolved.provider,
        upstream_model: resolved.upstream_model,
        canonical_model: resolved.canonical_model,
        registry_state_path: registry_state_path.map(std::path::Path::to_path_buf),
        hosted_profile: None,
    }))
}

/// Base URL a call for `resolved` reaches. Provider construction and enterprise model
/// admission both use it, so admission sees the endpoint that receives the prompt.
pub fn execution_endpoint(
    resolved: &crate::provider_profile::ResolvedProviderModel,
    registry: &crate::provider_profile::ProviderRegistry,
    ollama_url: &str,
    native_url: Option<&str>,
) -> Result<String, String> {
    match resolved.provider.as_str() {
        "anthropic" => Ok(anthropic::ANTHROPIC_BASE_URL.into()),
        "openai" => Ok(openai::OPENAI_BASE_URL.into()),
        "ollama" => Ok(ollama_url.into()),
        "native" => native_url.map(Into::into).ok_or_else(|| {
            format!(
                "NATIVE_LLM_URL not set for model {:?}",
                resolved.requested_model
            )
        }),
        "xai" | "meta" => {
            let profile = registry
                .effective_profile(&resolved.provider)
                .ok_or_else(|| {
                    format!("provider profile {:?} is unavailable", resolved.provider)
                })?;
            let base_url = std::env::var(&profile.endpoint.base_url_env)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .or(profile.endpoint.default_base_url)
                .ok_or_else(|| {
                    format!(
                        "{} not set for provider {:?}",
                        profile.endpoint.base_url_env, resolved.provider
                    )
                })?;
            Ok(openai_compatible_api_root(&base_url).into())
        }
        provider if crate::provider_profile::is_hosted_provider(provider) => registry
            .effective_profile(provider)
            .and_then(|profile| profile.endpoint.default_base_url)
            .ok_or_else(|| format!("hosted route {provider:?} is unavailable")),
        provider => Err(format!("unsupported provider {provider:?}")),
    }
}

fn openai_compatible_api_root(base_url: &str) -> &str {
    let base_url = base_url.trim_end_matches('/');
    base_url.strip_suffix("/v1").unwrap_or(base_url)
}

pub fn provider_name(model: &str) -> &'static str {
    // A hosted-shaped id is a hosted route whether or not this request's
    // registry can resolve it, so it never reads as an unknown provider that
    // generic routing may replace (#1184).
    if crate::provider_profile::hosted_provider_of(model).is_some() {
        return "hosted";
    }
    match crate::provider_resolution::provider_id(model).as_deref() {
        Ok("anthropic") => "anthropic",
        Ok("openai") => "openai",
        Ok("ollama") => "ollama",
        Ok("native") => "native",
        Ok("xai") => "xai",
        Ok("meta") => "meta",
        Ok(provider) if crate::provider_profile::is_hosted_provider(provider) => "hosted",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest as _;
    use std::sync::{Arc, Mutex};

    #[test]
    fn hosted_routes_use_only_their_referenced_credential() {
        let registry =
            crate::provider_profile::ProviderRegistry::built_in().with_hosted_endpoints(&[
                crate::provider_profile::HostedEndpoint {
                    name: "acme".into(),
                    origin: "https://models.example.com".into(),
                    model_patterns: vec!["acme-*".into()],
                    artifact_digest: None,
                },
            ]);
        let resolve = |credential| {
            resolve_with_registry_and_provider_credential(
                "hosted.acme/acme-1",
                &registry,
                None,
                Some("process-anthropic-key"),
                Some("process-openai-key"),
                "http://127.0.0.1:11434",
                None,
                credential,
            )
        };
        let Err(error) = resolve(None) else {
            panic!("a hosted route must not fall back to process provider keys");
        };
        assert!(error.contains("credential unavailable"), "{error}");
        assert!(resolve(Some("hosted-secret")).is_ok());
        // Hosted-shaped ids classify structurally, even outside an extension.
        assert_eq!(provider_name("hosted.acme/acme-1"), "hosted");
        assert_eq!(provider_name("hosted.Bad/acme-1"), "unknown");
    }

    #[test]
    fn hosted_openai_compatible_urls_use_an_api_root() {
        assert_eq!(
            openai_compatible_api_root("https://api.x.ai/v1"),
            "https://api.x.ai"
        );
        assert_eq!(
            openai_compatible_api_root("https://example.test/v1/"),
            "https://example.test"
        );
        assert_eq!(
            openai_compatible_api_root("https://example.test/openai"),
            "https://example.test/openai"
        );
    }

    #[test]
    fn authenticated_provider_credential_replaces_missing_process_key() {
        let registry = crate::provider_profile::ProviderRegistry::built_in();
        let provider = resolve_with_registry_and_provider_credential(
            "openai/gpt-5.5",
            &registry,
            None,
            None,
            None,
            "http://127.0.0.1:11434",
            None,
            Some("synthetic-tenant-key"),
        );
        assert!(provider.is_ok());

        let missing = resolve_with_registry_and_provider_credential(
            "openai/gpt-5.5",
            &registry,
            None,
            None,
            None,
            "http://127.0.0.1:11434",
            None,
            None,
        );
        let missing = match missing {
            Ok(_) => panic!("provider resolved without any credential"),
            Err(error) => error,
        };
        assert_eq!(missing, "OPENAI_API_KEY not set");
    }

    struct CapturingProvider(Arc<Mutex<String>>);

    #[async_trait::async_trait]
    impl Provider for CapturingProvider {
        async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, String> {
            *self.0.lock().unwrap() = request.model.clone();
            Ok(ChatResponse {
                content: String::new(),
                tool_calls: Vec::new(),
                input_tokens: 0,
                output_tokens: 0,
                stop_reason: "stop".into(),
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            })
        }
    }

    /// Upstream model only the GenAI span test uses; the capture keeps only
    /// spans for it, so concurrently running tests do not interfere.
    const GENAI_TEST_MODEL: &str = "genai-span-test-model";

    /// Fields of `gen_ai.client` spans for [`GENAI_TEST_MODEL`], in creation
    /// order. Installed once as the process-global subscriber: a thread-scoped
    /// one races the global callsite-interest cache against other tests.
    #[derive(Default)]
    struct GenAiSpans {
        active: std::collections::HashMap<u64, usize>,
        spans: Vec<std::collections::BTreeMap<String, String>>,
    }

    struct GenAiSpanLayer(&'static Mutex<GenAiSpans>);

    #[derive(Default)]
    struct FieldMap(std::collections::BTreeMap<String, String>);

    impl tracing::field::Visit for FieldMap {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().into(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().into(), value.into());
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for GenAiSpanLayer {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            id: &tracing::span::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attrs.metadata().name() != "gen_ai.client" {
                return;
            }
            let mut fields = FieldMap::default();
            attrs.record(&mut fields);
            if fields.0.get("gen_ai.request.model").map(String::as_str) != Some(GENAI_TEST_MODEL) {
                return;
            }
            let mut capture = self.0.lock().unwrap();
            let index = capture.spans.len();
            capture.spans.push(fields.0);
            capture.active.insert(id.into_u64(), index);
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut capture = self.0.lock().unwrap();
            if let Some(&index) = capture.active.get(&id.into_u64()) {
                let mut fields = FieldMap::default();
                values.record(&mut fields);
                capture.spans[index].extend(fields.0);
            }
        }

        fn on_close(&self, id: tracing::span::Id, _: tracing_subscriber::layer::Context<'_, S>) {
            // Span ids are reused after close.
            self.0.lock().unwrap().active.remove(&id.into_u64());
        }
    }

    fn genai_span_capture() -> &'static Mutex<GenAiSpans> {
        use tracing_subscriber::layer::SubscriberExt as _;
        static CAPTURE: std::sync::OnceLock<&'static Mutex<GenAiSpans>> =
            std::sync::OnceLock::new();
        CAPTURE.get_or_init(|| {
            let capture: &'static _ = Box::leak(Box::default());
            tracing::subscriber::set_global_default(
                tracing_subscriber::registry().with(GenAiSpanLayer(capture)),
            )
            .expect("no other global subscriber in the provider test binary");
            capture
        })
    }

    struct ScriptedProvider {
        fail: bool,
    }

    #[async_trait::async_trait]
    impl Provider for ScriptedProvider {
        async fn chat(&self, _: &ChatRequest) -> Result<ChatResponse, String> {
            if self.fail {
                return Err("HTTP 500: upstream echoed SECRET-PROMPT".into());
            }
            Ok(ChatResponse {
                content: "SECRET-COMPLETION".into(),
                tool_calls: Vec::new(),
                input_tokens: 7,
                output_tokens: 3,
                stop_reason: "end_turn".into(),
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            })
        }
    }

    #[tokio::test]
    async fn every_resolved_call_exports_a_content_free_genai_span() {
        let capture = genai_span_capture();
        tracing::callsite::rebuild_interest_cache();
        let provider = |fail| ResolvedModelProvider {
            inner: Box::new(ScriptedProvider { fail }),
            provider: "anthropic".into(),
            upstream_model: GENAI_TEST_MODEL.into(),
            canonical_model: "anthropic/claude-sonnet-4-5".into(),
            registry_state_path: None,
            hosted_profile: None,
        };
        let request = ChatRequest {
            model: "anthropic/claude-sonnet-4-5".into(),
            system: "SECRET-PROMPT".into(),
            messages: Vec::new(),
            tools: Vec::new(),
            max_tokens: 1,
            prompt_cache: Default::default(),
        };

        crate::genai::with_operation_id("op-genai-1".into(), provider(false).chat(&request))
            .await
            .unwrap();
        let chunks: Vec<_> = provider(false)
            .chat_stream(&request)
            .await
            .unwrap()
            .collect()
            .await;
        assert_eq!(chunks.len(), 1);
        provider(true).chat(&request).await.unwrap_err();

        let spans = capture.lock().unwrap().spans.clone();
        assert_eq!(spans.len(), 3, "one span per provider call: {spans:?}");
        for span in &spans[..2] {
            assert_eq!(span["otel.kind"], "client");
            assert_eq!(span["otel.name"], format!("chat {GENAI_TEST_MODEL}"));
            assert_eq!(span["gen_ai.operation.name"], "chat");
            assert_eq!(span["gen_ai.provider.name"], "anthropic");
            assert_eq!(span["gen_ai.request.model"], GENAI_TEST_MODEL);
            assert_eq!(span["gen_ai.usage.input_tokens"], "7");
            assert_eq!(span["gen_ai.usage.output_tokens"], "3");
            assert_eq!(span["gen_ai.response.finish_reasons"], "end_turn");
            assert!(!span.contains_key("error.type"));
        }
        assert_eq!(spans[0]["sekai.operation_id"], "op-genai-1");
        assert_eq!(spans[2]["error.type"], "upstream_error");
        assert_eq!(spans[2]["otel.status_code"], "ERROR");
        let leaked: Vec<_> = spans
            .iter()
            .flat_map(|span| span.values())
            .filter(|value| value.contains("SECRET"))
            .collect();
        assert!(leaked.is_empty(), "content reached span fields: {leaked:?}");
    }

    #[tokio::test]
    async fn resolved_provider_strips_anthropic_route_prefix_before_upstream() {
        let captured = Arc::new(Mutex::new(String::new()));
        let provider = ResolvedModelProvider {
            inner: Box::new(CapturingProvider(captured.clone())),
            provider: "anthropic".into(),
            upstream_model: "claude-sonnet-4-5".into(),
            canonical_model: "anthropic/claude-sonnet-4-5".into(),
            registry_state_path: None,
            hosted_profile: None,
        };
        provider
            .chat(&ChatRequest {
                model: "anthropic/claude-sonnet-4-5".into(),
                system: String::new(),
                messages: Vec::new(),
                tools: Vec::new(),
                max_tokens: 1,
                prompt_cache: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(*captured.lock().unwrap(), "claude-sonnet-4-5");
    }

    #[tokio::test]
    async fn resolved_provider_blocks_disabled_tools_before_contact() {
        let captured = Arc::new(Mutex::new(String::new()));
        let provider = ResolvedModelProvider {
            inner: Box::new(CapturingProvider(captured.clone())),
            provider: "anthropic".into(),
            upstream_model: "mistral".into(),
            canonical_model: "native/mistral".into(),
            registry_state_path: None,
            hosted_profile: None,
        };
        let error = provider
            .chat(&ChatRequest {
                model: "native/mistral".into(),
                system: String::new(),
                messages: Vec::new(),
                tools: vec![ToolDef {
                    name: "read".into(),
                    description: String::new(),
                    input_schema: serde_json::json!({"type":"object"}),
                }],
                max_tokens: 1,
                prompt_cache: Default::default(),
            })
            .await
            .unwrap_err();

        assert!(error.to_string().contains("tools"));
        assert!(captured.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn resolved_provider_blocks_unsupported_image_before_contact() {
        let captured = Arc::new(Mutex::new(String::new()));
        let provider = ResolvedModelProvider {
            inner: Box::new(CapturingProvider(captured.clone())),
            provider: "anthropic".into(),
            upstream_model: "mistral".into(),
            canonical_model: "native/mistral".into(),
            registry_state_path: None,
            hosted_profile: None,
        };
        let payload = b"png";
        let error = provider
            .content_chat(&crate::content::ContentChatRequest {
                model: "native/mistral".into(),
                system: String::new(),
                messages: vec![crate::content::ContentMessage {
                    role: "user".into(),
                    parts: vec![crate::content::ResolvedContentPart {
                        descriptor: crate::content::ContentDescriptor {
                            part_id: "image-1".into(),
                            kind: crate::content::ContentKind::Image,
                            media_type: "image/png".into(),
                            byte_length: payload.len() as u64,
                            sha256_digest: format!("sha256:{:x}", sha2::Sha256::digest(payload)),
                            reference: "fixture:image-1".into(),
                            provenance: crate::content::ContentProvenance {
                                source: "fixture".into(),
                                source_id: "provider-capability".into(),
                                source_version: "v1".into(),
                                observed_at_ms: 1,
                            },
                            disclosure_state: crate::content::DisclosureState::Accepted,
                            disclosure_reason: String::new(),
                        },
                        payload: crate::content::ResolvedPayload::Bytes(payload.to_vec()),
                    }],
                    tool_call_id: String::new(),
                    tool_calls: Vec::new(),
                }],
                tools: Vec::new(),
                max_tokens: 1,
            })
            .await
            .unwrap_err();

        assert!(error.contains("modality:image"));
        assert!(captured.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn resolved_provider_preserves_streaming_tools_through_default_adapter() {
        let captured = Arc::new(Mutex::new(String::new()));
        let provider = ResolvedModelProvider {
            inner: Box::new(CapturingProvider(captured.clone())),
            provider: "anthropic".into(),
            upstream_model: "gpt-5.5".into(),
            canonical_model: "openai/gpt-5.5".into(),
            registry_state_path: None,
            hosted_profile: None,
        };
        let mut stream = provider
            .chat_stream(&ChatRequest {
                model: "openai/gpt-5.5".into(),
                system: String::new(),
                messages: Vec::new(),
                tools: vec![ToolDef {
                    name: "read".into(),
                    description: String::new(),
                    input_schema: serde_json::json!({"type":"object"}),
                }],
                max_tokens: 1,
                prompt_cache: Default::default(),
            })
            .await
            .expect("provider supports streaming tools");
        let terminal = stream
            .next()
            .await
            .expect("terminal chunk")
            .expect("successful terminal chunk");

        assert!(terminal.done);
        assert_eq!(*captured.lock().unwrap(), "gpt-5.5");
    }

    #[test]
    fn streaming_tool_history_does_not_request_new_tool_emission() {
        let request = ChatRequest {
            model: "openai/gpt-5.5".into(),
            system: String::new(),
            messages: vec![Message {
                role: "tool".into(),
                content: "done".into(),
                tool_call_id: "call_1".into(),
                tool_calls: Vec::new(),
            }],
            tools: Vec::new(),
            max_tokens: 1,
            prompt_cache: Default::default(),
        };
        let capabilities = crate::provider_profile::ProviderRegistry::built_in()
            .profile("openai")
            .unwrap()
            .capabilities
            .clone();

        assert!(enforce_chat_capabilities(&request, true, &capabilities).is_ok());
    }

    #[tokio::test]
    async fn resolved_provider_refreshes_registry_before_contact() {
        let directory = std::env::temp_dir().join(format!(
            "sekai-direct-provider-registry-refresh-{}",
            uuid::Uuid::new_v4()
        ));
        let registry_path = directory.join("registry.json");
        crate::provider_profile::refresh_provider_registry(&registry_path).unwrap();
        std::fs::remove_file(&registry_path).unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let provider = ResolvedModelProvider {
            inner: Box::new(CapturingProvider(captured.clone())),
            provider: "anthropic".into(),
            upstream_model: "gpt-5.5".into(),
            canonical_model: "openai/gpt-5.5".into(),
            registry_state_path: Some(registry_path),
            hosted_profile: None,
        };

        let error = provider
            .chat(&ChatRequest {
                model: "openai/gpt-5.5".into(),
                system: String::new(),
                messages: Vec::new(),
                tools: Vec::new(),
                max_tokens: 1,
                prompt_cache: Default::default(),
            })
            .await
            .unwrap_err();

        assert!(matches!(
            decode_provider_error(error),
            ProviderError::Unavailable(_)
        ));
        assert!(captured.lock().unwrap().is_empty());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn provider_name_uses_registry_namespace_rules() {
        assert_eq!(provider_name("openai/gpt-5.5"), "openai");
        assert_eq!(provider_name("anthropic/claude-sonnet-4"), "anthropic");
        assert_eq!(provider_name("native/mistral"), "native");
        assert_eq!(provider_name("Kiro"), "unknown");
        assert_eq!(provider_name("unknown/model"), "unknown");
    }
}
