use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";
pub const SPL_TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const TOKEN_2022_PROGRAM_ID: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
pub const STAKE_PROGRAM_ID: &str = "Stake11111111111111111111111111111111111111";
pub const BPF_LOADER_UPGRADEABLE_ID: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

/// 16 MiB upper bound on a single JSON-RPC getAccountInfo payload (Solana max account size is 10 MiB).
pub const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    InvalidEndpointUrl(String),
    TransportError(String),
    HttpStatusError {
        status: u16,
        reason: String,
    },
    ResponseTooLarge {
        max_bytes: usize,
    },
    InvalidJson(String),
    InvalidJsonRpcEnvelope(String),
    ResponseIdMismatch {
        expected: u64,
        actual: Option<u64>,
    },
    AmbiguousJsonRpcResponse,
    RpcProtocolError {
        code: i64,
        message: String,
    },
    MalformedAccountPayload(String),
    UnexpectedAccountEncoding {
        expected: &'static str,
        actual: String,
    },
    InvalidBase64(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpointUrl(u) => write!(f, "invalid Solana RPC endpoint URL '{u}'"),
            Self::TransportError(msg) => write!(f, "Solana RPC transport error: {msg}"),
            Self::HttpStatusError { status, reason } => {
                write!(f, "Solana RPC HTTP error {status}: {reason}")
            }
            Self::ResponseTooLarge { max_bytes } => {
                write!(f, "Solana RPC response exceeded limit of {max_bytes} bytes")
            }
            Self::InvalidJson(msg) => write!(f, "invalid JSON from Solana RPC: {msg}"),
            Self::InvalidJsonRpcEnvelope(msg) => write!(f, "invalid JSON-RPC 2.0 envelope: {msg}"),
            Self::ResponseIdMismatch { expected, actual } => write!(
                f,
                "JSON-RPC response id mismatch: expected {expected}, got {actual:?}"
            ),
            Self::AmbiguousJsonRpcResponse => {
                write!(
                    f,
                    "JSON-RPC response must contain exactly one of 'result' or 'error'"
                )
            }
            Self::RpcProtocolError { code, message } => {
                write!(f, "Solana RPC error ({code}): {message}")
            }
            Self::MalformedAccountPayload(msg) => {
                write!(f, "malformed getAccountInfo result payload: {msg}")
            }
            Self::UnexpectedAccountEncoding { expected, actual } => write!(
                f,
                "unexpected account data encoding: expected '{expected}', got '{actual}'"
            ),
            Self::InvalidBase64(msg) => write!(f, "invalid Base64 account data: {msg}"),
        }
    }
}

impl std::error::Error for RpcError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedAccount {
    pub pubkey: String,
    pub slot: u64,
    pub exists: bool,
    pub lamports: u64,
    pub owner: String,
    pub executable: bool,
    pub data: Vec<u8>,
    pub rent_epoch: Option<u64>,
}

pub trait AccountFetcher {
    fn fetch_account(&self, pubkey: &str) -> Result<FetchedAccount, RpcError>;

    fn fetch_accounts(&self, pubkeys: &[&str]) -> Result<Vec<FetchedAccount>, RpcError> {
        let mut out = Vec::with_capacity(pubkeys.len());
        for pk in pubkeys {
            out.push(self.fetch_account(pk)?);
        }
        Ok(out)
    }

    fn prefetch(&self, _pubkeys: &[&str]) -> Result<(), RpcError> {
        Ok(())
    }
}

/// Slot-preserving deduplicating cache that batches misses via `fetch_accounts`.
pub struct CachingAccountFetcher<'a, F: AccountFetcher> {
    inner: &'a F,
    cache: RefCell<BTreeMap<String, FetchedAccount>>,
}

impl<'a, F: AccountFetcher> CachingAccountFetcher<'a, F> {
    pub fn new(inner: &'a F) -> Self {
        Self {
            inner,
            cache: RefCell::new(BTreeMap::new()),
        }
    }
}

impl<F: AccountFetcher> AccountFetcher for CachingAccountFetcher<'_, F> {
    fn prefetch(&self, pubkeys: &[&str]) -> Result<(), RpcError> {
        let mut missing = Vec::new();
        let mut seen = BTreeSet::new();
        {
            let cache = self.cache.borrow();
            for &pk in pubkeys {
                if !cache.contains_key(pk) && seen.insert(pk) {
                    missing.push(pk);
                }
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let fetched = self.inner.fetch_accounts(&missing)?;
        let mut cache = self.cache.borrow_mut();
        for acc in fetched {
            cache.insert(acc.pubkey.clone(), acc);
        }
        Ok(())
    }

    fn fetch_account(&self, pubkey: &str) -> Result<FetchedAccount, RpcError> {
        if let Some(hit) = self.cache.borrow().get(pubkey) {
            return Ok(hit.clone());
        }
        let acc = self.inner.fetch_account(pubkey)?;
        self.cache
            .borrow_mut()
            .insert(pubkey.to_string(), acc.clone());
        Ok(acc)
    }

    fn fetch_accounts(&self, pubkeys: &[&str]) -> Result<Vec<FetchedAccount>, RpcError> {
        self.prefetch(pubkeys)?;
        let cache = self.cache.borrow();
        let mut out = Vec::with_capacity(pubkeys.len());
        for &pk in pubkeys {
            let acc = cache
                .get(pk)
                .cloned()
                .ok_or_else(|| RpcError::MalformedAccountPayload(format!("missing cached {pk}")))?;
            out.push(acc);
        }
        Ok(out)
    }
}

/// Deterministic in-memory account store for offline testing and reproducible snapshots.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAccountFetcher {
    default_slot: u64,
    accounts: BTreeMap<String, FetchedAccount>,
}

impl InMemoryAccountFetcher {
    pub fn new(default_slot: u64) -> Self {
        Self {
            default_slot,
            accounts: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, account: FetchedAccount) {
        self.accounts.insert(account.pubkey.clone(), account);
    }
}

impl AccountFetcher for InMemoryAccountFetcher {
    fn fetch_account(&self, pubkey: &str) -> Result<FetchedAccount, RpcError> {
        if let Some(acc) = self.accounts.get(pubkey) {
            return Ok(acc.clone());
        }
        Ok(FetchedAccount {
            pubkey: pubkey.to_string(),
            slot: self.default_slot,
            exists: false,
            lamports: 0,
            owner: SYSTEM_PROGRAM_ID.to_string(),
            executable: false,
            data: Vec::new(),
            rent_epoch: None,
        })
    }
}

/// Resolves cluster aliases (`devnet`, `mainnet-beta`, `testnet`, `localnet`) or custom HTTP(S) URLs.
pub fn resolve_cluster_url(target: &str) -> Result<String, RpcError> {
    let trimmed = target.trim();
    let url = match trimmed {
        "devnet" => "https://api.devnet.solana.com",
        "mainnet" | "mainnet-beta" => "https://api.mainnet-beta.solana.com",
        "testnet" => "https://api.testnet.solana.com",
        "localnet" | "localhost" => "http://127.0.0.1:8899",
        other if other.starts_with("http://") || other.starts_with("https://") => other,
        other => return Err(RpcError::InvalidEndpointUrl(other.to_string())),
    };
    Ok(url.to_string())
}

pub struct SolanaRpcClient {
    endpoint: String,
    agent: ureq::Agent,
    max_response_bytes: usize,
    next_id: AtomicU64,
}

impl SolanaRpcClient {
    pub fn new(cluster_or_url: &str) -> Result<Self, RpcError> {
        Self::with_limits(cluster_or_url, DEFAULT_RPC_TIMEOUT, MAX_RPC_RESPONSE_BYTES)
    }

    pub fn with_limits(
        cluster_or_url: &str,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self, RpcError> {
        let endpoint = resolve_cluster_url(cluster_or_url)?;
        let agent = ureq::AgentBuilder::new().timeout(timeout).build();
        Ok(Self {
            endpoint,
            agent,
            max_response_bytes,
            next_id: AtomicU64::new(1),
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl AccountFetcher for SolanaRpcClient {
    fn fetch_account(&self, pubkey: &str) -> Result<FetchedAccount, RpcError> {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "getAccountInfo",
            "params": [
                pubkey,
                {
                    "encoding": "base64",
                    "commitment": "confirmed"
                }
            ]
        });

        let payload = body.to_string();
        let response = match self
            .agent
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_string(&payload)
        {
            Ok(resp) => resp,
            Err(ureq::Error::Status(code, resp)) => {
                return Err(RpcError::HttpStatusError {
                    status: code,
                    reason: resp.status_text().to_string(),
                });
            }
            Err(ureq::Error::Transport(err)) => {
                return Err(RpcError::TransportError(err.to_string()));
            }
        };

        let limit = self.max_response_bytes.saturating_add(1) as u64;
        let mut raw = Vec::new();
        response
            .into_reader()
            .take(limit)
            .read_to_end(&mut raw)
            .map_err(|e| RpcError::TransportError(e.to_string()))?;

        if raw.len() > self.max_response_bytes {
            return Err(RpcError::ResponseTooLarge {
                max_bytes: self.max_response_bytes,
            });
        }

        let text = std::str::from_utf8(&raw).map_err(|e| RpcError::InvalidJson(e.to_string()))?;
        parse_get_account_info_response(pubkey, req_id, text)
    }

    fn fetch_accounts(&self, pubkeys: &[&str]) -> Result<Vec<FetchedAccount>, RpcError> {
        if pubkeys.is_empty() {
            return Ok(Vec::new());
        }
        let mut all = Vec::with_capacity(pubkeys.len());
        // Solana RPC caps getMultipleAccounts at 100 keys per call
        for chunk in pubkeys.chunks(100) {
            let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "getMultipleAccounts",
                "params": [
                    chunk,
                    {
                        "encoding": "base64",
                        "commitment": "confirmed"
                    }
                ]
            });
            let payload = body.to_string();
            let response = match self
                .agent
                .post(&self.endpoint)
                .set("Content-Type", "application/json")
                .send_string(&payload)
            {
                Ok(resp) => resp,
                Err(ureq::Error::Status(code, resp)) => {
                    return Err(RpcError::HttpStatusError {
                        status: code,
                        reason: resp.status_text().to_string(),
                    });
                }
                Err(ureq::Error::Transport(err)) => {
                    return Err(RpcError::TransportError(err.to_string()));
                }
            };

            let limit = self.max_response_bytes.saturating_add(1) as u64;
            let mut raw = Vec::new();
            response
                .into_reader()
                .take(limit)
                .read_to_end(&mut raw)
                .map_err(|e| RpcError::TransportError(e.to_string()))?;

            if raw.len() > self.max_response_bytes {
                return Err(RpcError::ResponseTooLarge {
                    max_bytes: self.max_response_bytes,
                });
            }

            let text =
                std::str::from_utf8(&raw).map_err(|e| RpcError::InvalidJson(e.to_string()))?;
            let batch = parse_get_multiple_accounts_response(chunk, req_id, text)?;
            all.extend(batch);
        }
        Ok(all)
    }
}

/// Strictly validates and decodes a Solana JSON-RPC `getMultipleAccounts` response string.
pub fn parse_get_multiple_accounts_response(
    pubkeys: &[&str],
    expected_id: u64,
    raw_json: &str,
) -> Result<Vec<FetchedAccount>, RpcError> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|e| RpcError::InvalidJson(e.to_string()))?;

    let version = root
        .get("jsonrpc")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::InvalidJsonRpcEnvelope("missing 'jsonrpc' string".into()))?;
    if version != "2.0" {
        return Err(RpcError::InvalidJsonRpcEnvelope(format!(
            "expected '2.0', got '{version}'"
        )));
    }

    let actual_id = root.get("id").and_then(Value::as_u64);
    if actual_id != Some(expected_id) {
        return Err(RpcError::ResponseIdMismatch {
            expected: expected_id,
            actual: actual_id,
        });
    }

    match (root.get("result"), root.get("error")) {
        (Some(_), Some(_)) | (None, None) => Err(RpcError::AmbiguousJsonRpcResponse),
        (None, Some(err_val)) => {
            let code = err_val.get("code").and_then(Value::as_i64).ok_or_else(|| {
                RpcError::InvalidJsonRpcEnvelope("error object missing integer 'code'".into())
            })?;
            let message = err_val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown RPC error")
                .to_string();
            Err(RpcError::RpcProtocolError { code, message })
        }
        (Some(result), None) => {
            let slot = result
                .get("context")
                .and_then(|c| c.get("slot"))
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    RpcError::MalformedAccountPayload("missing integer 'context.slot'".into())
                })?;

            let values = result
                .get("value")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    RpcError::MalformedAccountPayload("'result.value' must be an array".into())
                })?;

            if values.len() != pubkeys.len() {
                return Err(RpcError::MalformedAccountPayload(format!(
                    "expected {} account entries in 'result.value', got {}",
                    pubkeys.len(),
                    values.len()
                )));
            }

            let mut out = Vec::with_capacity(pubkeys.len());
            for (&pk, val) in pubkeys.iter().zip(values.iter()) {
                out.push(decode_account_value(pk, slot, val)?);
            }
            Ok(out)
        }
    }
}

fn decode_account_value(
    pubkey: &str,
    slot: u64,
    value: &Value,
) -> Result<FetchedAccount, RpcError> {
    if value.is_null() {
        return Ok(FetchedAccount {
            pubkey: pubkey.to_string(),
            slot,
            exists: false,
            lamports: 0,
            owner: SYSTEM_PROGRAM_ID.to_string(),
            executable: false,
            data: Vec::new(),
            rent_epoch: None,
        });
    }

    let lamports = value
        .get("lamports")
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcError::MalformedAccountPayload("missing u64 'value.lamports'".into()))?;

    let owner = value
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::MalformedAccountPayload("missing string 'value.owner'".into()))?
        .to_string();

    let executable = value
        .get("executable")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            RpcError::MalformedAccountPayload("missing bool 'value.executable'".into())
        })?;

    let rent_epoch = match value.get("rentEpoch") {
        None | Some(Value::Null) => None,
        Some(re) => Some(re.as_u64().ok_or_else(|| {
            RpcError::MalformedAccountPayload("'value.rentEpoch' is not a valid u64".into())
        })?),
    };

    let data_arr = value.get("data").and_then(Value::as_array).ok_or_else(|| {
        RpcError::MalformedAccountPayload(
            "'value.data' must be a 2-element [encoded, encoding] array".into(),
        )
    })?;
    if data_arr.len() != 2 {
        return Err(RpcError::MalformedAccountPayload(format!(
            "expected 2 elements in 'value.data', got {}",
            data_arr.len()
        )));
    }

    let encoded_str = data_arr[0].as_str().ok_or_else(|| {
        RpcError::MalformedAccountPayload("'value.data[0]' must be a string".into())
    })?;
    let encoding_label = data_arr[1].as_str().ok_or_else(|| {
        RpcError::MalformedAccountPayload("'value.data[1]' must be a string".into())
    })?;
    if encoding_label != "base64" {
        return Err(RpcError::UnexpectedAccountEncoding {
            expected: "base64",
            actual: encoding_label.to_string(),
        });
    }

    let data = BASE64_STANDARD
        .decode(encoded_str)
        .map_err(|e| RpcError::InvalidBase64(e.to_string()))?;

    Ok(FetchedAccount {
        pubkey: pubkey.to_string(),
        slot,
        exists: true,
        lamports,
        owner,
        executable,
        data,
        rent_epoch,
    })
}

/// Strictly validates and decodes a Solana JSON-RPC `getAccountInfo` response string.
pub fn parse_get_account_info_response(
    pubkey: &str,
    expected_id: u64,
    raw_json: &str,
) -> Result<FetchedAccount, RpcError> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|e| RpcError::InvalidJson(e.to_string()))?;

    let version = root
        .get("jsonrpc")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::InvalidJsonRpcEnvelope("missing 'jsonrpc' string".into()))?;
    if version != "2.0" {
        return Err(RpcError::InvalidJsonRpcEnvelope(format!(
            "expected '2.0', got '{version}'"
        )));
    }

    let actual_id = root.get("id").and_then(Value::as_u64);
    if actual_id != Some(expected_id) {
        return Err(RpcError::ResponseIdMismatch {
            expected: expected_id,
            actual: actual_id,
        });
    }

    let result_field = root.get("result");
    let error_field = root.get("error");
    match (result_field, error_field) {
        (Some(_), Some(_)) | (None, None) => Err(RpcError::AmbiguousJsonRpcResponse),
        (None, Some(err_val)) => {
            let code = err_val.get("code").and_then(Value::as_i64).ok_or_else(|| {
                RpcError::InvalidJsonRpcEnvelope("error object missing integer 'code'".into())
            })?;
            let message = err_val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown RPC error")
                .to_string();
            Err(RpcError::RpcProtocolError { code, message })
        }
        (Some(result), None) => {
            let slot = result
                .get("context")
                .and_then(|c| c.get("slot"))
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    RpcError::MalformedAccountPayload("missing integer 'context.slot'".into())
                })?;

            let value = result.get("value").ok_or_else(|| {
                RpcError::MalformedAccountPayload("missing 'result.value' field".into())
            })?;

            if value.is_null() {
                return Ok(FetchedAccount {
                    pubkey: pubkey.to_string(),
                    slot,
                    exists: false,
                    lamports: 0,
                    owner: SYSTEM_PROGRAM_ID.to_string(),
                    executable: false,
                    data: Vec::new(),
                    rent_epoch: None,
                });
            }

            let lamports = value
                .get("lamports")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    RpcError::MalformedAccountPayload("missing u64 'value.lamports'".into())
                })?;

            let owner = value
                .get("owner")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    RpcError::MalformedAccountPayload("missing string 'value.owner'".into())
                })?
                .to_string();

            let executable = value
                .get("executable")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    RpcError::MalformedAccountPayload("missing bool 'value.executable'".into())
                })?;

            let rent_epoch = match value.get("rentEpoch") {
                None | Some(Value::Null) => None,
                Some(re) => Some(re.as_u64().ok_or_else(|| {
                    RpcError::MalformedAccountPayload("'value.rentEpoch' is not a valid u64".into())
                })?),
            };

            let data_arr = value.get("data").and_then(Value::as_array).ok_or_else(|| {
                RpcError::MalformedAccountPayload(
                    "'value.data' must be a 2-element [encoded, encoding] array".into(),
                )
            })?;
            if data_arr.len() != 2 {
                return Err(RpcError::MalformedAccountPayload(format!(
                    "expected 2 elements in 'value.data', got {}",
                    data_arr.len()
                )));
            }

            let encoded_str = data_arr[0].as_str().ok_or_else(|| {
                RpcError::MalformedAccountPayload("'value.data[0]' must be a string".into())
            })?;
            let encoding_label = data_arr[1].as_str().ok_or_else(|| {
                RpcError::MalformedAccountPayload("'value.data[1]' must be a string".into())
            })?;
            if encoding_label != "base64" {
                return Err(RpcError::UnexpectedAccountEncoding {
                    expected: "base64",
                    actual: encoding_label.to_string(),
                });
            }

            let data = BASE64_STANDARD
                .decode(encoded_str)
                .map_err(|e| RpcError::InvalidBase64(e.to_string()))?;

            Ok(FetchedAccount {
                pubkey: pubkey.to_string(),
                slot,
                exists: true,
                lamports,
                owner,
                executable,
                data,
                rent_epoch,
            })
        }
    }
}

#[cfg(test)]
mod rpc_transport_tests {
    use super::*;

    #[test]
    fn r01_decodes_valid_base64_account_payloads_across_sizes() {
        for len in [0usize, 1, 2, 3, 82, 165, 200, 2641] {
            let raw_bytes: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
                .collect();
            let b64 = BASE64_STANDARD.encode(&raw_bytes);
            let payload = format!(
                r#"{{
                    "jsonrpc": "2.0",
                    "id": 7,
                    "result": {{
                        "context": {{ "slot": 345678901 }},
                        "value": {{
                            "lamports": 2039280,
                            "owner": "{SPL_TOKEN_PROGRAM_ID}",
                            "executable": false,
                            "rentEpoch": 18446744073709551615,
                            "data": ["{b64}", "base64"]
                        }}
                    }}
                }}"#
            );

            let fetched = parse_get_account_info_response("TestPubkey111", 7, &payload).unwrap();
            assert_eq!(fetched.pubkey, "TestPubkey111");
            assert_eq!(fetched.slot, 345_678_901);
            assert!(fetched.exists);
            assert_eq!(fetched.lamports, 2_039_280);
            assert_eq!(fetched.owner, SPL_TOKEN_PROGRAM_ID);
            assert!(!fetched.executable);
            assert_eq!(fetched.rent_epoch, Some(u64::MAX));
            assert_eq!(fetched.data, raw_bytes);
        }
    }

    #[test]
    fn r02_rejects_corrupt_base64_payloads() {
        for bad_b64 in ["not-valid-base64!!!", "YWJjZ", "YWJ", "Y===", "YWJj=A=="] {
            let payload = format!(
                r#"{{
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {{
                        "context": {{ "slot": 100 }},
                        "value": {{
                            "lamports": 1000,
                            "owner": "{SYSTEM_PROGRAM_ID}",
                            "executable": false,
                            "rentEpoch": 0,
                            "data": ["{bad_b64}", "base64"]
                        }}
                    }}
                }}"#
            );
            assert!(matches!(
                parse_get_account_info_response("Pk1", 1, &payload),
                Err(RpcError::InvalidBase64(_))
            ));
        }
    }

    #[test]
    fn r03_parses_null_account_value_as_nonexistent_without_claiming_existence() {
        let payload = r#"{
            "jsonrpc": "2.0",
            "id": 42,
            "result": {
                "context": { "slot": 999111 },
                "value": null
            }
        }"#;
        let fetched = parse_get_account_info_response("UnallocatedPk", 42, payload).unwrap();
        assert!(!fetched.exists);
        assert_eq!(fetched.slot, 999_111);
        assert_eq!(fetched.lamports, 0);
        assert_eq!(fetched.owner, SYSTEM_PROGRAM_ID);
        assert!(fetched.data.is_empty());
        assert_eq!(fetched.rent_epoch, None);
    }

    #[test]
    fn r04_propagates_json_rpc_protocol_errors() {
        let payload = r#"{
            "jsonrpc": "2.0",
            "id": 3,
            "error": {
                "code": -32602,
                "message": "Invalid param: Invalid"
            }
        }"#;
        assert_eq!(
            parse_get_account_info_response("BadPk", 3, payload),
            Err(RpcError::RpcProtocolError {
                code: -32602,
                message: "Invalid param: Invalid".into()
            })
        );
    }

    #[test]
    fn r23_and_envelope_checks_reject_malformed_jsonrpc_structures() {
        // R23a: Unexpected encoding label ("base58")
        let wrong_enc = format!(
            r#"{{
                "jsonrpc": "2.0",
                "id": 1,
                "result": {{
                    "context": {{ "slot": 10 }},
                    "value": {{
                        "lamports": 1,
                        "owner": "{SYSTEM_PROGRAM_ID}",
                        "executable": false,
                        "data": ["1111", "base58"]
                    }}
                }}
            }}"#
        );
        assert_eq!(
            parse_get_account_info_response("Pk1", 1, &wrong_enc),
            Err(RpcError::UnexpectedAccountEncoding {
                expected: "base64",
                actual: "base58".into()
            })
        );

        // R23b: Bare string instead of 2-element [data, encoding] array
        let bare_str = format!(
            r#"{{
                "jsonrpc": "2.0",
                "id": 1,
                "result": {{
                    "context": {{ "slot": 10 }},
                    "value": {{
                        "lamports": 1,
                        "owner": "{SYSTEM_PROGRAM_ID}",
                        "executable": false,
                        "data": "AAAA"
                    }}
                }}
            }}"#
        );
        assert!(matches!(
            parse_get_account_info_response("Pk1", 1, &bare_str),
            Err(RpcError::MalformedAccountPayload(_))
        ));

        // ID mismatch
        let id_mismatch =
            r#"{"jsonrpc":"2.0","id":99,"result":{"context":{"slot":1},"value":null}}"#;
        assert_eq!(
            parse_get_account_info_response("Pk1", 1, id_mismatch),
            Err(RpcError::ResponseIdMismatch {
                expected: 1,
                actual: Some(99)
            })
        );

        // Ambiguous response containing both result and error
        let ambiguous = r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":null},"error":{"code":-1,"message":"bad"}}"#;
        assert_eq!(
            parse_get_account_info_response("Pk1", 1, ambiguous),
            Err(RpcError::AmbiguousJsonRpcResponse)
        );

        // Lossy float lamports rejected by strict u64 check
        let float_lamports = format!(
            r#"{{
                "jsonrpc": "2.0",
                "id": 1,
                "result": {{
                    "context": {{ "slot": 10 }},
                    "value": {{
                        "lamports": 100.5,
                        "owner": "{SYSTEM_PROGRAM_ID}",
                        "executable": false,
                        "data": ["", "base64"]
                    }}
                }}
            }}"#
        );
        assert!(matches!(
            parse_get_account_info_response("Pk1", 1, &float_lamports),
            Err(RpcError::MalformedAccountPayload(_))
        ));
    }

    #[test]
    fn in_memory_fetcher_returns_stored_and_nonexistent_accounts() {
        let mut store = InMemoryAccountFetcher::new(500);
        store.insert(FetchedAccount {
            pubkey: "VaultA".into(),
            slot: 505,
            exists: true,
            lamports: 1_000_000,
            owner: SPL_TOKEN_PROGRAM_ID.into(),
            executable: false,
            data: vec![1, 2, 3],
            rent_epoch: Some(0),
        });

        let hit = store.fetch_account("VaultA").unwrap();
        assert!(hit.exists);
        assert_eq!(hit.slot, 505);
        assert_eq!(hit.data, vec![1, 2, 3]);

        let miss = store.fetch_account("MissingPk").unwrap();
        assert!(!miss.exists);
        assert_eq!(miss.slot, 500);
        assert_eq!(miss.owner, SYSTEM_PROGRAM_ID);
    }

    #[test]
    #[ignore = "requires live internet access to Solana Devnet RPC"]
    fn r16_live_devnet_get_account_info_smoke_test() {
        let client = SolanaRpcClient::new("devnet").unwrap();
        // Devnet USDC Mint (4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU)
        let devnet_usdc_mint = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
        let acc = client.fetch_account(devnet_usdc_mint).unwrap();
        assert!(acc.exists);
        assert_eq!(acc.owner, SPL_TOKEN_PROGRAM_ID);
        assert_eq!(acc.data.len(), 82);
        assert!(acc.slot > 0);
    }
}
