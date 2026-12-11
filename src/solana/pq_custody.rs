use std::collections::BTreeMap;
use std::fmt;

use crate::core::policy::Policy;
use crate::core::primitive::FailureDomain;
use crate::core::principal::{ExposureStatus, Principal, PrincipalRegistry};
use crate::core::state::SystemState;
use crate::pq::{
    custody_authorization_message, MlDsa44Signature, MlDsa44VerifyingKey, PqEnforcementLevel,
    ML_DSA_44_PK_LEN,
};
use crate::solana::adapter::ParsedTokenAccount;
use crate::solana::resolver::{resolve_solana_snapshot, AuthorityBinding};

pub const PQ_VAULT_MAGIC: &[u8; 8] = b"LYNC_PQ1";
/// 8 (magic) + 1 (recovery_mode) + 8 (nonce) + 1312 (owner pk) + 1312 (recovery pk) = 2,641 bytes
pub const PQ_VAULT_ACCOUNT_LEN: usize = 8 + 1 + 8 + ML_DSA_44_PK_LEN + ML_DSA_44_PK_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPolicyMode {
    /// Classical 2-of-3 Ed25519 multisig can replace the vault owner without PQ approval.
    Classical2Of3Ed25519 = 0,
    /// Requires both classical Ed25519 approval AND a valid NIST FIPS 204 ML-DSA-44 signature.
    HybridEd25519AndMlDsa44 = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyError {
    InvalidAccountBytes,
    ClassicalRecoveryQuorumNotMet,
    MissingPostQuantumSignature,
    InvalidPostQuantumSignature,
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAccountBytes => write!(f, "invalid PQ custody vault account bytes"),
            Self::ClassicalRecoveryQuorumNotMet => {
                write!(f, "classical recovery quorum (2-of-3) not satisfied")
            }
            Self::MissingPostQuantumSignature => {
                write!(
                    f,
                    "missing required NIST FIPS 204 ML-DSA-44 recovery signature"
                )
            }
            Self::InvalidPostQuantumSignature => {
                write!(f, "NIST FIPS 204 ML-DSA-44 signature verification failed")
            }
        }
    }
}

impl std::error::Error for CustodyError {}

/// On-chain Solana PDA Custody Vault storing real 1,312-byte ML-DSA-44 verifying keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqCustodyVaultAccount {
    pub owner_ml_dsa_44: MlDsa44VerifyingKey,
    pub recovery_mode: RecoveryPolicyMode,
    pub recovery_ml_dsa_44: MlDsa44VerifyingKey,
    pub nonce: u64,
}

impl PqCustodyVaultAccount {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_VAULT_ACCOUNT_LEN);
        out.extend_from_slice(PQ_VAULT_MAGIC);
        out.push(self.recovery_mode as u8);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(self.owner_ml_dsa_44.as_bytes());
        out.extend_from_slice(self.recovery_ml_dsa_44.as_bytes());
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, CustodyError> {
        if data.len() < PQ_VAULT_ACCOUNT_LEN || &data[0..8] != PQ_VAULT_MAGIC {
            return Err(CustodyError::InvalidAccountBytes);
        }
        let recovery_mode = match data[8] {
            0 => RecoveryPolicyMode::Classical2Of3Ed25519,
            1 => RecoveryPolicyMode::HybridEd25519AndMlDsa44,
            _ => return Err(CustodyError::InvalidAccountBytes),
        };
        let nonce = u64::from_le_bytes(data[9..17].try_into().unwrap());
        let owner_start = 17;
        let rec_start = owner_start + ML_DSA_44_PK_LEN;

        let owner_ml_dsa_44 = MlDsa44VerifyingKey::from_bytes(&data[owner_start..rec_start])
            .map_err(|_| CustodyError::InvalidAccountBytes)?;
        let recovery_ml_dsa_44 =
            MlDsa44VerifyingKey::from_bytes(&data[rec_start..rec_start + ML_DSA_44_PK_LEN])
                .map_err(|_| CustodyError::InvalidAccountBytes)?;

        Ok(Self {
            owner_ml_dsa_44,
            recovery_mode,
            recovery_ml_dsa_44,
            nonce,
        })
    }

    /// Executes recovery owner rotation with genuine FIPS 204 ML-DSA-44 signature verification
    /// when `HybridEd25519AndMlDsa44` is configured.
    pub fn execute_recovery_rotation(
        &mut self,
        vault_id: &str,
        classical_valid_sigs: usize,
        pq_signature: Option<&MlDsa44Signature>,
        new_owner_ml_dsa_44: MlDsa44VerifyingKey,
    ) -> Result<(), CustodyError> {
        let new_owner_fp = new_owner_ml_dsa_44.fingerprint_hex();
        let msg = custody_authorization_message(
            vault_id,
            "RECOVERY_ROTATE_OWNER",
            self.nonce,
            &new_owner_fp,
        );

        match self.recovery_mode {
            RecoveryPolicyMode::Classical2Of3Ed25519 => {
                if classical_valid_sigs < 2 {
                    return Err(CustodyError::ClassicalRecoveryQuorumNotMet);
                }
            }
            RecoveryPolicyMode::HybridEd25519AndMlDsa44 => {
                if classical_valid_sigs < 1 {
                    return Err(CustodyError::ClassicalRecoveryQuorumNotMet);
                }
                let sig = pq_signature.ok_or(CustodyError::MissingPostQuantumSignature)?;
                if !self.recovery_ml_dsa_44.verify(&msg, sig) {
                    return Err(CustodyError::InvalidPostQuantumSignature);
                }
            }
        }

        self.owner_ml_dsa_44 = new_owner_ml_dsa_44;
        self.nonce = self.nonce.saturating_add(1);
        Ok(())
    }

    /// Resolves this serialized PQ custody PDA + SPL Token account into Lynceus's canonical model,
    /// recording real FIPS 204 cryptographic verification provenance.
    pub fn to_lynceus_model(
        &self,
        token_account: &ParsedTokenAccount,
        classical_recovery_signers: &[String],
    ) -> (
        SystemState,
        PrincipalRegistry,
        BTreeMap<String, PqEnforcementLevel>,
    ) {
        let owner_id = format!(
            "mldsa44_owner:{}",
            &self.owner_ml_dsa_44.fingerprint_hex()[..12]
        );
        let mut provenance = BTreeMap::new();
        provenance.insert(
            owner_id.clone(),
            PqEnforcementLevel::VerifiedFips204MlDsa44 {
                pubkey_sha256: self.owner_ml_dsa_44.fingerprint_hex(),
            },
        );

        let mut bindings = BTreeMap::new();
        bindings.insert(
            token_account.owner.clone(),
            AuthorityBinding::PostQuantumPolicy(Policy::Signer(owner_id.clone())),
        );
        if let Some(del) = &token_account.delegate {
            bindings.insert(del.clone(), AuthorityBinding::ClassicalEd25519);
        }

        let (mut state, mut registry) =
            resolve_solana_snapshot(token_account, &bindings, None, false);

        registry.insert(Principal::new(
            owner_id,
            ExposureStatus::Exposed,
            [FailureDomain::LatticePq],
        ));
        registry.insert(Principal::new("attacker", ExposureStatus::Compromised, []));

        for s in classical_recovery_signers {
            registry.insert(Principal::new(
                s,
                ExposureStatus::Exposed,
                [FailureDomain::Ed25519],
            ));
        }

        match self.recovery_mode {
            RecoveryPolicyMode::Classical2Of3Ed25519 => {
                state.recovery_policy = Some(Policy::Threshold {
                    required: 2,
                    signers: classical_recovery_signers.to_vec(),
                });
            }
            RecoveryPolicyMode::HybridEd25519AndMlDsa44 => {
                let rec_pq_id = format!(
                    "mldsa44_recovery:{}",
                    &self.recovery_ml_dsa_44.fingerprint_hex()[..12]
                );
                provenance.insert(
                    rec_pq_id.clone(),
                    PqEnforcementLevel::VerifiedFips204MlDsa44 {
                        pubkey_sha256: self.recovery_ml_dsa_44.fingerprint_hex(),
                    },
                );
                registry.insert(Principal::new(
                    rec_pq_id.clone(),
                    ExposureStatus::Exposed,
                    [FailureDomain::LatticePq],
                ));
                state.recovery_policy = Some(Policy::All(vec![
                    Policy::Signer(classical_recovery_signers[0].clone()),
                    Policy::Signer(rec_pq_id),
                ]));
            }
        }

        (state, registry, provenance)
    }
}
