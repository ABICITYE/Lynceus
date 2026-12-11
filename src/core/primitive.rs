use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FailureDomain {
    Ed25519,
    Secp256k1,
    Bls12381,
    LatticePq,
    HashBasedPq,
    Custom(String),
}
