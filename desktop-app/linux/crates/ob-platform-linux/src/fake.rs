//! Test double: what a TPM-less machine looks like.
use crate::{EkInfo, KeyInfo, Tpm, TpmFacts, TpmQuote, TpmStatus};
use ob_core::{Error, Result};

pub struct NoTpm;

fn absent<T>() -> Result<T> {
    Err(Error::Tpm("absent".into()))
}

impl Tpm for NoTpm {
    fn status(&self) -> TpmStatus {
        TpmStatus::Absent
    }
    fn facts(&self) -> Result<TpmFacts> {
        absent()
    }
    fn ek(&self) -> Result<EkInfo> {
        absent()
    }
    fn ak(&self) -> Result<KeyInfo> {
        absent()
    }
    fn dsk(&self) -> Result<KeyInfo> {
        absent()
    }
    fn reset_keys(&self) -> Result<()> {
        Ok(())
    }
    fn activate_credential(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
        absent()
    }
    fn certify_dsk(&self, _: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        absent()
    }
    fn quote(&self, _: &[u8], _: &[u8]) -> Result<TpmQuote> {
        absent()
    }
    fn sign_dsk(&self, _: &[u8]) -> Result<Vec<u8>> {
        absent()
    }
    fn state_key(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        absent()
    }
}
