//! Headers of chains finalized by Commonware simplex consensus
//! ([commonware-abci](https://github.com/celestiaorg/commonware-abci), engine `abci-simplex`)
//! instead of Tendermint.
//!
//! A Commonware node serves Tendermint-shaped headers whose commits carry the ed25519 signatures
//! of the simplex finalization certificate. Those signatures are over simplex's finalize vote, not
//! Tendermint's canonical vote, so they are checked here, together with a per-height proof
//! (`ExtendedHeader::commonware_proof`, protobuf field 5) binding the header to the certified
//! block. This is a port of celestia-node's `header/commonware` package (branch `commonware` of
//! Ferret-san/celestia-node); both must accept and reject exactly the same headers.
//!
//! ```text
//! Proof  = version u8 (1) | height_offset i64 | epoch u64 | view u64 | parent_view u64
//!          | header_len u32 | header
//!        | version u8 (3) | height_offset i64 | epoch u64 | view u64 | parent_view u64
//!          | n u32 | n x (len u32, header)    certified block first, the header's block last
//! header = version u8 (2) | parent [32] | height u64 | timestamp_ms u64 | view u64
//!          | proposer [32] | txs_digest [32] | body_digest [32]
//!          | attested u64 | attestation: 0 | 1 height u64, len u32, app_hash
//!          | data:       0 | 1 square_size u64, len u32, data_root
//!          | transition: 0 | 1 epoch u64, height u64, block [32], len u32, app_hash,
//!                             len u32, epoch_config, n u32, n x (key [32], sig [64])
//! ```
//!
//! (big-endian). The certified block digest is `sha256(header)`. Finalize votes sign
//! `uvarint(len(ns)) | ns | uvarint(epoch) | uvarint(view) | uvarint(parent_view) | digest` with
//! `ns = "_COMMONWARE_ABCI_SIMPLEX_" | chain_id | "_FINALIZE"`; a certificate needs signers holding
//! more than 2/3 of the epoch's voting power.
//!
//! Version 3 (2 is the Multimmit proof kind) proves a block that simplex finalized through a
//! descendant's certificate: its own finalize votes never reached a quorum, so no certificate for
//! it exists. Each header's parent digest is the sha256 of the next, so the certificate finalizes
//! the whole chain down to the header's block.

use std::collections::HashSet;

use sha2::{Digest, Sha256};
use tendermint::block::header::Header;
use tendermint::block::{Commit, CommitSig};
use tendermint::crypto::default::signature::Verifier as DefaultVerifier;
use tendermint::crypto::signature::Verifier as _;
use tendermint::{PublicKey, Time, validator, vote};

use crate::Result;
use crate::error::{bail_validation, bail_verification};
use crate::extended_header::{ExtendedHeader, ValidatorSet};

/// Version of [`Proof`].
pub const PROOF_VERSION: u8 = 1;
/// Version of [`Proof`] carrying a chain of headers from a certified descendant.
pub const PROOF_VERSION_CHAIN: u8 = 3;
const MAX_CHAIN: u32 = 256;
/// Version of the light header inside a proof.
pub const LIGHT_HEADER_VERSION: u8 = 2;
/// First byte of a Multimmit proof (`abci-multimmit`); not supported yet.
pub const MULTIMMIT_PROOF_KIND: u8 = 2;

const NAMESPACE: &str = "_COMMONWARE_ABCI_SIMPLEX_";
const FINALIZE_SUFFIX: &str = "_FINALIZE";
const TRANSITION_NAMESPACE: &str = "_COMMONWARE_ABCI_SIMPLEX_TRANSITION_";
const MAX_VALIDATORS: u64 = 1 << 16;

/// A proof binding a Tendermint-shaped header to a Commonware-certified block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// ABCI height minus simplex height.
    pub height_offset: i64,
    /// Epoch of the certificate.
    pub epoch: u64,
    /// View of the certificate.
    pub view: u64,
    /// Parent view of the certificate.
    pub parent_view: u64,
    /// Light header of the block the Tendermint-shaped header describes.
    pub header: LightHeader,
    /// Its encoding; its sha256 is the block digest (the commit's block id).
    pub header_bytes: Vec<u8>,
    /// The light header the certificate signs: `header` itself (version 1) or a descendant in
    /// the same epoch (version 3), linked to it by parent digests.
    pub certified: LightHeader,
    /// Its encoding.
    pub certified_bytes: Vec<u8>,
}

/// The part of a simplex block light clients need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightHeader {
    /// Parent block digest.
    pub parent: [u8; 32],
    /// Simplex height.
    pub height: u64,
    /// Block time, in Unix milliseconds.
    pub timestamp_ms: u64,
    /// View the block was proposed in.
    pub view: u64,
    /// Proposer's consensus key.
    pub proposer: [u8; 32],
    /// Digest of the block's transactions.
    pub txs_digest: [u8; 32],
    /// Digest of the block body.
    pub body_digest: [u8; 32],
    /// Highest attested (simplex) height on the block's chain.
    pub attested: u64,
    /// "Executing (simplex) height `height` gave `app_hash`".
    pub attestation: Option<Attestation>,
    /// Data square size and data root (celestia-app).
    pub data: Option<(u64, Vec<u8>)>,
    /// Epoch transition certificate (first block of an epoch).
    pub transition: Option<Transition>,
}

/// A block's claim that executing (simplex) height `height` produced `app_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// Simplex height.
    pub height: u64,
    /// App hash after executing it.
    pub app_hash: Vec<u8>,
}

/// An epoch transition certificate: validators of the previous epoch sign the next epoch's
/// configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    /// The new epoch.
    pub epoch: u64,
    /// Boundary height.
    pub height: u64,
    /// Boundary block digest.
    pub block: [u8; 32],
    /// App hash at the boundary.
    pub app_hash: Vec<u8>,
    /// Encoded epoch configuration.
    pub config: Vec<u8>,
    /// Validators of the new epoch: (ed25519 key, power).
    pub validators: Vec<([u8; 32], u64)>,
    /// Signatures of the previous epoch's validators: (ed25519 key, signature).
    pub signatures: Vec<([u8; 32], [u8; 64])>,
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            bail_validation!("commonware: truncated");
        }
        let (out, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            bail_validation!("commonware: field too long ({n})");
        }
        self.take(n)
    }

    fn uvarint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let byte = self.u8()?;
            if i == 9 && byte > 1 {
                break;
            }
            v |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        bail_validation!("commonware: bad varint")
    }

    fn done(&self) -> Result<()> {
        if !self.b.is_empty() {
            bail_validation!("commonware: {} trailing bytes", self.b.len());
        }
        Ok(())
    }
}

fn put_uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn signed_payload(ns: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ns.len() + msg.len() + 2);
    put_uvarint(&mut out, ns.len() as u64);
    out.extend_from_slice(ns);
    out.extend_from_slice(msg);
    out
}

impl Proof {
    /// Decode a proof.
    pub fn parse(b: &[u8]) -> Result<Proof> {
        let mut r = Reader { b };
        let version = r.u8()?;
        if version != PROOF_VERSION && version != PROOF_VERSION_CHAIN {
            bail_validation!("commonware: unsupported proof version {version}");
        }
        let height_offset = r.u64()? as i64;
        let epoch = r.u64()?;
        let view = r.u64()?;
        let parent_view = r.u64()?;
        let n = if version == PROOF_VERSION_CHAIN {
            let n = r.u32()?;
            if !(2..=MAX_CHAIN + 1).contains(&n) {
                bail_validation!("commonware: bad header chain length {n}");
            }
            n
        } else {
            1
        };
        let mut raw = Vec::with_capacity(n as usize);
        for _ in 0..n {
            raw.push(r.bytes(1 << 24)?.to_vec());
        }
        r.done()?;
        let mut prev: Option<LightHeader> = None;
        for (i, hb) in raw.iter().enumerate() {
            let h = LightHeader::parse(hb)?;
            if let Some(p) = &prev {
                let d: [u8; 32] = Sha256::digest(hb).into();
                if p.parent != d || p.height != h.height + 1 {
                    bail_validation!("commonware: header chain broken at {i}");
                }
            }
            prev = Some(h);
        }
        let header_bytes = raw.pop().expect("n >= 1");
        let certified_bytes = if raw.is_empty() {
            header_bytes.clone()
        } else {
            raw.swap_remove(0)
        };
        Ok(Proof {
            height_offset,
            epoch,
            view,
            parent_view,
            header: LightHeader::parse(&header_bytes)?,
            header_bytes,
            certified: LightHeader::parse(&certified_bytes)?,
            certified_bytes,
        })
    }

    /// Digest of the header's block.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.header_bytes).into()
    }

    /// Digest the finalization certificate signs.
    pub fn certified_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.certified_bytes).into()
    }

    /// The ABCI (Tendermint) height of the block.
    pub fn abci_height(&self) -> i64 {
        self.height_offset + self.header.height as i64
    }

    /// The state root the block certifies, if it carries an attestation: the app hash after
    /// executing ABCI height `height` (the `AppHash` of the header at `height + 1`). Only meaningful
    /// once the header carrying this proof is verified.
    pub fn certified_app_hash(&self) -> Option<(i64, &[u8])> {
        self.header
            .attestation
            .as_ref()
            .map(|a| (self.height_offset + a.height as i64, a.app_hash.as_slice()))
    }

    /// The exact bytes a validator's ed25519 key signs to finalize this block.
    pub fn finalize_payload(&self, chain_id: &str) -> Vec<u8> {
        let ns = format!("{NAMESPACE}{chain_id}{FINALIZE_SUFFIX}");
        let mut msg = Vec::with_capacity(64);
        put_uvarint(&mut msg, self.epoch);
        put_uvarint(&mut msg, self.view);
        put_uvarint(&mut msg, self.parent_view);
        msg.extend_from_slice(&self.certified_digest());
        signed_payload(ns.as_bytes(), &msg)
    }
}

impl LightHeader {
    /// Decode a light header.
    pub fn parse(b: &[u8]) -> Result<LightHeader> {
        let mut r = Reader { b };
        let version = r.u8()?;
        if version != LIGHT_HEADER_VERSION {
            bail_validation!("commonware: unsupported light header version {version}");
        }
        let parent = r.fixed()?;
        let height = r.u64()?;
        let timestamp_ms = r.u64()?;
        let view = r.u64()?;
        let proposer = r.fixed()?;
        let txs_digest = r.fixed()?;
        let body_digest = r.fixed()?;
        let attested = r.u64()?;
        let attestation = match r.u8()? {
            0 => None,
            1 => Some(Attestation {
                height: r.u64()?,
                app_hash: r.bytes(64)?.to_vec(),
            }),
            _ => bail_validation!("commonware: bad attestation flag"),
        };
        if let Some(a) = &attestation
            && (a.height != attested || a.height >= height)
        {
            bail_validation!("commonware: inconsistent attestation height");
        }
        let data = match r.u8()? {
            0 => None,
            1 => Some((r.u64()?, r.bytes(64)?.to_vec())),
            _ => bail_validation!("commonware: bad data flag"),
        };
        let transition = match r.u8()? {
            0 => None,
            1 => {
                let epoch = r.u64()?;
                let height = r.u64()?;
                let block = r.fixed()?;
                let app_hash = r.bytes(64)?.to_vec();
                let config = r.bytes(1 << 22)?.to_vec();
                let n = r.u32()?;
                if u64::from(n) > MAX_VALIDATORS {
                    bail_validation!("commonware: too many transition signatures");
                }
                let mut signatures = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    signatures.push((r.fixed()?, r.fixed()?));
                }
                let validators = parse_config_validators(&config)?;
                Some(Transition {
                    epoch,
                    height,
                    block,
                    app_hash,
                    config,
                    validators,
                    signatures,
                })
            }
            _ => bail_validation!("commonware: bad transition flag"),
        };
        r.done()?;
        Ok(LightHeader {
            parent,
            height,
            timestamp_ms,
            view,
            proposer,
            txs_digest,
            body_digest,
            attested,
            attestation,
            data,
            transition,
        })
    }
}

/// The validator list at the start of an encoded epoch configuration (Commonware codec: uvarint
/// count, then count x (key [32], uvarint power)); what follows only matters through the digest.
fn parse_config_validators(config: &[u8]) -> Result<Vec<([u8; 32], u64)>> {
    let mut r = Reader { b: config };
    let n = r.uvarint()?;
    if n > MAX_VALIDATORS {
        bail_validation!("commonware: too many validators in epoch config");
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        out.push((r.fixed()?, r.uvarint()?));
    }
    Ok(out)
}

impl Transition {
    /// What validators of the previous epoch sign to certify this epoch's configuration.
    pub fn payload(&self, chain_id: &str) -> Vec<u8> {
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(&self.epoch.to_be_bytes());
        msg.extend_from_slice(&self.height.to_be_bytes());
        msg.extend_from_slice(&self.block);
        put_uvarint(&mut msg, self.app_hash.len() as u64);
        msg.extend_from_slice(&self.app_hash);
        msg.extend_from_slice(&Sha256::digest(&self.config));
        signed_payload(format!("{TRANSITION_NAMESPACE}{chain_id}").as_bytes(), &msg)
    }

    /// The Tendermint validator set of the new epoch.
    pub fn validator_set(&self) -> Result<ValidatorSet> {
        let mut vals = Vec::with_capacity(self.validators.len());
        for (key, power) in &self.validators {
            let power = vote::Power::try_from(*power)
                .map_err(|_| crate::validation_error!("commonware: invalid validator power"))?;
            if power.value() == 0 {
                bail_validation!("commonware: invalid validator power");
            }
            let pk = PublicKey::from_raw_ed25519(key)
                .ok_or_else(|| crate::validation_error!("commonware: invalid validator key"))?;
            vals.push(validator::Info::new(pk, power));
        }
        Ok(validator::Set::new(vals, None))
    }
}

fn verify_ed25519(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Some(key), Ok(Some(sig))) = (
        PublicKey::from_raw_ed25519(key),
        tendermint::Signature::new(sig),
    ) else {
        return false;
    };
    DefaultVerifier::verify(key, msg, &sig).is_ok()
}

/// Verifies the commit's signatures over the proof's finalize vote against `vals` and returns the
/// power of the distinct members of `vals` with valid signatures. Signatures from keys outside
/// `vals` are ignored; an invalid signature from a member is an error.
pub fn signed_power(
    chain_id: &str,
    proof: &Proof,
    commit: &Commit,
    vals: &ValidatorSet,
) -> Result<u64> {
    let payload = proof.finalize_payload(chain_id);
    let mut seen = HashSet::new();
    let mut power = 0u64;
    for (i, sig) in commit.signatures.iter().enumerate() {
        let CommitSig::BlockIdFlagCommit {
            validator_address,
            signature,
            ..
        } = sig
        else {
            continue;
        };
        let Some(val) = vals.validator(*validator_address) else {
            continue;
        };
        if !seen.insert(*validator_address) {
            bail_validation!("commonware: duplicate signature from {validator_address}");
        }
        let ok = match (val.pub_key.ed25519(), signature) {
            (Some(key), Some(sig)) => verify_ed25519(key.as_bytes(), &payload, sig.as_bytes()),
            _ => false,
        };
        if !ok {
            bail_validation!("commonware: invalid signature #{i} from {validator_address}");
        }
        power += val.power.value();
    }
    Ok(power)
}

fn more_than(signed: u64, total: u64, num: u128, den: u128) -> bool {
    total > 0 && u128::from(signed) * den > u128::from(total) * num
}

fn proposer_address(key: &[u8; 32]) -> [u8; 20] {
    Sha256::digest(key)[..20].try_into().unwrap()
}

/// Checks that `header` and `commit` describe a block finalized by `vals` (more than 2/3 of its
/// power) according to `proof`. Replaces Tendermint's `header.hash() == commit.block_id.hash` and
/// `verify_commit_light` checks.
pub fn verify_header(
    header: &Header,
    commit: &Commit,
    vals: &ValidatorSet,
    proof: &[u8],
) -> Result<()> {
    if proof.first() == Some(&MULTIMMIT_PROOF_KIND) {
        bail_validation!("commonware: Multimmit proofs are not supported yet");
    }
    let p = Proof::parse(proof)?;
    let h = &p.header;
    let height = header.height.value() as i64;
    if commit.block_id.hash.as_bytes() != p.digest() {
        bail_validation!(
            "commonware: commit is for block {}, proof is for {}",
            commit.block_id.hash,
            tendermint::Hash::Sha256(p.digest())
        );
    }
    if p.abci_height() != height || commit.height.value() as i64 != height {
        bail_validation!(
            "commonware: height mismatch: header {height}, commit {}, proof {}",
            commit.height,
            p.abci_height()
        );
    }
    if p.certified.view != p.view {
        bail_validation!(
            "commonware: certified block view {}, certificate view {}",
            p.certified.view,
            p.view
        );
    }
    // The first block's parent is simplex's genesis block, which has no header.
    let last = header
        .last_block_id
        .map(|id| id.hash.as_bytes().to_vec())
        .unwrap_or_default();
    if h.height > 1 && last != h.parent {
        bail_validation!("commonware: header parent does not match the certified parent");
    }
    let ms = h.timestamp_ms as i64;
    let want = Time::from_unix_timestamp(
        ms.div_euclid(1000),
        (ms.rem_euclid(1000) * 1_000_000) as u32,
    )
    .map_err(|_| crate::validation_error!("commonware: invalid certified time"))?;
    if header.time != want {
        bail_validation!(
            "commonware: header time {}, certified time {want}",
            header.time
        );
    }
    let Some((_, data_root)) = &h.data else {
        bail_validation!("commonware: certified block has no data root");
    };
    let data_hash = header
        .data_hash
        .map(|h| h.as_bytes().to_vec())
        .unwrap_or_default();
    if &data_hash != data_root {
        bail_validation!("commonware: header data hash does not match the certified data root");
    }
    // The header's AppHash is the state after height-1; it is certified when this block attests
    // exactly that height.
    if let Some((att, app_hash)) = p.certified_app_hash()
        && att == height - 1
        && header.app_hash.as_bytes() != app_hash
    {
        bail_validation!("commonware: header app hash does not match the certified app hash");
    }
    if header.proposer_address.as_bytes() != proposer_address(&h.proposer) {
        bail_validation!("commonware: header proposer does not match the certified proposer");
    }
    let signed = signed_power(header.chain_id.as_str(), &p, commit, vals)?;
    let total = vals.total_voting_power().value();
    if !more_than(signed, total, 2, 3) {
        bail_validation!(
            "commonware: certificate has {signed} of {total} voting power, need more than 2/3"
        );
    }
    Ok(())
}

/// Checks the transition certificate in `next` (the first block of an epoch) against the previous
/// epoch's validators and returns the new epoch's validator set.
pub fn verify_transition(
    chain_id: &str,
    next: &Proof,
    prev: &ValidatorSet,
) -> Result<ValidatorSet> {
    let Some(t) = &next.header.transition else {
        bail_verification!("commonware: no transition certificate");
    };
    if t.epoch != next.epoch {
        bail_verification!(
            "commonware: transition to epoch {} in a block of epoch {}",
            t.epoch,
            next.epoch
        );
    }
    let payload = t.payload(chain_id);
    let mut seen = HashSet::new();
    let mut power = 0u64;
    for (key, sig) in &t.signatures {
        if !seen.insert(*key) {
            bail_verification!("commonware: duplicate transition signature");
        }
        let address = tendermint::account::Id::new(proposer_address(key));
        let Some(val) = prev.validator(address) else {
            bail_verification!("commonware: transition signer {address} not in the previous epoch");
        };
        if !verify_ed25519(key, &payload, sig) {
            bail_verification!("commonware: invalid transition signature from {address}");
        }
        power += val.power.value();
    }
    let total = prev.total_voting_power().value();
    if !more_than(power, total, 2, 3) {
        bail_verification!(
            "commonware: transition has {power} of {total} voting power, need more than 2/3"
        );
    }
    t.validator_set()
}

/// `trusted.verify(untrusted)` for Commonware headers. Validator sets are fixed within an epoch
/// and change only through transition certificates, so `NextValidatorsHash` (not certified) is
/// never trusted:
/// - same epoch: the untrusted certificate must have more than 2/3 of the trusted set;
/// - next epoch, first block: its transition certificate must have more than 2/3 of the trusted
///   set and certify the untrusted validator set, which must have more than 2/3 on the untrusted
///   certificate;
/// - otherwise (skipping): more than 1/3 of the trusted set must have signed (Tendermint's
///   trusting rule).
pub(crate) fn verify(trusted: &ExtendedHeader, untrusted: &ExtendedHeader) -> Result<()> {
    let (Some(tp), Some(up)) = (&trusted.commonware_proof, &untrusted.commonware_proof) else {
        bail_verification!("commonware: mixing Commonware and Tendermint headers");
    };
    if tp.first() == Some(&MULTIMMIT_PROOF_KIND) || up.first() == Some(&MULTIMMIT_PROOF_KIND) {
        bail_verification!("commonware: Multimmit proofs are not supported yet");
    }
    let tp = Proof::parse(tp)?;
    let up = Proof::parse(up)?;
    if tp.height_offset != up.height_offset {
        bail_verification!("commonware: height offset changed");
    }
    if trusted.height() + 1 == untrusted.height() && untrusted.last_header_hash() != trusted.hash()
    {
        bail_verification!(
            "expected new header to point to last header hash ({}), but got {}",
            trusted.hash(),
            untrusted.last_header_hash()
        );
    }
    let chain_id = trusted.chain_id().as_str();
    let quorum = |vals: &ValidatorSet| -> Result<()> {
        let signed = signed_power(chain_id, &up, &untrusted.commit, vals)?;
        let total = vals.total_voting_power().value();
        if !more_than(signed, total, 2, 3) {
            bail_verification!(
                "commonware: {signed} of {total} voting power signed, need more than 2/3"
            );
        }
        Ok(())
    };
    if up.epoch < tp.epoch {
        bail_verification!(
            "commonware: epoch {} is before trusted epoch {}",
            up.epoch,
            tp.epoch
        );
    }
    if up.epoch == tp.epoch {
        if untrusted.header.validators_hash != trusted.header.validators_hash {
            bail_verification!(
                "commonware: validator set changed within epoch {}",
                up.epoch
            );
        }
        return quorum(&trusted.validator_set);
    }
    if up.epoch == tp.epoch + 1 && up.header.transition.is_some() {
        let next = verify_transition(chain_id, &up, &trusted.validator_set)?;
        if next.hash() != untrusted.header.validators_hash {
            bail_verification!(
                "commonware: transition certifies validators {}, header has {}",
                next.hash(),
                untrusted.header.validators_hash
            );
        }
        return quorum(&next);
    }
    let signed = signed_power(chain_id, &up, &untrusted.commit, &trusted.validator_set)?;
    let total = trusted.validator_set.total_voting_power().value();
    if !more_than(signed, total, 1, 3) {
        bail_verification!(
            "commonware: not enough trusted voting power signed: {signed} of {total}"
        );
    }
    Ok(())
}

/// Checks `target`'s `AppHash` (the state after `target.height() - 1`) against the attestation of
/// a verified header `attester` that certifies that height.
pub fn verify_app_hash(target: &ExtendedHeader, attester: &ExtendedHeader) -> Result<()> {
    let Some(proof) = &attester.commonware_proof else {
        bail_verification!(
            "commonware: header {} has no Commonware proof",
            attester.height()
        );
    };
    let p = Proof::parse(proof)?;
    let Some((height, app_hash)) = p.certified_app_hash() else {
        bail_verification!(
            "commonware: header {} carries no attestation",
            attester.height()
        );
    };
    if height != target.height() as i64 - 1 {
        bail_verification!(
            "commonware: header {} attests height {height}, not {}",
            attester.height(),
            target.height() as i64 - 1
        );
    }
    if target.header.app_hash.as_bytes() != app_hash {
        bail_verification!(
            "commonware: header {} app hash does not match",
            target.height()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tendermint_proto::Protobuf;

    /// 45+ headers of an abci-simplex celestia-app devnet (2 epoch transitions), recorded by
    /// celestia-node's live test: uvarint length-prefixed protobuf `ExtendedHeader`s.
    fn fixture() -> Vec<ExtendedHeader> {
        let mut data: &[u8] = include_bytes!("../test_data/commonware/devnet.bin");
        let mut out = Vec::new();
        while !data.is_empty() {
            let mut r = Reader { b: data };
            let n = r.uvarint().unwrap() as usize;
            data = r.b;
            out.push(ExtendedHeader::decode(&data[..n]).expect("fixture header validates"));
            data = &data[n..];
        }
        assert!(out.len() >= 45);
        out
    }

    fn with_proof(eh: &ExtendedHeader, f: impl FnOnce(&mut Vec<u8>)) -> ExtendedHeader {
        let mut eh = eh.clone();
        f(eh.commonware_proof.as_mut().unwrap());
        eh
    }

    #[test]
    fn fixture_validates_and_chains() {
        let hs = fixture();
        let mut transitions = 0;
        for h in &hs {
            h.validate().unwrap();
            let p = Proof::parse(h.commonware_proof.as_ref().unwrap()).unwrap();
            transitions += p.header.transition.is_some() as usize;
        }
        assert!(transitions >= 2, "fixture crosses epochs");
        hs[0].verify_adjacent_range(&hs[1..]).unwrap();
        // Skipping within and across epochs uses the trusting rule (validators unchanged here).
        hs[0].verify(hs.last().unwrap()).unwrap();
        // Round trip through protobuf keeps the proof.
        let raw = hs[5].clone().encode_vec();
        assert_eq!(ExtendedHeader::decode(&raw[..]).unwrap(), hs[5]);
        // JSON (celestia-node RPC) too.
        let json = serde_json::to_string(&hs[5]).unwrap();
        assert!(json.contains("commonware_proof"));
        assert_eq!(
            serde_json::from_str::<ExtendedHeader>(&json).unwrap(),
            hs[5]
        );
    }

    #[test]
    fn app_hashes_certified() {
        let hs = fixture();
        let mut certified = 0;
        for (i, h) in hs.iter().enumerate() {
            let p = Proof::parse(h.commonware_proof.as_ref().unwrap()).unwrap();
            if let Some((k, _)) = p.certified_app_hash()
                && let Some(target) = hs.iter().find(|t| t.height() as i64 == k + 1)
            {
                verify_app_hash(target, &hs[i]).unwrap();
                certified += 1;
            }
        }
        assert!(certified >= hs.len() - 2);
    }

    #[test]
    fn tampering_rejected() {
        let hs = fixture();
        let h = &hs[10];
        let mut bad = h.clone();
        bad.header.data_hash = Some(tendermint::Hash::Sha256([1; 32]));
        bad.dah = h.dah.clone();
        assert!(bad.validate().is_err(), "data hash");

        let mut bad = h.clone();
        bad.header.time = (h.header.time + std::time::Duration::from_secs(1)).unwrap();
        assert!(bad.validate().is_err(), "time");

        let mut bad = h.clone();
        bad.header.app_hash = tendermint::AppHash::try_from(vec![2u8; 32]).unwrap();
        assert!(bad.validate().is_err(), "app hash");

        let mut bad = h.clone();
        bad.header.last_block_id = hs[3].header.last_block_id;
        assert!(bad.validate().is_err(), "parent");

        // A flipped byte anywhere in the proof (header bytes, view, ...) breaks it.
        let len = h.commonware_proof.as_ref().unwrap().len();
        for at in [9, 17, 40, len / 2, len - 1] {
            assert!(
                with_proof(h, |p| p[at] ^= 1).validate().is_err(),
                "proof byte {at}"
            );
        }

        // Signatures: a corrupted one, or too few.
        let mut bad = h.clone();
        if let Some(CommitSig::BlockIdFlagCommit { signature, .. }) =
            bad.commit.signatures.first_mut()
        {
            let mut b = signature.as_ref().unwrap().as_bytes().to_vec();
            b[0] ^= 1;
            *signature = tendermint::Signature::new(b).unwrap();
        }
        assert!(bad.validate().is_err(), "signature");
        let mut bad = h.clone();
        for s in bad.commit.signatures.iter_mut().skip(1) {
            *s = CommitSig::BlockIdFlagAbsent;
        }
        assert!(bad.validate().is_err(), "dropped signatures");

        // Multimmit proofs are rejected explicitly.
        assert!(
            with_proof(h, |p| p[0] = MULTIMMIT_PROOF_KIND)
                .validate()
                .is_err()
        );
    }

    fn chain_proof(cert: &Proof, headers: &[&[u8]]) -> Vec<u8> {
        let mut b = vec![PROOF_VERSION_CHAIN];
        b.extend_from_slice(&cert.height_offset.to_be_bytes());
        b.extend_from_slice(&cert.epoch.to_be_bytes());
        b.extend_from_slice(&cert.view.to_be_bytes());
        b.extend_from_slice(&cert.parent_view.to_be_bytes());
        b.extend_from_slice(&(headers.len() as u32).to_be_bytes());
        for h in headers {
            b.extend_from_slice(&(h.len() as u32).to_be_bytes());
            b.extend_from_slice(h);
        }
        b
    }

    #[test]
    fn chain_proof_for_implicitly_finalized_block() {
        let hs = fixture();
        let parse =
            |eh: &ExtendedHeader| Proof::parse(eh.commonware_proof.as_ref().unwrap()).unwrap();
        let i = (5..hs.len() - 2)
            .find(|&i| {
                parse(&hs[i]).epoch == parse(&hs[i + 2]).epoch
                    && parse(&hs[i]).header.transition.is_none()
            })
            .unwrap();
        let (p0, p1, p2) = (parse(&hs[i]), parse(&hs[i + 1]), parse(&hs[i + 2]));
        let build = |cert: &ExtendedHeader, proof: Vec<u8>| {
            let mut eh = hs[i].clone();
            eh.commit.signatures = cert.commit.signatures.clone();
            eh.commonware_proof = Some(proof);
            eh
        };
        let one = build(
            &hs[i + 1],
            chain_proof(&p1, &[&p1.header_bytes, &p0.header_bytes]),
        );
        one.validate().unwrap();
        let two = build(
            &hs[i + 2],
            chain_proof(&p2, &[&p2.header_bytes, &p1.header_bytes, &p0.header_bytes]),
        );
        two.validate().unwrap();
        hs[i - 1].verify(&two).unwrap();
        two.verify(&hs[i + 1]).unwrap();

        let bad = |cert: &ExtendedHeader, proof: Vec<u8>| build(cert, proof).validate().is_err();
        assert!(
            bad(
                &hs[i + 2],
                chain_proof(&p2, &[&p2.header_bytes, &p0.header_bytes])
            ),
            "missing link"
        );
        assert!(
            bad(
                &hs[i + 1],
                chain_proof(&p1, &[&p0.header_bytes, &p1.header_bytes])
            ),
            "reversed"
        );
        assert!(
            bad(
                &hs[i + 1],
                chain_proof(&p2, &[&p1.header_bytes, &p0.header_bytes])
            ),
            "wrong certificate"
        );
        assert!(
            bad(
                &hs[i + 2],
                chain_proof(&p2, &[&p2.header_bytes, &p1.header_bytes])
            ),
            "another block"
        );
        let mut forged = p0.header_bytes.clone();
        forged[1 + 32 + 8 + 7] ^= 1;
        assert!(
            bad(&hs[i + 1], chain_proof(&p1, &[&p1.header_bytes, &forged])),
            "forged target"
        );
    }

    #[test]
    fn transition_tampering_rejected() {
        let hs = fixture();
        let i = hs
            .iter()
            .position(|h| {
                Proof::parse(h.commonware_proof.as_ref().unwrap())
                    .unwrap()
                    .header
                    .transition
                    .is_some()
            })
            .unwrap();
        let (prev, first) = (&hs[i - 1], &hs[i]);
        prev.verify(first).unwrap();
        // A transition signature byte (the proof ends with the signatures): the header itself is
        // then not certified, and verification across the boundary fails.
        let bad = with_proof(first, |p| {
            let n = p.len();
            p[n - 1] ^= 1
        });
        assert!(bad.validate().is_err() || prev.verify(&bad).is_err());
        // A header claiming a different validator set within the same epoch.
        let mut bad = hs[i + 1].clone();
        bad.header.validators_hash = tendermint::Hash::Sha256([7; 32]);
        assert!(first.verify(&bad).is_err());
    }
}
