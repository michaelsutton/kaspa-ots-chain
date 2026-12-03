//! KOC2 local payment authorization. The actual outpoint and balance can
//! change between signing and broadcast through state-preserving receives.

use crate::ots::Word;
use kaspa_consensus_core::constants::MAX_SOMPI;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Direct = 0,
    Receipt = 1,
    Credit = 2,
}

/// Stable terms of one KOC2 payment. Amounts are expressed in sompi.
pub struct Pay {
    pub covenant_id: Word,
    pub guard: Word,
    pub previous: Word,
    pub min_receive: u64,
    pub payment: u64,
    /// Exact local surplus contributed to the assembled transaction.
    pub allowance: u64,
    pub mode: Mode,
    /// Versioned script public key for Direct/Receipt, covenant ID for Credit.
    pub destination: Vec<u8>,
}

impl Pay {
    pub fn transcript(&self) -> Result<Vec<u8>, &'static str> {
        if [self.covenant_id, self.guard, self.previous].contains(&[0; 32])
            || self.previous == self.guard
        {
            return Err("expected nonzero covenant and distinct nonzero guards");
        }
        if !(1..=MAX_SOMPI).contains(&self.min_receive)
            || self.payment == 0
            || self
                .payment
                .checked_add(self.allowance)
                .is_none_or(|debit| debit >= MAX_SOMPI)
        {
            return Err("invalid receive minimum, payment or local surplus");
        }
        match self.mode {
            Mode::Credit
                if self.destination.len() != 32
                    || self.destination == [0; 32]
                    || self.destination == self.covenant_id =>
            {
                return Err("a borrowed payment must name a distinct nonzero receiver covenant ID");
            }
            Mode::Direct | Mode::Receipt if self.destination.len() < 2 => {
                return Err("a payment script must include its two-byte version");
            }
            _ => {}
        }
        let mut transcript = Vec::with_capacity(129 + self.destination.len());
        transcript.extend_from_slice(b"KOC2/pay");
        transcript.extend_from_slice(&self.covenant_id);
        transcript.extend_from_slice(&self.guard);
        transcript.extend_from_slice(&self.previous);
        transcript.extend_from_slice(&self.min_receive.to_le_bytes());
        transcript.extend_from_slice(&self.payment.to_le_bytes());
        transcript.extend_from_slice(&self.allowance.to_le_bytes());
        transcript.push(self.mode as u8);
        transcript.extend_from_slice(&self.destination);
        Ok(transcript)
    }
}
