//! Executable design note for a potential KOC2 recovery transition.
//! No keys, signing, wallet I/O, network access or changes to the current covenant.
//! Numbers stand for authenticated identities. An admission here is NOT a VM result.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Vault {
    id: u32,
    guard: u32,
    balance: u64,
    min_receive: u64,
}

#[derive(Clone, Copy)]
struct Recovery {
    id: u32,
    guard: u32,
    min_receive: u64,
    // Abstract successor authenticated by the commitment, never chosen on retry.
    committed_next: Option<u32>,
}

impl Recovery {
    fn transition(self, live: Vault, sponsor_input: u64, fee: u64) -> Option<(Vault, u64)> {
        let next = self.committed_next?;
        if (self.id, self.guard, self.min_receive) != (live.id, live.guard, live.min_receive)
            || next == 0
            || next == live.guard
            || fee == 0
        {
            return None;
        }
        let sponsor_change = sponsor_input.checked_sub(fee)?;
        Some((
            Vault {
                guard: next,
                ..live
            },
            sponsor_change,
        ))
    }
}

const START: Vault = Vault {
    id: 1,
    guard: 10,
    balance: 200,
    min_receive: 4,
};
const RECOVER: Recovery = Recovery {
    id: START.id,
    guard: START.guard,
    min_receive: START.min_receive,
    committed_next: Some(11),
};

#[test]
fn the_sponsor_alone_pays_and_all_deposits_survive() {
    for balance in [START.balance, START.balance + START.min_receive] {
        let live = Vault { balance, ..START };
        for fee in [1, 2, 3] {
            for sponsor in 0..=4 {
                let result = RECOVER.transition(live, sponsor, fee);
                if sponsor < fee {
                    assert!(result.is_none());
                    continue;
                }
                let (after, change) = result.unwrap();
                assert_eq!(after, Vault { guard: 11, ..live });
                assert_eq!(change + fee, sponsor);
            }
        }
    }
}

#[test]
fn no_skip_for_a_terminal_or_nonadvancing_commitment() {
    for committed_next in [None, Some(0), Some(START.guard)] {
        let attempt = Recovery {
            committed_next,
            ..RECOVER
        };
        assert!(attempt.transition(START, 1, 1).is_none());
    }
    for mismatch in [
        Vault { id: 2, ..START },
        Vault { guard: 9, ..START },
        Vault {
            min_receive: 5,
            ..START
        },
    ] {
        assert!(RECOVER.transition(mismatch, 1, 1).is_none());
    }
    assert!(RECOVER.transition(START, 1, 0).is_none());
}

// A previously authorized payment is tied to a vault, policy and guard.
// Deposits can change the live balance without changing those terms.
fn apply_payment(live: Vault, guard: u32, next: u32, debit: u64) -> Option<Vault> {
    if (live.id, live.min_receive, live.guard) != (START.id, START.min_receive, guard)
        || debit >= live.balance
    {
        return None;
    }
    Some(Vault {
        balance: live.balance - debit,
        guard: next,
        ..live
    })
}

#[test]
fn payment_and_recovery_race_for_one_live_guard() {
    let payment = |live| apply_payment(live, START.guard, 11, 20);
    let paid = payment(START).unwrap();
    let (recovered, _) = RECOVER.transition(START, 2, 1).unwrap();
    assert_eq!(
        paid,
        Vault {
            guard: 11,
            balance: 180,
            ..START
        }
    );
    assert_eq!(recovered, Vault { guard: 11, ..START });
    for winner in [paid, recovered] {
        assert!(payment(winner).is_none());
        assert!(RECOVER.transition(winner, 2, 1).is_none());
    }

    // A competing branch has an incoming deposit before either spend.
    let restored = Vault {
        balance: START.balance + START.min_receive,
        ..START
    };
    assert_eq!(
        payment(restored),
        Some(Vault {
            balance: 184,
            ..paid
        })
    );
    assert_eq!(
        RECOVER.transition(restored, 2, 1).unwrap().0,
        Vault {
            balance: 204,
            ..recovered
        }
    );
}

#[test]
fn seeing_recovery_does_not_cancel_an_earlier_payment_after_a_reorg() {
    let first = |live| apply_payment(live, START.guard, 11, 20);
    let follow_up = |live| apply_payment(live, 11, 12, 30);

    // One branch includes recovery and then a payment from its successor.
    let (recovered, _) = RECOVER.transition(START, 2, 1).unwrap();
    assert!(first(recovered).is_none());
    let original_tip = follow_up(recovered).unwrap();
    assert_eq!(
        original_tip,
        Vault {
            guard: 12,
            balance: 170,
            ..START
        }
    );

    // Rewind both transitions. The original debit can now confirm first.
    // The same follow-up remains eligible since both paths reach guard 11.
    let replacement = first(START).unwrap();
    assert_eq!(
        replacement,
        Vault {
            guard: 11,
            balance: 180,
            ..START
        }
    );
    assert!(RECOVER.transition(replacement, 2, 1).is_none());
    assert_eq!(
        follow_up(replacement),
        Some(Vault {
            guard: 12,
            balance: 150,
            ..START
        })
    );
}
