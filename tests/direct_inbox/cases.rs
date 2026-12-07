use super::*;
use kaspa_ots_chain::ots::Signature;

struct SignedPayment {
    target: ReceiveTarget,
    vault: Coin,
    pay: Pay,
    signature: Signature,
}

impl SignedPayment {
    fn new(builder: &TxBuilder, tag: u8) -> Result<Self> {
        let key = SigningKey::from_seed([tag; 32]);
        let previous = [tag + 1; 32];
        let (target, vault) = genesis(builder, link(previous, key.public_key()), tag)?;
        let payee = ordinary_spk();
        let pay = Pay {
            covenant_id: target.covenant_id.as_bytes(),
            guard: target.guard,
            previous,
            min_receive: target.min_receive,
            payment: 3 * KAS,
            allowance: FEE,
            mode: Mode::Direct,
            destination: [payee.version().to_be_bytes().as_slice(), payee.script()].concat(),
        };
        let signature = key.sign_v2(&pay.transcript()?);
        Ok(Self {
            target,
            vault,
            pay,
            signature,
        })
    }

    fn deposit(&self, builder: &TxBuilder, tag: u8, amount: u64) -> Result<Coin> {
        let address = deposit_address(builder, self.target.covenant_id, Prefix::Testnet)?;
        let sender = ordinary_coin(tag, amount + 2 * KAS);
        let payment = ordinary_send(&address, &sender, amount)?;
        Ok(coin_from_output(&payment, 0))
    }

    fn spend(
        &self,
        builder: &TxBuilder,
        deposits: &[Coin],
        sponsor: Option<&Coin>,
    ) -> Result<(Transaction, Vec<UtxoEntry>)> {
        let vault_index = deposits.len();
        let mut context = TxContext::new();
        let mut spent = Vec::new();
        let mut available = self.vault.utxo.amount;
        for deposit in deposits {
            context = context.unbound_actor_input(
                "deposit_inbox::Inbox",
                state! { vault_id: self.target.covenant_id.as_bytes() },
                EntryCall::new("spend").args(args![vault_index as i64]),
                deposit.outpoint,
                deposit.utxo.clone(),
                0,
            );
            spent.push(deposit.utxo.clone());
            available += deposit.utxo.amount;
        }
        let call = EntryCall::new("pay").args(args![
            self.pay.previous,
            self.pay.allowance as i64,
            self.pay.mode as i64,
            self.pay.destination.clone(),
            self.signature.salt,
            self.signature.proof.clone()
        ]);
        let seq = if deposits.is_empty() { 0 } else { u64::MAX };
        context = context
            .actor_input(
                "Vault",
                state! { guard: self.pay.guard, min_receive: self.pay.min_receive as i64 },
                call,
                self.vault.outpoint,
                self.vault.utxo.clone(),
                seq,
            )
            .actor_output(
                "Vault",
                state! { guard: self.pay.previous, min_receive: self.pay.min_receive as i64 },
                CovenantBinding::new(vault_index as u16, self.target.covenant_id),
                available - self.pay.payment - self.pay.allowance,
            )
            .output(ordinary_spk(), None, self.pay.payment);
        spent.push(self.vault.utxo.clone());
        if let Some(coin) = sponsor {
            context = context
                .input(coin.outpoint, coin.utxo.clone(), unlock(), 0)
                .output(
                    coin.utxo.script_public_key.clone(),
                    None,
                    coin.utxo.amount - FEE,
                );
            spent.push(coin.utxo.clone());
        }
        let tx = finalized(builder.build(&context)?, &spent)?;
        Ok((tx, spent))
    }
}

#[test]
fn signed_payment_can_add_or_reselect_inbox_deposits_and_accept_a_sponsor() -> Result<()> {
    let builder = builder()?;
    let signed = SignedPayment::new(&builder, 0x61)?;
    let (original, _) = signed.spend(&builder, &[], None)?;
    let deposits = [
        signed.deposit(&builder, 0x71, 5 * KAS)?,
        signed.deposit(&builder, 0x72, 7 * KAS)?,
    ];
    let (combined, spent) = signed.spend(&builder, &deposits, None)?;
    assert_eq!(combined.inputs[0].previous_outpoint, deposits[0].outpoint);
    assert_eq!(combined.inputs[1].previous_outpoint, deposits[1].outpoint);
    assert_eq!(combined.inputs[2].previous_outpoint, signed.vault.outpoint);
    assert_eq!(
        combined.outputs[0].value,
        INITIAL + 12 * KAS - signed.pay.payment - FEE
    );
    assert_eq!(
        combined.outputs[0].covenant,
        Some(CovenantBinding::new(2, signed.target.covenant_id))
    );
    assert_eq!(
        combined.outputs[0].script_public_key,
        original.outputs[0].script_public_key
    );
    assert_ne!(
        combined.outputs[0].script_public_key,
        signed.vault.utxo.script_public_key
    );
    assert_eq!(combined.outputs[1], original.outputs[1]);
    report("Vault payment with two inbox deposits", &combined, &spent)?;

    let sponsor = ordinary_coin(0x73, 2 * KAS);
    let (bumped, _) = signed.spend(&builder, &deposits[1..], Some(&sponsor))?;
    assert_eq!(bumped.inputs[0].previous_outpoint, deposits[1].outpoint);
    assert_eq!(bumped.outputs[0].value, combined.outputs[0].value - 5 * KAS);
    assert_eq!(bumped.outputs[1], original.outputs[1]);
    assert_eq!(bumped.outputs[2].value, sponsor.utxo.amount - FEE);
    Ok(())
}

#[test]
fn each_direct_deposit_requires_its_own_position_and_the_pinned_vault_pay() -> Result<()> {
    let builder = builder()?;
    let signed = SignedPayment::new(&builder, 0x62)?;
    let deposit = signed.deposit(&builder, 0x75, 5 * KAS)?;
    let (tx, spent) = signed.spend(&builder, std::slice::from_ref(&deposit), None)?;

    let mut short = tx.clone();
    short.outputs[0].value -= 1;
    assert!(accepts(&short, &spent, 0));
    assert!(!accepts(&short, &spent, 1));

    let (other_target, other_vault) = genesis(&builder, signed.pay.guard, 0x76)?;
    assert_eq!(
        other_vault.utxo.script_public_key,
        signed.vault.utxo.script_public_key
    );
    assert_ne!(other_target.covenant_id, signed.target.covenant_id);
    let mut foreign = tx.clone();
    foreign.inputs[1].previous_outpoint = other_vault.outpoint;
    foreign.outputs[0].covenant = Some(CovenantBinding::new(1, other_target.covenant_id));
    let mut foreign_spent = spent.clone();
    foreign_spent[1] = other_vault.utxo;
    assert!(!accepts(&foreign, &foreign_spent, 0));

    let mut bound = spent.clone();
    bound[0].covenant_id = Some(other_target.covenant_id);
    assert!(!accepts(&tx, &bound, 0));
    assert!(!accepts(&tx, &bound, 1));

    let extra = signed.deposit(&builder, 0x77, 7 * KAS)?;
    let mut outside = tx.clone();
    let mut extra_input = tx.inputs[0].clone();
    extra_input.previous_outpoint = extra.outpoint;
    outside.inputs.push(extra_input);
    let mut outside_spent = spent.clone();
    outside_spent.push(extra.utxo);
    assert!(accepts(&outside, &outside_spent, 0));
    assert!(accepts(&outside, &outside_spent, 1));
    assert!(!accepts(&outside, &outside_spent, 2));

    let sweep = Sweep {
        target: signed.target,
        deposit,
        vault: signed.vault,
        sponsor: ordinary_coin(0x78, 2 * KAS),
        fee: FEE,
        top_up: 0,
    };
    let mut receiving = sweep.build(&builder, &MAINNET_PARAMS, unlock())?;
    let sweep_spent = entries(&sweep);
    receiving.inputs[0].signature_script = tx.inputs[0].signature_script.clone();
    assert!(!accepts(&receiving, &sweep_spent, 0));
    assert!(accepts(&receiving, &sweep_spent, 1));
    receiving.inputs[1].sequence = u64::MAX;
    assert!(accepts(&receiving, &sweep_spent, 0));
    assert!(!accepts(&receiving, &sweep_spent, 1));
    Ok(())
}

#[test]
fn final_sequence_pay_can_credit_one_through_four_inputs() -> Result<()> {
    let builder = builder()?;
    let signed = SignedPayment::new(&builder, 0x63)?;
    let deposits = (0x80..0x85)
        .map(|tag| signed.deposit(&builder, tag, 2 * KAS))
        .collect::<Result<Vec<_>>>()?;
    let (mut empty, spent) = signed.spend(&builder, &[], None)?;
    empty.inputs[0].sequence = u64::MAX;
    assert!(!accepts(&empty, &spent, 0));

    let (full, spent) = signed.spend(&builder, &deposits[..4], None)?;
    assert_eq!(
        full.outputs[0].value,
        INITIAL + 8 * KAS - signed.pay.payment - FEE
    );
    assert!(accepts(&full, &spent, 4));
    assert!(signed.spend(&builder, &deposits, None).is_err());
    Ok(())
}
