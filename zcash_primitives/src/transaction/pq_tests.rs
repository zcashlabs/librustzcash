//! Transaction-layer PQ regression tests. Scripts are opaque authorizing fixtures.

use alloc::{boxed::Box, vec, vec::Vec};

use proptest::prelude::*;
use transparent::{
    address::Script,
    bundle::{Authorized as TransparentAuthorized, Bundle, OutPoint, TxIn, TxOut, pq},
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    value::{BalanceError, MAX_MONEY, Zatoshis, testing::arb_zatoshis},
};
use zcash_script::script;

use super::{
    Authorized, TransactionBytes, TransactionData, TxVersion,
    bytes::{
        LegacyTransparentBundleBytes, PqOutputBytes, TransparentAuthBytes, TransparentBundleBytes,
        TransparentEffectsBytes, TransparentInputAuthBytes, TransparentInputEffectingBytes,
        TransparentOutPointBytes, TransparentOutputValueBytes,
    },
    components::transparent::value_balance,
    fees::{FeeRule as _, transparent::InputSize, zip317},
    sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext},
    txid::TxIdDigester,
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltasBuilder},
};

#[test]
fn pq_coinbase_outputs_are_counted_and_activation_is_contextual() {
    let mut tx = data(
        Bundle::from_parts(vec![], vec![], TransparentAuthorized)
            .with_pq(vec![], vec![coin(7000, 0x66)]),
    );
    let mut vp = ValuePoolDeltasBuilder::new();
    vp.set(
        BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
        (-7000i64).try_into().unwrap(),
    )
    .unwrap();
    vp.set(
        BundleId::new(BundleType::COINBASE, BundleVariant::DEFAULT),
        7000i64.try_into().unwrap(),
    )
    .unwrap();
    tx.value_pool_deltas = vp.build();
    tx.coinbase_bundle = Some(Box::new(
        super::zip248::CoinbaseBundle::from_parts(
            BlockHeight::from_u32(100),
            amount(7000),
            vec![],
            vec![],
            None,
        )
        .unwrap(),
    ));
    tx.check_v7_consensus_rules().unwrap();
    let mut wire = Vec::new();
    tx.freeze().unwrap().write(&mut wire).unwrap();
    let bytes = TransactionBytes::read(&wire[..]).unwrap();
    assert!(bytes.body().as_v7().unwrap().transparent_auth().is_none());
    let mut decoded = bytes.validate_v7().unwrap().into_data();
    decoded.transparent_bundle = Some(bundle());
    assert!(matches!(
        decoded.check_v7_consensus_rules(),
        Err(super::V7ConsensusError::CoinbaseTransparentInputs { .. })
    ));
    let network = LocalNetwork {
        overwinter: None,
        sapling: None,
        blossom: None,
        heartwood: None,
        canopy: None,
        nu5: None,
        nu6: None,
        nu6_1: None,
        nu6_2: None,
        nu6_3: None,
        nu7: Some(BlockHeight::from_u32(1)),
        nu8: Some(BlockHeight::from_u32(100)),
        #[cfg(zcash_unstable = "nutachyon")]
        nu_tachyon: None,
    };
    assert!(
        bytes
            .validate_v7_at(&network, BlockHeight::from_u32(99))
            .is_err()
    );
    assert!(
        bytes
            .validate_v7_at(&network, BlockHeight::from_u32(100))
            .is_ok()
    );
}

#[test]
fn pq_authorization_changes_auth_but_not_effects() {
    let baseline = data(bundle()).freeze().unwrap();
    let inputs = bundle()
        .pq_inputs()
        .iter()
        .map(|input| {
            pq::Input::new(
                input.prevout().clone(),
                Script(script::Code(vec![0x52])),
                input.sequence(),
            )
            .unwrap()
        })
        .collect();
    let changed = data(bundle().with_pq(inputs, vec![coin(7000, 0x66)]))
        .freeze()
        .unwrap();
    assert_eq!(baseline.txid(), changed.txid());
    assert_ne!(
        baseline.auth_commitment(&()).unwrap(),
        changed.auth_commitment(&()).unwrap()
    );
    assert!(baseline.write_transparent(Vec::new()).is_err());
    let oversized = pq::Input::new(
        OutPoint::fake(),
        Script(script::Code(vec![0; pq::MAX_INPUT_SCRIPT_BYTES + 1])),
        0,
    )
    .unwrap();
    assert!(
        data(bundle().with_pq(vec![oversized], vec![coin(7000, 0x66)]))
            .freeze()
            .is_err()
    );
}

proptest! {
    #[test]
    fn pq_output_encoding_round_trips(output in pq::testing::arb_output(arb_zatoshis())) {
        let wire = PqOutputBytes::from(&output);
        let mut encoded = Vec::new();
        wire.write(&mut encoded).unwrap();
        prop_assert_eq!(encoded.len(), pq::OUTPUT_BYTES);
        prop_assert_eq!(pq::Output::<Zatoshis>::try_from(PqOutputBytes::read(&encoded[..]).unwrap()).unwrap(), output);
    }
}

fn amount(value: u64) -> Zatoshis {
    Zatoshis::const_from_u64(value)
}
fn coin(value: u64, byte: u8) -> pq::Output<Zatoshis> {
    pq::Output::new(
        amount(value),
        pq::Protocol::Bonsai,
        pq::Commitment::from_bytes([byte; pq::COMMITMENT_BYTES]),
    )
}
fn auth() -> Script {
    Script(script::Code(vec![0x51]))
}
fn bundle() -> Bundle<TransparentAuthorized, Zatoshis> {
    Bundle::from_parts(
        vec![TxIn::from_parts(OutPoint::new([0x11; 32], 2), auth(), 3)],
        vec![TxOut::new(amount(4000), auth())],
        TransparentAuthorized,
    )
    .with_pq(
        vec![
            pq::Input::new(OutPoint::new([0x22; 32], 4), auth(), 5).unwrap(),
            pq::Input::new(OutPoint::new([0x33; 32], 6), auth(), 7).unwrap(),
        ],
        vec![coin(7000, 0x66)],
    )
}
fn context(coins: [pq::Output<Zatoshis>; 2]) -> TransparentSigningContext<Zatoshis> {
    TransparentSigningContext::new(vec![(
        OutPoint::new([0x11; 32], 2),
        TxOut::new(amount(3000), Script::default()),
    )])
    .with_pq(vec![
        (OutPoint::new([0x22; 32], 4), coins[0].clone()),
        (OutPoint::new([0x33; 32], 6), coins[1].clone()),
    ])
}
fn data(bundle: Bundle<TransparentAuthorized, Zatoshis>) -> TransactionData<Authorized> {
    let mut vp = ValuePoolDeltasBuilder::new();
    vp.set(
        BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
        1000i64.try_into().unwrap(),
    )
    .unwrap();
    vp.set_fee(amount(1000)).unwrap();
    TransactionData::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        8,
        BlockHeight::from_u32(100),
        vp.build(),
        Some(bundle),
        None,
        None,
        None,
        None,
        None,
        Default::default(),
    )
    .unwrap()
}
fn signatures(context: &TransparentSigningContext<Zatoshis>) -> Vec<[u8; 32]> {
    let prepared =
        PrecomputedSighashData::new_zip244_with_context(data(bundle()), &(), context).unwrap();
    let inputs = super::sighash_v5::TransparentInputsDigests::for_bundle(
        TxVersion::V7,
        prepared.tx().transparent_bundle().unwrap(),
        context,
    )
    .unwrap()
    .unwrap();
    let txid_parts = prepared.tx().txid_digests(&()).unwrap();
    let txid = super::txid::to_txid_v7(prepared.tx().consensus_branch_id().into(), &txid_parts);
    let script = Script::default();
    let legacy = TransparentInput::from_parts(
        prepared.tx().transparent_bundle().unwrap(),
        SighashType::ALL,
        0,
        &script,
        &script,
        amount(3000),
    )
    .unwrap();
    [
        V7SignatureContext::Transparent(legacy),
        V7SignatureContext::Pq { index: 0 },
        V7SignatureContext::Pq { index: 1 },
        V7SignatureContext::SaplingBinding,
        V7SignatureContext::OrchardBinding,
        V7SignatureContext::IronwoodBinding,
    ]
    .into_iter()
    .map(|signer| {
        let binding = match &signer {
            V7SignatureContext::SaplingBinding => Some(V7SignatureContext::SaplingBinding),
            V7SignatureContext::OrchardBinding => Some(V7SignatureContext::OrchardBinding),
            V7SignatureContext::IronwoodBinding => Some(V7SignatureContext::IronwoodBinding),
            _ => None,
        };
        if let Some(binding) = binding {
            assert!(matches!(
                prepared.signature_hash(&SignableInput::V7(signer)),
                Err(super::sighash::SighashError::MissingBundle(_))
            ));
            // The fixture has no shielded bundles. Their binding contexts
            // exercise only the digest encoder, not a valid signing request.
            return super::sighash_v7::v7_signature_hash_precomputed(
                prepared.tx(),
                BundleId::new(binding.bundle_type(), BundleVariant::DEFAULT),
                &binding,
                None,
                &txid,
                &inputs,
            )
            .as_bytes()
            .try_into()
            .unwrap();
        }
        *prepared
            .signature_hash(&SignableInput::V7(signer))
            .unwrap()
            .as_ref()
    })
    .collect()
}

#[test]
fn mixed_pq_wire_and_digests_match_python_vectors() {
    let tx = data(bundle()).freeze().unwrap();
    tx.check_v7_consensus_rules().unwrap();
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let bytes = TransactionBytes::read(&wire[..]).unwrap();
    let decoded = bytes.validate_v7().unwrap();
    assert_eq!(decoded.txid(), tx.txid());
    assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
    assert_eq!(
        bytes.v7_auth_commitment(&()).unwrap(),
        tx.auth_commitment(&()).unwrap()
    );
    let mut roundtrip = Vec::new();
    decoded.write(&mut roundtrip).unwrap();
    assert_eq!(wire, roundtrip);
    assert_eq!(
        hex::encode(tx.txid().as_ref()),
        super::zip248_vectors::hex("pq-mixed.txid")
    );
    assert_eq!(
        hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
        super::zip248_vectors::hex("pq-mixed.auth")
    );
    let signing = context([coin(4000, 0x44), coin(5000, 0x55)]);
    for (digest, label) in signatures(&signing).iter().zip([
        "legacy-signature",
        "pq-signature-0",
        "pq-signature-1",
        "binding-2",
        "binding-3",
        "binding-4",
    ]) {
        assert_eq!(
            hex::encode(digest),
            super::zip248_vectors::hex(&alloc::format!("pq-mixed.{label}"))
        );
    }
    assert_eq!(tx.transparent_bundle().unwrap().pq_output_index(0), Some(1));
    assert_eq!(tx.transparent_bundle().unwrap().pq_output_index(1), None);
    let effects = tx.into_effects().unwrap();
    assert_eq!(effects.txid(), decoded.txid());
    assert_eq!(effects.transparent_bundle().unwrap().pq_inputs().len(), 2);
}

#[test]
fn every_signer_commits_to_every_spent_pq_coin() {
    let baseline = signatures(&context([coin(4000, 0x44), coin(5000, 0x55)]));
    for coins in [
        [coin(4001, 0x44), coin(4999, 0x55)],
        [coin(4000, 0x45), coin(5000, 0x55)],
        [coin(4000, 0x44), coin(5000, 0x56)],
        [coin(5000, 0x55), coin(4000, 0x44)],
    ] {
        for (before, after) in baseline.iter().zip(signatures(&context(coins))) {
            assert_ne!(before, &after);
        }
    }
}

#[test]
fn pq_signing_context_is_required_and_outpoint_bound() {
    let empty = TransparentSigningContext::new(vec![(
        OutPoint::new([0x11; 32], 2),
        TxOut::new(amount(3000), Script::default()),
    )]);
    let error =
        PrecomputedSighashData::new_zip244_with_context(data(bundle()), &(), &empty).unwrap_err();
    assert!(matches!(
        error,
        super::sighash::Zip244Error::Digest(V7DigestError::MissingPqInputContext {
            expected: 2,
            actual: 0
        })
    ));
    let wrong = empty.with_pq(vec![
        (OutPoint::new([0x33; 32], 6), coin(4000, 0x44)),
        (OutPoint::new([0x22; 32], 4), coin(5000, 0x55)),
    ]);
    assert!(matches!(
        PrecomputedSighashData::new_zip244_with_context(data(bundle()), &(), &wrong),
        Err(super::sighash::Zip244Error::Digest(
            V7DigestError::MismatchedPqInputContext { index: 0 }
        ))
    ));
    let correct = context([coin(4000, 0x44), coin(5000, 0x55)]);
    let prepared =
        PrecomputedSighashData::new_zip244_with_context(data(bundle()), &(), &correct).unwrap();
    for index in [2, usize::MAX] {
        assert_eq!(
            prepared
                .signature_hash(&SignableInput::V7(V7SignatureContext::Pq { index }))
                .unwrap_err(),
            super::sighash::SighashError::IndexOutOfRange {
                bundle_type: BundleType::TRANSPARENT,
                index,
                count: 2,
            },
        );
    }
}

#[test]
fn pq_value_balance_and_fees_count_both_kinds() {
    assert_eq!(
        value_balance::<_, BalanceError, _>(&bundle(), |outpoint| Ok(Some(amount(match outpoint
            .hash()[0]
        {
            0x11 => 3000,
            0x22 => 4000,
            _ => 5000,
        }))))
        .unwrap(),
        Some(1000i64.try_into().unwrap())
    );
    let input = pq::Input::<TransparentAuthorized>::new(
        OutPoint::fake(),
        Script(script::Code(vec![0; 7859])),
        u32::MAX,
    )
    .unwrap();
    assert_eq!(InputSize::from(&input), InputSize::Known(7904));
    assert_eq!(pq::OUTPUT_BYTES, 42);
    let params = zcash_protocol::consensus::MAIN_NETWORK;
    let height = BlockHeight::from_u32(100);
    let fee = zip317::FeeRule::standard()
        .fee_required(
            &params,
            height,
            [InputSize::from(&input)],
            [pq::OUTPUT_BYTES],
            0,
            0,
            0,
            0,
        )
        .unwrap();
    assert_eq!(
        fee,
        (zip317::marginal_fee(&params, height) * 53usize).unwrap()
    );
}

#[test]
fn pq_accounting_constructors_include_pq_inputs_and_outputs() {
    let inputs = Bundle::from_parts(vec![], vec![], TransparentAuthorized).with_pq(
        vec![pq::Input::new(OutPoint::fake(), auth(), 7).unwrap()],
        vec![coin(7000, 0x66)],
    );
    let outputs = inputs.clone().with_pq(vec![], inputs.pq_outputs().to_vec());
    for bundle in [inputs, outputs] {
        let has_inputs = bundle.has_inputs();
        let balance = if has_inputs {
            amount(1000)
        } else {
            Zatoshis::ZERO
        };
        let explicit = TransactionData::<Authorized>::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            balance.into(),
            Zatoshis::ZERO,
            balance,
            Some(bundle.clone()),
            None,
            None,
            None,
        );
        let balanced = TransactionData::<Authorized>::from_parts_v7_balanced(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            balance.into(),
            Zatoshis::ZERO,
            Some(bundle),
            None,
            None,
            None,
        );
        for result in [explicit, balanced] {
            if has_inputs {
                assert_eq!(result.unwrap().fee_amount(), Some(balance));
            } else {
                assert!(matches!(
                    result,
                    Err(super::TransactionBalanceError::TransparentBalanceMismatch)
                ));
            }
        }
    }
}

#[test]
fn pq_cannot_be_lost_in_legacy_conversions() {
    assert!(LegacyTransparentBundleBytes::try_from(&bundle()).is_err());
    let mut tx = data(bundle());
    tx.version = TxVersion::V6;
    tx.value_pool_deltas = Default::default();
    assert!(matches!(
        tx.digest(TxIdDigester, &()),
        Err(V7DigestError::EffectsVersionMismatch)
    ));
    assert!(tx.freeze().is_err());
}

#[test]
fn pq_byte_layer_preserves_invalid_output_fields_but_typed_conversion_rejects_them() {
    for (value, format, scheme) in [
        (-1, 0, 1),
        (i64::try_from(MAX_MONEY + 1).unwrap(), 0, 1),
        (1, 1, 1),
        (1, 0, 2),
    ] {
        let raw = PqOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(value),
            format,
            scheme,
            pq::Commitment::from_bytes([0; pq::COMMITMENT_BYTES]),
        );
        let mut encoded = Vec::new();
        raw.write(&mut encoded).unwrap();
        assert_eq!(encoded.len(), pq::OUTPUT_BYTES);
        for len in 0..encoded.len() {
            assert!(PqOutputBytes::read(&encoded[..len]).is_err());
        }
        assert_eq!(PqOutputBytes::read(&encoded[..]).unwrap(), raw);
        assert!(pq::Output::<Zatoshis>::try_from(raw).is_err());
    }
}

#[test]
fn pq_only_inputs_require_auth_and_preserve_lock_time() {
    let input = TransparentInputEffectingBytes::from_parts(
        TransparentOutPointBytes::from(&OutPoint::fake()),
        7,
    );
    let effects = TransparentEffectsBytes::from_parts(vec![], vec![])
        .with_pq(vec![input], vec![])
        .with_lock_time(123);
    assert!(!effects.is_empty());
    let mut encoded = Vec::new();
    effects.write(&mut encoded).unwrap();
    assert_eq!(&encoded[..3], &[0, 0, 1]);
    assert_eq!(&encoded[encoded.len() - 4..], &123u32.to_le_bytes());
    let raw = TransparentBundleBytes::from_parts(effects, None).unwrap();
    assert!(raw.to_authorized().is_err());
    let null = pq::Input::<TransparentAuthorized>::new(OutPoint::NULL, auth(), 0);
    assert!(matches!(null, Err(pq::Error::NullPrevout)));
}

#[test]
fn pq_only_authorization_round_trips_and_rejects_wrong_variants_and_list_counts() {
    let bundle = Bundle::from_parts(vec![], vec![], TransparentAuthorized).with_pq(
        vec![pq::Input::new(OutPoint::fake(), auth(), 7).unwrap()],
        vec![coin(7000, 0x66)],
    );
    let tx = data(bundle).freeze().unwrap();
    let context =
        TransparentSigningContext::new(vec![]).with_pq(vec![(OutPoint::fake(), coin(8000, 0x44))]);
    let mut wire = Vec::new();
    tx.write(&mut wire).unwrap();
    let raw = TransactionBytes::read(&wire[..]).unwrap();
    let typed = raw.validate_v7().unwrap();
    let prepared =
        PrecomputedSighashData::new_zip244_with_context(typed.into_data(), &(), &context).unwrap();
    assert_ne!(
        prepared
            .signature_hash(&SignableInput::V7(V7SignatureContext::Pq { index: 0 }))
            .unwrap()
            .as_ref(),
        tx.txid().as_ref()
    );
    let body = raw.body().as_v7().unwrap();
    let effects = body.transparent().unwrap().clone();
    let auth = body.transparent_auth().unwrap();
    assert!(auth.inputs().is_empty());
    assert_eq!(auth.pq_inputs().len(), 1);
    let wrong_variant = TransparentInputAuthBytes::read(&[1, 1, 1, 0x51][..]).unwrap();
    let invalid = TransparentAuthBytes::from_parts(vec![]).with_pq(vec![wrong_variant]);
    assert!(
        TransparentBundleBytes::from_parts(effects.clone(), Some(invalid))
            .unwrap()
            .to_authorized()
            .is_err()
    );
    let wrong_list = TransparentAuthBytes::from_parts(auth.pq_inputs().to_vec());
    assert!(TransparentBundleBytes::from_parts(effects.clone(), Some(wrong_list)).is_err());
    let null = TransparentEffectsBytes::from_parts(vec![], vec![]).with_pq(
        vec![TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from(&OutPoint::NULL),
            7,
        )],
        vec![],
    );
    assert!(
        TransparentBundleBytes::from_parts(null, Some(auth.clone()))
            .unwrap()
            .to_authorized()
            .is_err()
    );
    let no_inputs = effects.with_pq(vec![], vec![PqOutputBytes::from(&coin(7000, 0x66))]);
    assert_eq!(no_inputs.lock_time(), 0);
    assert!(TransparentEffectsBytes::read(&[0, 0, 0xfe, 0xff, 0xff, 0xff, 0xff][..]).is_err());
}
