// Regression cases from two 2-sat merchant receipts. The denomination list changes
// after the first sale; the advertised price alone cannot identify the card debit.
use fedimint_card_pos_core::plan::{OutputFloors, solve};

#[test]
fn two_sats_has_two_distinct_card_debits_for_these_wallets() {
    let floors = OutputFloors { preferred: 512, minimum: 16 };
    let price = 2_000;
    let fee = |_: u64| 10;
    for (notes, debit, proceeds, fees) in [(vec![2_097_152, 2_048, 1_024], 3_072, 2_992, 80), (vec![2_097_152], 4_096, 3_936, 160)] {
        let result = solve(&notes, price, 20, &fee, floors).unwrap();
        let input: u64 = result.inputs.iter().map(|index| notes[*index]).sum();
        let change: u64 = result.change.iter().sum();
        assert_eq!(input - change, debit);
        assert_eq!(result.till.iter().sum::<u64>(), proceeds);
        assert_eq!(price + result.overpay, proceeds);
        assert_eq!(debit - proceeds, fees);
    }
}
