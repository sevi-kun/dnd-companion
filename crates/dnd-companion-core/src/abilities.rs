//! Ability-score assignment validation for character creation (spec §4.2,
//! §9). The sheet stores only the resulting scores; the *method* is a
//! creation-time choice validated here:
//!
//! - **standard array**: the six scores must be a permutation of
//!   [15, 14, 13, 12, 10, 8];
//! - **point buy**: each score in 8..=15, total cost ≤ 27 points (the cost
//!   table is identical in the 2014 and 2024 PHB);
//! - **manual**: each score in 1..=30 (racial/background adjustments are
//!   applied by hand in 2014; in 2024 they come from background — either way
//!   the stored score is what the user entered).

use thiserror::Error;

use crate::sheet::{Ability, MAX_SCORE, MIN_SCORE};

/// The standard array (both editions).
pub const STANDARD_ARRAY: [u8; 6] = [15, 14, 13, 12, 10, 8];

/// Point-buy budget (both editions).
pub const POINT_BUY_BUDGET: u32 = 27;

/// Point-buy cost table (identical in the 2014 and 2024 PHB): score → cost.
pub fn point_buy_cost(score: u8) -> Option<u32> {
    match score {
        8 => Some(0),
        9 => Some(1),
        10 => Some(2),
        11 => Some(3),
        12 => Some(4),
        13 => Some(5),
        14 => Some(7),
        15 => Some(9),
        _ => None,
    }
}

/// How the ability scores were assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbilityMethod {
    StandardArray,
    PointBuy,
    Manual,
}

impl AbilityMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AbilityMethod::StandardArray => "standard_array",
            AbilityMethod::PointBuy => "point_buy",
            AbilityMethod::Manual => "manual",
        }
    }
    pub fn parse(s: &str) -> Option<AbilityMethod> {
        match s {
            "standard_array" => Some(AbilityMethod::StandardArray),
            "point_buy" => Some(AbilityMethod::PointBuy),
            "manual" => Some(AbilityMethod::Manual),
            _ => None,
        }
    }
}

/// Why an ability-score assignment was rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AbilityError {
    #[error("score for {0} must be {MIN_SCORE}-{MAX_SCORE}")]
    OutOfRange(&'static str),
    #[error("standard array: scores must be exactly a permutation of [15, 14, 13, 12, 10, 8]")]
    NotStandardArray,
    #[error("point buy: score for {0} must be 8-15")]
    PointBuyRange(&'static str),
    #[error("point buy: total cost {spent} exceeds the budget of {POINT_BUY_BUDGET}")]
    OverBudget { spent: u32 },
}

/// Validates six scores (in [`Ability::ALL`] order) for the chosen method.
pub fn validate_scores(method: AbilityMethod, scores: &[u8; 6]) -> Result<(), AbilityError> {
    match method {
        AbilityMethod::Manual => {
            for (i, score) in scores.iter().enumerate() {
                if !(MIN_SCORE..=MAX_SCORE).contains(score) {
                    return Err(AbilityError::OutOfRange(Ability::ALL[i].as_str()));
                }
            }
            Ok(())
        }
        AbilityMethod::StandardArray => {
            let mut got = *scores;
            let mut want = STANDARD_ARRAY;
            got.sort_unstable();
            want.sort_unstable();
            if got == want {
                Ok(())
            } else {
                Err(AbilityError::NotStandardArray)
            }
        }
        AbilityMethod::PointBuy => {
            let mut spent: u32 = 0;
            for (i, score) in scores.iter().enumerate() {
                let Some(cost) = point_buy_cost(*score) else {
                    return Err(AbilityError::PointBuyRange(Ability::ALL[i].as_str()));
                };
                spent += cost;
            }
            if spent > POINT_BUY_BUDGET {
                return Err(AbilityError::OverBudget { spent });
            }
            Ok(())
        }
    }
}

/// The point-buy cost of a full score array (for UI display).
pub fn point_buy_spent(scores: &[u8; 6]) -> u32 {
    scores
        .iter()
        .map(|s| point_buy_cost(*s).unwrap_or(u32::MAX))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_array_accepts_permutations() {
        assert!(validate_scores(AbilityMethod::StandardArray, &[15, 14, 13, 12, 10, 8]).is_ok());
        assert!(validate_scores(AbilityMethod::StandardArray, &[8, 10, 12, 13, 14, 15]).is_ok());
        assert_eq!(
            validate_scores(AbilityMethod::StandardArray, &[15, 14, 13, 12, 10, 9]),
            Err(AbilityError::NotStandardArray)
        );
        assert_eq!(
            validate_scores(AbilityMethod::StandardArray, &[15, 15, 13, 12, 10, 8]),
            Err(AbilityError::NotStandardArray)
        );
    }

    #[test]
    fn point_buy_costs_match_phb() {
        // 15,14,13,12,10,8 costs 9+7+5+4+2+0 = 27 exactly.
        assert_eq!(point_buy_spent(&[15, 14, 13, 12, 10, 8]), POINT_BUY_BUDGET);
        assert!(validate_scores(AbilityMethod::PointBuy, &[15, 14, 13, 12, 10, 8]).is_ok());
        // swapping 8->9 costs 1 more: over budget.
        assert_eq!(
            validate_scores(AbilityMethod::PointBuy, &[15, 14, 13, 12, 10, 9]),
            Err(AbilityError::OverBudget { spent: 28 })
        );
        // 16 is not buyable.
        assert_eq!(
            validate_scores(AbilityMethod::PointBuy, &[16, 14, 13, 12, 10, 8]),
            Err(AbilityError::PointBuyRange("str"))
        );
        // 7 is not buyable either.
        assert_eq!(
            validate_scores(AbilityMethod::PointBuy, &[7, 14, 13, 12, 10, 8]),
            Err(AbilityError::PointBuyRange("str"))
        );
        // all 8s is free.
        assert!(validate_scores(AbilityMethod::PointBuy, &[8; 6]).is_ok());
    }

    #[test]
    fn manual_allows_full_range() {
        assert!(validate_scores(AbilityMethod::Manual, &[1, 1, 1, 1, 1, 30]).is_ok());
        assert_eq!(
            validate_scores(AbilityMethod::Manual, &[0, 10, 10, 10, 10, 10]),
            Err(AbilityError::OutOfRange("str"))
        );
        assert_eq!(
            validate_scores(AbilityMethod::Manual, &[31, 10, 10, 10, 10, 10]),
            Err(AbilityError::OutOfRange("str"))
        );
    }

    #[test]
    fn method_parse_round_trip() {
        for m in [
            AbilityMethod::StandardArray,
            AbilityMethod::PointBuy,
            AbilityMethod::Manual,
        ] {
            assert_eq!(AbilityMethod::parse(m.as_str()), Some(m));
        }
        assert_eq!(AbilityMethod::parse("ai"), None);
    }
}
