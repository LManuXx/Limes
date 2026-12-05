//! Exact 64-bit decimal fixed-point arithmetic (`10^-4` scale) with zero
//! IEEE-754 floating-point operations (Invariant #6 of `AGENTS.md`).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::LimesError;

/// Decimal scaling factor ($10^4 = 10{,}000$), giving exact 4-decimal-place
/// precision (e.g., `1.0000` is stored as `10_000_i64`).
pub const DECIMAL_SCALE: i64 = 10_000;

/// Signed 64-bit fixed-point number scaled by $10^{-4}$.
///
/// Eliminates IEEE-754 rounding discrepancies (`0.1 + 0.2 != 0.3`) between CPU
/// runtime checks in WebAssembly and static formal verification in `limes-verify`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[repr(transparent)]
pub struct FixedI64(i64);

impl FixedI64 {
    /// Exact zero (`0.0000`).
    pub const ZERO: Self = Self(0);

    /// Minimum representable fixed-point value.
    pub const MIN: Self = Self(i64::MIN);

    /// Maximum representable fixed-point value.
    pub const MAX: Self = Self(i64::MAX);

    /// Constructs a [`FixedI64`] directly from pre-scaled $10^{-4}$ units.
    #[must_use]
    pub const fn from_scaled(raw: i64) -> Self {
        Self(raw)
    }

    /// Constructs a [`FixedI64`] from a whole integer, checking for overflow.
    ///
    /// # Errors
    /// Returns [`LimesError::ArithmeticOverflow`] if `whole * 10_000` overflows `i64`.
    pub const fn from_integer(whole: i64) -> Result<Self, LimesError> {
        match whole.checked_mul(DECIMAL_SCALE) {
            Some(scaled) => Ok(Self(scaled)),
            None => Err(LimesError::ArithmeticOverflow),
        }
    }

    /// Returns the underlying $10^{-4}$-scaled integer representation.
    #[must_use]
    pub const fn raw_scaled(self) -> i64 {
        self.0
    }

    /// Returns `true` iff `self < 0`.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    /// Checked fixed-point addition (`self + other`).
    ///
    /// # Errors
    /// Returns [`LimesError::ArithmeticOverflow`] on signed 64-bit overflow.
    pub const fn checked_add(self, other: Self) -> Result<Self, LimesError> {
        match self.0.checked_add(other.0) {
            Some(sum) => Ok(Self(sum)),
            None => Err(LimesError::ArithmeticOverflow),
        }
    }

    /// Checked fixed-point subtraction (`self - other`).
    ///
    /// # Errors
    /// Returns [`LimesError::ArithmeticOverflow`] on signed 64-bit underflow/overflow.
    pub const fn checked_sub(self, other: Self) -> Result<Self, LimesError> {
        match self.0.checked_sub(other.0) {
            Some(diff) => Ok(Self(diff)),
            None => Err(LimesError::ArithmeticOverflow),
        }
    }

    /// Parses an ASCII decimal literal (e.g., `"100"`, `"100.25"`, `"-0.0005"`)
    /// without invoking floating-point instructions.
    ///
    /// # Errors
    /// Returns [`LimesError::InvalidFixedPointLiteral`] if the input is empty,
    /// malformed, or has more than 4 fractional digits, or
    /// [`LimesError::ArithmeticOverflow`] if out of range.
    pub fn parse_decimal(input: &str) -> Result<Self, LimesError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(LimesError::InvalidFixedPointLiteral {
                input: input.to_owned(),
                reason: "empty numeric string",
            });
        }

        let (is_neg, unsigned) = if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest)
        } else {
            (false, trimmed)
        };

        if unsigned.is_empty() {
            return Err(LimesError::InvalidFixedPointLiteral {
                input: input.to_owned(),
                reason: "missing digits after sign",
            });
        }

        let (int_str, frac_str) = match unsigned.split_once('.') {
            Some((i, f)) => {
                if i.is_empty() || f.is_empty() || f.contains('.') {
                    return Err(LimesError::InvalidFixedPointLiteral {
                        input: input.to_owned(),
                        reason: "malformed decimal point placement",
                    });
                }
                if f.len() > 4 {
                    return Err(LimesError::InvalidFixedPointLiteral {
                        input: input.to_owned(),
                        reason: "exceeds maximum 4 fractional decimal places (10^-4 scale)",
                    });
                }
                (i, f)
            }
            None => (unsigned, ""),
        };

        if !int_str.bytes().all(|b| b.is_ascii_digit())
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(LimesError::InvalidFixedPointLiteral {
                input: input.to_owned(),
                reason: "non-digit characters in decimal literal",
            });
        }

        // Accumulate in i128 first so `-i64::MIN` edge cases and overflow checks are exact.
        let int_val: i128 = int_str
            .parse::<i128>()
            .map_err(|_| LimesError::ArithmeticOverflow)?;
        let mut frac_val: i128 = if frac_str.is_empty() {
            0
        } else {
            frac_str
                .parse::<i128>()
                .map_err(|_| LimesError::ArithmeticOverflow)?
        };

        let pad_digits = 4_usize.saturating_sub(frac_str.len());
        for _ in 0..pad_digits {
            frac_val = frac_val
                .checked_mul(10)
                .ok_or(LimesError::ArithmeticOverflow)?;
        }

        let scaled_abs = int_val
            .checked_mul(i128::from(DECIMAL_SCALE))
            .and_then(|v| v.checked_add(frac_val))
            .ok_or(LimesError::ArithmeticOverflow)?;

        let signed_i128 = if is_neg {
            scaled_abs
                .checked_neg()
                .ok_or(LimesError::ArithmeticOverflow)?
        } else {
            scaled_abs
        };

        let final_i64 = i64::try_from(signed_i128).map_err(|_| LimesError::ArithmeticOverflow)?;
        Ok(Self(final_i64))
    }
}

impl FromStr for FixedI64 {
    type Err = LimesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_decimal(s)
    }
}

impl fmt::Display for FixedI64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw = i128::from(self.0);
        let sign = if raw < 0 { "-" } else { "" };
        let abs = raw.unsigned_abs();
        let whole = abs / 10_000;
        let frac = abs % 10_000;
        write!(f, "{sign}{whole}.{frac:04}")
    }
}

/// Non-negative fixed-point budget increment ($\delta \ge 0$).
///
/// Prevents *Negative-Amount Budget Reset* exploits where an injected LLM passes
/// `amount: -10000.00` to credit back accumulated session or hourly spend.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[repr(transparent)]
pub struct BudgetDelta(FixedI64);

impl BudgetDelta {
    /// Zero delta (`0.0000`).
    pub const ZERO: Self = Self(FixedI64::ZERO);

    /// Validates that `value >= 0`, rejecting negative budget deltas fail-closed.
    ///
    /// # Errors
    /// Returns [`LimesError::NegativeBudgetDelta`] if `value < 0`.
    pub const fn try_new(value: FixedI64) -> Result<Self, LimesError> {
        if value.is_negative() {
            Err(LimesError::NegativeBudgetDelta {
                raw_scaled: value.raw_scaled(),
            })
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the inner non-negative [`FixedI64`].
    #[must_use]
    pub const fn as_fixed(self) -> FixedI64 {
        self.0
    }

    /// Checked addition of two non-negative budget deltas.
    ///
    /// # Errors
    /// Returns [`LimesError::ArithmeticOverflow`] on overflow.
    pub const fn checked_add(self, other: Self) -> Result<Self, LimesError> {
        match self.0.raw_scaled().checked_add(other.0.raw_scaled()) {
            Some(sum) => Ok(Self(FixedI64::from_scaled(sum))),
            None => Err(LimesError::ArithmeticOverflow),
        }
    }
}

impl TryFrom<FixedI64> for BudgetDelta {
    type Error = LimesError;

    fn try_from(value: FixedI64) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

/// Evaluates the Two-Phase Budget Reservation guard (`committed + inflight + delta <= limit`)
/// using checked 64-bit fixed-point arithmetic.
///
/// # Errors
/// Returns [`LimesError::ArithmeticOverflow`] if summing the components overflows `i64`.
pub const fn two_phase_within_limit(
    committed: BudgetDelta,
    inflight: BudgetDelta,
    delta: BudgetDelta,
    limit: BudgetDelta,
) -> Result<bool, LimesError> {
    let Some(partial) = committed
        .as_fixed()
        .raw_scaled()
        .checked_add(inflight.as_fixed().raw_scaled())
    else {
        return Err(LimesError::ArithmeticOverflow);
    };
    let Some(projected) = partial.checked_add(delta.as_fixed().raw_scaled()) else {
        return Err(LimesError::ArithmeticOverflow);
    };
    Ok(projected <= limit.as_fixed().raw_scaled())
}
