use std::cmp::Ordering;
use std::fmt;

/// Exact rational number `num / den` (`den > 0`, `gcd(|num|, den) == 1`).
/// Zero IEEE-754 floating-point values exist anywhere in `cicode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Rational {
    num: i128,
    den: i128,
}

impl Rational {
    pub const ZERO: Self = Self { num: 0, den: 1 };
    pub const ONE: Self = Self { num: 1, den: 1 };

    pub fn from_int(n: i128) -> Self {
        Self { num: n, den: 1 }
    }

    pub fn new(num: i128, den: i128) -> Result<Self, String> {
        if den == 0 {
            return Err("division by zero in exact rational".to_string());
        }
        if num == 0 {
            return Ok(Self::ZERO);
        }
        let (n, d) = if den < 0 {
            let n = num.checked_neg().ok_or("rational numerator overflow")?;
            let d = den.checked_neg().ok_or("rational denominator overflow")?;
            (n, d)
        } else {
            (num, den)
        };
        let g = gcd_u128(n.unsigned_abs(), d.unsigned_abs()) as i128;
        Ok(Self {
            num: n / g,
            den: d / g,
        })
    }

    pub fn num(self) -> i128 {
        self.num
    }

    pub fn den(self) -> i128 {
        self.den
    }

    pub fn is_integer(self) -> bool {
        self.den == 1
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, String> {
        let a = self.num.checked_mul(rhs.den).ok_or("rational add overflow")?;
        let b = rhs.num.checked_mul(self.den).ok_or("rational add overflow")?;
        let n = a.checked_add(b).ok_or("rational add overflow")?;
        let d = self.den.checked_mul(rhs.den).ok_or("rational add overflow")?;
        Self::new(n, d)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, String> {
        let neg = rhs.checked_neg()?;
        self.checked_add(neg)
    }

    pub fn checked_mul(self, rhs: Self) -> Result<Self, String> {
        let n = self.num.checked_mul(rhs.num).ok_or("rational mul overflow")?;
        let d = self.den.checked_mul(rhs.den).ok_or("rational mul overflow")?;
        Self::new(n, d)
    }

    pub fn checked_div(self, rhs: Self) -> Result<Self, String> {
        if rhs.num == 0 {
            return Err("division by zero in exact rational".to_string());
        }
        let n = self.num.checked_mul(rhs.den).ok_or("rational div overflow")?;
        let d = self.den.checked_mul(rhs.num).ok_or("rational div overflow")?;
        Self::new(n, d)
    }

    pub fn checked_neg(self) -> Result<Self, String> {
        let n = self.num.checked_neg().ok_or("rational neg overflow")?;
        Ok(Self { num: n, den: self.den })
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let trimmed = text.trim();
        if trimmed.contains('.') || trimmed.contains('e') || trimmed.contains('E') {
            return Err(format!("floating-point literal '{}' is forbidden in core cicode", trimmed));
        }
        if let Some((a, b)) = trimmed.split_once('/') {
            let n: i128 = a.trim().parse().map_err(|_| format!("invalid integer '{}'", a))?;
            let d: i128 = b.trim().parse().map_err(|_| format!("invalid integer '{}'", b))?;
            Self::new(n, d)
        } else {
            let n: i128 = trimmed
                .parse()
                .map_err(|_| format!("invalid integer '{}'", trimmed))?;
            Ok(Self::from_int(n))
        }
    }
}

impl Ord for Rational {
    fn cmp(&self, other: &Self) -> Ordering {
        // Both denominators are strictly positive.
        match (self.num.checked_mul(other.den), other.num.checked_mul(self.den)) {
            (Some(lhs), Some(rhs)) => lhs.cmp(&rhs),
            _ => {
                // Fallback via sign + integer/remainder comparison when cross-products exceed i128.
                let lhs_q = self.num.div_euclid(self.den);
                let rhs_q = other.num.div_euclid(other.den);
                match lhs_q.cmp(&rhs_q) {
                    Ordering::Equal => {
                        let lhs_r = self.num.rem_euclid(self.den);
                        let rhs_r = other.num.rem_euclid(other.den);
                        (lhs_r * other.den).cmp(&(rhs_r * self.den))
                    }
                    ord => ord,
                }
            }
        }
    }
}

impl PartialOrd for Rational {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Rational {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.den == 1 {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

#[cfg(test)]
mod tests {
    use super::Rational;

    #[test]
    fn exact_r02_gap_and_reduction() {
        let a = Rational::new(23, 50).unwrap();
        let b = Rational::new(9, 20).unwrap();
        let diff = a.checked_sub(b).unwrap();
        assert_eq!(diff, Rational::new(1, 100).unwrap());
        assert_eq!(diff.to_string(), "1/100");
        assert!(Rational::parse("1.5").is_err());
        assert_eq!(Rational::parse("61/52").unwrap().to_string(), "61/52");
        assert_eq!(Rational::new(-6, -3).unwrap().to_string(), "2");
    }
}
