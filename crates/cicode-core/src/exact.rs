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
        let neg = (num < 0) ^ (den < 0);
        let n_abs = num.unsigned_abs();
        let d_abs = den.unsigned_abs();
        let g = gcd_u128(n_abs, d_abs);
        Self::from_reduced_parts(neg, n_abs / g, d_abs / g)
    }

    fn from_reduced_parts(neg: bool, rn: u128, rd: u128) -> Result<Self, String> {
        if rn == 0 {
            return Ok(Self::ZERO);
        }
        let den = i128::try_from(rd).map_err(|_| "rational denominator overflow".to_string())?;
        let min_abs = (i128::MAX as u128) + 1;
        let num = if neg {
            if rn == min_abs {
                i128::MIN
            } else if rn <= i128::MAX as u128 {
                -(rn as i128)
            } else {
                return Err("rational numerator overflow".to_string());
            }
        } else {
            i128::try_from(rn).map_err(|_| "rational numerator overflow".to_string())?
        };
        Ok(Self { num, den })
    }

    fn add_signed(
        self,
        rhs_neg: bool,
        rhs_mag: u128,
        rhs_den: u128,
        op_err: &'static str,
    ) -> Result<Self, String> {
        if rhs_mag == 0 {
            return Ok(self);
        }
        if self.num == 0 {
            let g = gcd_u128(rhs_mag, rhs_den);
            return Self::from_reduced_parts(rhs_neg, rhs_mag / g, rhs_den / g);
        }
        let lhs_neg = self.num < 0;
        let lhs_mag = self.num.unsigned_abs();
        let lhs_den = self.den.unsigned_abs();

        let g = gcd_u128(lhs_den, rhs_den);
        let d1_g = lhs_den / g;
        let d2_g = rhs_den / g;
        let lcm_den = d1_g.checked_mul(rhs_den).ok_or(op_err)?;

        let term1 = lhs_mag.checked_mul(d2_g).ok_or(op_err)?;
        let term2 = rhs_mag.checked_mul(d1_g).ok_or(op_err)?;

        let (res_neg, res_mag) = if lhs_neg == rhs_neg {
            (lhs_neg, term1.checked_add(term2).ok_or(op_err)?)
        } else if term1 >= term2 {
            (lhs_neg, term1 - term2)
        } else {
            (rhs_neg, term2 - term1)
        };

        if res_mag == 0 {
            return Ok(Self::ZERO);
        }
        let g2 = gcd_u128(res_mag, lcm_den);
        Self::from_reduced_parts(res_neg, res_mag / g2, lcm_den / g2)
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
        self.add_signed(
            rhs.num < 0,
            rhs.num.unsigned_abs(),
            rhs.den.unsigned_abs(),
            "rational add overflow",
        )
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, String> {
        self.add_signed(
            rhs.num > 0,
            rhs.num.unsigned_abs(),
            rhs.den.unsigned_abs(),
            "rational sub overflow",
        )
    }

    pub fn checked_mul(self, rhs: Self) -> Result<Self, String> {
        if self.num == 0 || rhs.num == 0 {
            return Ok(Self::ZERO);
        }
        let neg = (self.num < 0) ^ (rhs.num < 0);
        let a = self.num.unsigned_abs();
        let b = self.den.unsigned_abs();
        let c = rhs.num.unsigned_abs();
        let d = rhs.den.unsigned_abs();
        let g1 = gcd_u128(a, d);
        let g2 = gcd_u128(c, b);
        let rn = (a / g1)
            .checked_mul(c / g2)
            .ok_or("rational mul overflow")?;
        let rd = (b / g2)
            .checked_mul(d / g1)
            .ok_or("rational mul overflow")?;
        Self::from_reduced_parts(neg, rn, rd)
    }

    pub fn checked_div(self, rhs: Self) -> Result<Self, String> {
        if rhs.num == 0 {
            return Err("division by zero in exact rational".to_string());
        }
        if self.num == 0 {
            return Ok(Self::ZERO);
        }
        let neg = (self.num < 0) ^ (rhs.num < 0);
        let a = self.num.unsigned_abs();
        let b = self.den.unsigned_abs();
        let c = rhs.den.unsigned_abs();
        let d = rhs.num.unsigned_abs();
        let g1 = gcd_u128(a, d);
        let g2 = gcd_u128(c, b);
        let rn = (a / g1)
            .checked_mul(c / g2)
            .ok_or("rational div overflow")?;
        let rd = (b / g2)
            .checked_mul(d / g1)
            .ok_or("rational div overflow")?;
        Self::from_reduced_parts(neg, rn, rd)
    }

    pub fn checked_neg(self) -> Result<Self, String> {
        let n = self.num.checked_neg().ok_or("rational neg overflow")?;
        Ok(Self {
            num: n,
            den: self.den,
        })
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let trimmed = text.trim();
        if trimmed.contains('.') || trimmed.contains('e') || trimmed.contains('E') {
            return Err(format!(
                "floating-point literal '{}' is forbidden in core cicode",
                trimmed
            ));
        }
        if let Some((a, b)) = trimmed.split_once('/') {
            let n: i128 = a
                .trim()
                .parse()
                .map_err(|_| format!("invalid integer '{}'", a))?;
            let d: i128 = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid integer '{}'", b))?;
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
        // Both denominators are strictly positive (>= 1).
        // First separate negative, zero, and positive numerators without negation overflow.
        let s_lhs = self.num.signum();
        let s_rhs = other.num.signum();
        if s_lhs != s_rhs {
            return s_lhs.cmp(&s_rhs);
        }
        if s_lhs == 0 {
            return Ordering::Equal;
        }
        let a_n = self.num.unsigned_abs();
        let a_d = self.den.unsigned_abs();
        let b_n = other.num.unsigned_abs();
        let b_d = other.den.unsigned_abs();
        if s_lhs > 0 {
            cmp_pos_u128(a_n, a_d, b_n, b_d)
        } else {
            // Both negative: -(|a|) vs -(|b|) is |b| vs |a|.
            cmp_pos_u128(b_n, b_d, a_n, a_d)
        }
    }
}

/// Exact overflow-free comparison of positive rationals `a_n / a_d` and `b_n / b_d`
/// (`a_n, b_n >= 1`, `a_d, b_d >= 1`) via continued-fraction Euclidean division.
fn cmp_pos_u128(mut a_n: u128, mut a_d: u128, mut b_n: u128, mut b_d: u128) -> Ordering {
    // Fast path when exact 128-bit cross-products fit without overflow.
    if let (Some(lhs), Some(rhs)) = (a_n.checked_mul(b_d), b_n.checked_mul(a_d)) {
        return lhs.cmp(&rhs);
    }
    let mut flip = false;
    loop {
        let a_q = a_n / a_d;
        let b_q = b_n / b_d;
        if a_q != b_q {
            let ord = a_q.cmp(&b_q);
            return if flip { ord.reverse() } else { ord };
        }
        let a_r = a_n % a_d;
        let b_r = b_n % b_d;
        match (a_r == 0, b_r == 0) {
            (true, true) => return Ordering::Equal,
            (true, false) => {
                return if flip {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (false, true) => {
                return if flip {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (false, false) => {
                // a = a_q + 1 / (a_d / a_r), b = b_q + 1 / (b_d / b_r).
                // Reciprocal inversion on positive remainders reverses strict inequality.
                a_n = a_d;
                a_d = a_r;
                b_n = b_d;
                b_d = b_r;
                flip = !flip;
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
    use std::cmp::Ordering;

    use super::Rational;

    /// Independent 256-bit unsigned product `[u64; 4]` (big-endian limbs) for test verification.
    fn mul_u128_wide(x: u128, y: u128) -> (u128, u128) {
        let x_lo = x & 0xFFFF_FFFF_FFFF_FFFF;
        let x_hi = x >> 64;
        let y_lo = y & 0xFFFF_FFFF_FFFF_FFFF;
        let y_hi = y >> 64;

        let p0 = x_lo * y_lo;
        let p1 = x_lo * y_hi;
        let p2 = x_hi * y_lo;
        let p3 = x_hi * y_hi;

        let mid1 = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFF) + (p2 & 0xFFFF_FFFF_FFFF_FFFF);
        let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid1 >> 64);
        let lo = (p0 & 0xFFFF_FFFF_FFFF_FFFF) | (mid1 << 64);
        (hi, lo)
    }

    fn oracle_cmp(a: Rational, b: Rational) -> Ordering {
        let sa = a.num().signum();
        let sb = b.num().signum();
        if sa != sb {
            return sa.cmp(&sb);
        }
        if sa == 0 {
            return Ordering::Equal;
        }
        let lhs = mul_u128_wide(a.num().unsigned_abs(), b.den().unsigned_abs());
        let rhs = mul_u128_wide(b.num().unsigned_abs(), a.den().unsigned_abs());
        if sa > 0 { lhs.cmp(&rhs) } else { rhs.cmp(&lhs) }
    }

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

    #[test]
    fn r08_counterexample_near_i128_max_does_not_overflow() {
        let d = i128::MAX / 3 + 1; // (2^127 + 1) / 3
        let a = Rational::new(3, 4).unwrap();
        let b = Rational::new((1_i128 << 125) - 1, d).unwrap();
        assert_eq!(a.cmp(&b), Ordering::Greater);
        assert_eq!(b.cmp(&a), Ordering::Less);

        // Negated counterparts must invert ordering cleanly.
        let neg_a = a.checked_neg().unwrap();
        let neg_b = b.checked_neg().unwrap();
        assert_eq!(neg_a.cmp(&neg_b), Ordering::Less);
        assert_eq!(neg_b.cmp(&neg_a), Ordering::Greater);
    }

    #[test]
    fn rational_cmp_extremes_signs_antisymmetry_and_transitivity() {
        let d_hi = i128::MAX;
        let d_hi_m1 = i128::MAX - 1;
        let d_r08 = i128::MAX / 3 + 1;

        let samples = [
            Rational::from_int(i128::MIN),
            Rational::from_int(i128::MIN + 1),
            Rational::new(-d_hi, 2).unwrap(),
            Rational::new(-d_hi_m1, 2).unwrap(),
            Rational::new(-1, 1).unwrap(),
            Rational::new(-3, 4).unwrap(),
            Rational::new(-((1_i128 << 125) - 1), d_r08).unwrap(),
            Rational::new(-1, d_hi).unwrap(),
            Rational::ZERO,
            Rational::new(1, d_hi).unwrap(),
            Rational::new(1, d_hi_m1).unwrap(),
            Rational::new((1_i128 << 125) - 1, d_r08).unwrap(),
            Rational::new(3, 4).unwrap(),
            Rational::new(d_hi - 2, d_hi - 1).unwrap(),
            Rational::new(d_hi - 1, d_hi).unwrap(),
            Rational::ONE,
            Rational::new(d_hi, d_hi - 1).unwrap(),
            Rational::new(d_hi - 1, d_hi - 2).unwrap(),
            Rational::new(d_hi_m1, 2).unwrap(),
            Rational::new(d_hi, 2).unwrap(),
            Rational::from_int(i128::MAX - 1),
            Rational::from_int(i128::MAX),
        ];

        // Verify strict ascending order of samples and agreement with 256-bit cross-product oracle.
        for i in 0..samples.len() {
            assert_eq!(samples[i].cmp(&samples[i]), Ordering::Equal);
            for j in 0..samples.len() {
                let actual = samples[i].cmp(&samples[j]);
                let expected = i.cmp(&j);
                assert_eq!(
                    actual, expected,
                    "sample[{}] ({}) vs sample[{}] ({})",
                    i, samples[i], j, samples[j]
                );
                assert_eq!(actual, oracle_cmp(samples[i], samples[j]));
                // Antisymmetry
                assert_eq!(samples[j].cmp(&samples[i]), actual.reverse());
            }
        }

        // Explicit transitivity check over all triples.
        for i in 0..samples.len() {
            for j in 0..samples.len() {
                for k in 0..samples.len() {
                    if samples[i] < samples[j] && samples[j] < samples[k] {
                        assert!(samples[i] < samples[k]);
                    }
                    if samples[i] <= samples[j] && samples[j] <= samples[k] {
                        assert!(samples[i] <= samples[k]);
                    }
                }
            }
        }
    }

    #[test]
    fn i128_min_prereduction_and_horizon_42_lcm_no_overflow() {
        // Reducible i128::MIN numerators and denominators reduce in u128 before signed conversion!
        let half_min = Rational::new(i128::MIN, 2).unwrap();
        assert_eq!(half_min.num(), -(1_i128 << 126));
        assert_eq!(half_min.den(), 1);

        let recip_half_min = Rational::new(2, i128::MIN).unwrap();
        assert_eq!(recip_half_min.num(), -1);
        assert_eq!(recip_half_min.den(), 1_i128 << 126);

        let pos_half_min = Rational::new(i128::MIN, -2).unwrap();
        assert_eq!(pos_half_min.num(), 1_i128 << 126);
        assert_eq!(pos_half_min.den(), 1);

        let both_min = Rational::new(i128::MIN, i128::MIN).unwrap();
        assert_eq!(both_min, Rational::ONE);

        // Irreducible i128::MIN denominator or +|i128::MIN| numerator returns clean Err without panic.
        assert!(Rational::new(1, i128::MIN).is_err());
        assert!(Rational::new(i128::MIN, -1).is_err());

        // checked_div and checked_sub handle i128::MIN via u128 reduction cleanly.
        assert_eq!(
            Rational::from_int(2)
                .checked_div(Rational::from_int(i128::MIN))
                .unwrap(),
            recip_half_min
        );
        assert_eq!(
            Rational::from_int(i128::MIN)
                .checked_sub(Rational::from_int(i128::MIN))
                .unwrap(),
            Rational::ZERO
        );

        // 3^42 denominator addition, subtraction, and cross-reduced multiplication do not overflow i128.
        let mut pow3_42: i128 = 1;
        for _ in 0..42 {
            pow3_42 *= 3;
        }
        let x = Rational::new(1, pow3_42).unwrap();
        let y = Rational::new(2, pow3_42).unwrap();
        let sum = x.checked_add(y).unwrap();
        assert_eq!(sum, Rational::new(1, pow3_42 / 3).unwrap());
        assert_eq!(sum.checked_sub(x).unwrap(), y);
        assert_eq!(
            x.checked_mul(Rational::from_int(pow3_42)).unwrap(),
            Rational::ONE
        );
    }
}
