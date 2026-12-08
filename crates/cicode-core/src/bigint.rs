//! Arbitrary-precision unsigned/signed integers (`BigUint`, `BigInt`) and canonical reduced
//! rationals (`BigRational`), plus exact Gaussian elimination over `QQ`.
//! Zero floating-point operations or representations anywhere in this module.

use std::cmp::Ordering;
use std::fmt;
use std::ops::{Add, Mul, Neg, Sub};

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BigUint {
    // Little-endian base 2^32 limbs; canonical invariant: top limb != 0 (empty Vec for zero).
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Self { limbs: vec![1] }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            let lo = v as u32;
            let hi = (v >> 32) as u32;
            if hi == 0 {
                Self { limbs: vec![lo] }
            } else {
                Self {
                    limbs: vec![lo, hi],
                }
            }
        }
    }

    pub fn from_usize(v: usize) -> Self {
        Self::from_u64(v as u64)
    }

    pub fn from_u128(v: u128) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let mut res = Self {
            limbs: vec![
                v as u32,
                (v >> 32) as u32,
                (v >> 64) as u32,
                (v >> 96) as u32,
            ],
        };
        res.normalize();
        res
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn is_one(&self) -> bool {
        self.limbs.len() == 1 && self.limbs[0] == 1
    }

    pub fn to_u64(&self) -> Option<u64> {
        match self.limbs.len() {
            0 => Some(0),
            1 => Some(self.limbs[0] as u64),
            2 => Some((self.limbs[0] as u64) | ((self.limbs[1] as u64) << 32)),
            _ => None,
        }
    }

    pub fn to_usize(&self) -> Option<usize> {
        self.to_u64().and_then(|u| usize::try_from(u).ok())
    }

    pub fn to_u128(&self) -> Option<u128> {
        if self.limbs.len() > 4 {
            return None;
        }
        let mut acc = 0_u128;
        for (i, &limb) in self.limbs.iter().enumerate() {
            acc |= (limb as u128) << (i * 32);
        }
        Some(acc)
    }

    pub fn bit_len(&self) -> usize {
        if let Some(&top) = self.limbs.last() {
            (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
        } else {
            0
        }
    }

    fn get_bit(&self, bit_idx: usize) -> bool {
        let limb_idx = bit_idx / 32;
        if limb_idx >= self.limbs.len() {
            return false;
        }
        let offset = bit_idx % 32;
        ((self.limbs[limb_idx] >> offset) & 1) != 0
    }

    fn set_bit(&mut self, bit_idx: usize) {
        let limb_idx = bit_idx / 32;
        if self.limbs.len() <= limb_idx {
            self.limbs.resize(limb_idx + 1, 0);
        }
        self.limbs[limb_idx] |= 1_u32 << (bit_idx % 32);
    }

    fn shl1_in_place(&mut self) {
        let mut carry = 0_u32;
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn or_lsb1(&mut self) {
        if self.limbs.is_empty() {
            self.limbs.push(1);
        } else {
            self.limbs[0] |= 1;
        }
    }

    pub fn add_ref(&self, other: &Self) -> Self {
        let max_len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(max_len + 1);
        let mut carry = 0_u64;
        for idx in 0..max_len {
            let a = self.limbs.get(idx).copied().unwrap_or(0) as u64;
            let b = other.limbs.get(idx).copied().unwrap_or(0) as u64;
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    pub fn sub_exact(&self, other: &Self) -> Result<Self, String> {
        if self < other {
            return Err("BigUint underflow in sub_exact".to_string());
        }
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0_i64;
        for idx in 0..self.limbs.len() {
            let a = self.limbs[idx] as i64;
            let b = other.limbs.get(idx).copied().unwrap_or(0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1_i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut res = Self { limbs: out };
        res.normalize();
        Ok(res)
    }

    pub fn mul_u32(&self, rhs: u32) -> Self {
        if self.is_zero() || rhs == 0 {
            return Self::zero();
        }
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0_u64;
        let r = rhs as u64;
        for &limb in &self.limbs {
            let prod = (limb as u64) * r + carry;
            out.push(prod as u32);
            carry = prod >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    pub fn add_u32(&self, rhs: u32) -> Self {
        if rhs == 0 {
            return self.clone();
        }
        let mut out = self.limbs.clone();
        let mut carry = rhs as u64;
        for limb in &mut out {
            let sum = (*limb as u64) + carry;
            *limb = sum as u32;
            carry = sum >> 32;
            if carry == 0 {
                break;
            }
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    pub fn mul_ref(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0_u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0_u64;
            let a64 = a as u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = a64 * (b as u64) + (out[i + j] as u64) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            if carry != 0 {
                out[i + other.limbs.len()] = carry as u32;
            }
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    pub fn div_rem_u32(&self, divisor: u32) -> Result<(Self, u32), String> {
        if divisor == 0 {
            return Err("division by zero in BigUint::div_rem_u32".to_string());
        }
        if self.is_zero() {
            return Ok((Self::zero(), 0));
        }
        let mut quot = vec![0_u32; self.limbs.len()];
        let mut rem = 0_u64;
        let d = divisor as u64;
        for idx in (0..self.limbs.len()).rev() {
            let cur = (rem << 32) | (self.limbs[idx] as u64);
            quot[idx] = (cur / d) as u32;
            rem = cur % d;
        }
        let mut q = Self { limbs: quot };
        q.normalize();
        Ok((q, rem as u32))
    }

    pub fn div_rem_u64(&self, divisor: u64) -> Result<(Self, u64), String> {
        if divisor == 0 {
            return Err("division by zero in BigUint::div_rem_u64".to_string());
        }
        if self.is_zero() {
            return Ok((Self::zero(), 0));
        }
        let mut quot = vec![0_u32; self.limbs.len()];
        let mut rem = 0_u128;
        let d = divisor as u128;
        for idx in (0..self.limbs.len()).rev() {
            let cur = (rem << 32) | (self.limbs[idx] as u128);
            quot[idx] = (cur / d) as u32;
            rem = cur % d;
        }
        let mut q = Self { limbs: quot };
        q.normalize();
        Ok((q, rem as u64))
    }

    pub fn div_rem(&self, divisor: &Self) -> Result<(Self, Self), String> {
        if divisor.is_zero() {
            return Err("division by zero in BigUint::div_rem".to_string());
        }
        if self < divisor {
            return Ok((Self::zero(), self.clone()));
        }
        if let Some(d64) = divisor.to_u64() {
            let (q, r) = self.div_rem_u64(d64)?;
            return Ok((q, Self::from_u64(r)));
        }
        let mut quot = Self::zero();
        let mut rem = Self::zero();
        let nbits = self.bit_len();
        for bit_idx in (0..nbits).rev() {
            rem.shl1_in_place();
            if self.get_bit(bit_idx) {
                rem.or_lsb1();
            }
            if &rem >= divisor {
                rem = rem.sub_exact(divisor)?;
                quot.set_bit(bit_idx);
            }
        }
        quot.normalize();
        rem.normalize();
        Ok((quot, rem))
    }

    pub fn gcd(mut a: Self, mut b: Self) -> Self {
        while !b.is_zero() {
            if let (Some(mut ua), Some(mut ub)) = (a.to_u64(), b.to_u64()) {
                while ub != 0 {
                    let r = ua % ub;
                    ua = ub;
                    ub = r;
                }
                return Self::from_u64(ua);
            }
            let (_, r) = a.div_rem(&b).expect("non-zero b in gcd");
            a = b;
            b = r;
        }
        a
    }

    pub fn from_dec_str(s: &str) -> Result<Self, String> {
        if s.is_empty() {
            return Err("empty decimal string".to_string());
        }
        let mut acc = Self::zero();
        for b in s.bytes() {
            if !b.is_ascii_digit() {
                return Err(format!("invalid decimal digit in {s:?}"));
            }
            acc = acc.mul_u32(10).add_u32((b - b'0') as u32);
        }
        Ok(acc)
    }

    pub fn to_dec_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut cur = self.clone();
        let mut chunks: Vec<u32> = Vec::new();
        while !cur.is_zero() {
            let (q, r) = cur.div_rem_u32(1_000_000_000).expect("non-zero base");
            chunks.push(r);
            cur = q;
        }
        let mut out = String::new();
        if let Some(&top) = chunks.last() {
            out.push_str(&top.to_string());
            for &chunk in chunks[..chunks.len() - 1].iter().rev() {
                out.push_str(&format!("{chunk:09}"));
            }
        }
        out
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                    match a.cmp(b) {
                        Ordering::Equal => continue,
                        non_eq => return non_eq,
                    }
                }
                Ordering::Equal
            }
            non_eq => non_eq,
        }
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for BigUint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_dec_string())
    }
}

impl fmt::Display for BigUint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_dec_string())
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BigInt {
    // -1, 0, or 1; sign == 0 iff mag.is_zero().
    sign: i8,
    mag: BigUint,
}

impl BigInt {
    pub fn zero() -> Self {
        Self {
            sign: 0,
            mag: BigUint::zero(),
        }
    }

    pub fn one() -> Self {
        Self {
            sign: 1,
            mag: BigUint::one(),
        }
    }

    pub fn from_parts(sign: i8, mag: BigUint) -> Self {
        if mag.is_zero() || sign == 0 {
            Self::zero()
        } else {
            Self {
                sign: if sign < 0 { -1 } else { 1 },
                mag,
            }
        }
    }

    pub fn from_u64(v: u64) -> Self {
        Self::from_parts(1, BigUint::from_u64(v))
    }

    pub fn from_usize(v: usize) -> Self {
        Self::from_parts(1, BigUint::from_usize(v))
    }

    pub fn from_i64(v: i64) -> Self {
        if v == 0 {
            Self::zero()
        } else if v < 0 {
            Self::from_parts(-1, BigUint::from_u64(v.unsigned_abs()))
        } else {
            Self::from_parts(1, BigUint::from_u64(v as u64))
        }
    }

    pub fn from_i128(v: i128) -> Self {
        if v == 0 {
            Self::zero()
        } else if v < 0 {
            Self::from_parts(-1, BigUint::from_u128(v.unsigned_abs()))
        } else {
            Self::from_parts(1, BigUint::from_u128(v as u128))
        }
    }

    pub fn is_zero(&self) -> bool {
        self.sign == 0
    }

    pub fn is_negative(&self) -> bool {
        self.sign < 0
    }

    pub fn is_positive(&self) -> bool {
        self.sign > 0
    }

    pub fn signum(&self) -> i8 {
        self.sign
    }

    pub fn magnitude(&self) -> &BigUint {
        &self.mag
    }

    pub fn abs(&self) -> Self {
        Self::from_parts(1, self.mag.clone())
    }

    pub fn to_i64(&self) -> Option<i64> {
        if self.sign == 0 {
            return Some(0);
        }
        let u = self.mag.to_u64()?;
        if self.sign > 0 {
            i64::try_from(u).ok()
        } else if u == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            i64::try_from(u).ok().map(|x| -x)
        }
    }

    pub fn to_i128(&self) -> Option<i128> {
        if self.sign == 0 {
            return Some(0);
        }
        let u = self.mag.to_u128()?;
        if self.sign > 0 {
            i128::try_from(u).ok()
        } else if u == (i128::MAX as u128) + 1 {
            Some(i128::MIN)
        } else {
            i128::try_from(u).ok().map(|x| -x)
        }
    }

    pub fn to_usize(&self) -> Option<usize> {
        if self.sign < 0 {
            return None;
        }
        self.mag.to_usize()
    }

    pub fn parse_strict(s: &str) -> Result<Self, String> {
        if s.is_empty() {
            return Err("empty integer string".to_string());
        }
        if s == "0" {
            return Ok(Self::zero());
        }
        let (neg, digits) = if let Some(rest) = s.strip_prefix('-') {
            (true, rest)
        } else {
            (false, s)
        };
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(format!("invalid canonical integer string {s:?}"));
        }
        let mag = BigUint::from_dec_str(digits)?;
        Ok(Self::from_parts(if neg { -1 } else { 1 }, mag))
    }

    pub fn parse_relaxed(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty integer string".to_string());
        }
        let (neg, digits) = if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest)
        } else {
            (false, trimmed)
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid integer '{trimmed}'"));
        }
        let mag = BigUint::from_dec_str(digits)?;
        Ok(Self::from_parts(if neg { -1 } else { 1 }, mag))
    }

    pub fn add_ref(&self, other: &Self) -> Self {
        if self.sign == 0 {
            return other.clone();
        }
        if other.sign == 0 {
            return self.clone();
        }
        if self.sign == other.sign {
            Self::from_parts(self.sign, self.mag.add_ref(&other.mag))
        } else {
            match self.mag.cmp(&other.mag) {
                Ordering::Equal => Self::zero(),
                Ordering::Greater => {
                    let diff = self.mag.sub_exact(&other.mag).expect("self > other");
                    Self::from_parts(self.sign, diff)
                }
                Ordering::Less => {
                    let diff = other.mag.sub_exact(&self.mag).expect("other > self");
                    Self::from_parts(other.sign, diff)
                }
            }
        }
    }

    pub fn sub_ref(&self, other: &Self) -> Self {
        self.add_ref(&(-other.clone()))
    }

    pub fn mul_ref(&self, other: &Self) -> Self {
        if self.sign == 0 || other.sign == 0 {
            Self::zero()
        } else {
            Self::from_parts(self.sign * other.sign, self.mag.mul_ref(&other.mag))
        }
    }
}

impl Neg for BigInt {
    type Output = Self;
    fn neg(self) -> Self::Output {
        Self::from_parts(-self.sign, self.mag)
    }
}

impl Add for BigInt {
    type Output = Self;
    fn add(self, rhs: Self) -> Self::Output {
        self.add_ref(&rhs)
    }
}

impl Sub for BigInt {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self::Output {
        self.sub_ref(&rhs)
    }
}

impl Mul for BigInt {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self::Output {
        self.mul_ref(&rhs)
    }
}

impl Ord for BigInt {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.sign.cmp(&other.sign) {
            Ordering::Equal => match self.sign {
                0 => Ordering::Equal,
                1 => self.mag.cmp(&other.mag),
                _ => other.mag.cmp(&self.mag),
            },
            non_eq => non_eq,
        }
    }
}

impl PartialOrd for BigInt {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for BigInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.sign < 0 {
            write!(f, "-{}", self.mag.to_dec_string())
        } else {
            write!(f, "{}", self.mag.to_dec_string())
        }
    }
}

impl fmt::Debug for BigInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BigRational {
    num: BigInt,
    den: BigUint,
}

impl BigRational {
    pub fn zero() -> Self {
        Self {
            num: BigInt::zero(),
            den: BigUint::one(),
        }
    }

    pub fn one() -> Self {
        Self {
            num: BigInt::one(),
            den: BigUint::one(),
        }
    }

    pub fn new(num: BigInt, den: BigUint) -> Result<Self, String> {
        if den.is_zero() {
            return Err("BigRational denominator must be non-zero".to_string());
        }
        if num.is_zero() {
            return Ok(Self::zero());
        }
        let g = BigUint::gcd(num.magnitude().clone(), den.clone());
        if g.is_one() {
            Ok(Self { num, den })
        } else {
            let (rn, _) = num.magnitude().div_rem(&g)?;
            let (rd, _) = den.div_rem(&g)?;
            Ok(Self {
                num: BigInt::from_parts(num.signum(), rn),
                den: rd,
            })
        }
    }

    pub fn from_bigint(num: BigInt) -> Self {
        Self {
            num,
            den: BigUint::one(),
        }
    }

    pub fn from_i64(n: i64) -> Self {
        Self {
            num: BigInt::from_i64(n),
            den: BigUint::one(),
        }
    }

    pub fn from_i128(n: i128) -> Self {
        Self {
            num: BigInt::from_i128(n),
            den: BigUint::one(),
        }
    }

    pub fn from_u64_ratio(n: u64, d: u64) -> Result<Self, String> {
        Self::new(BigInt::from_u64(n), BigUint::from_u64(d))
    }

    pub fn from_i64_ratio(n: i64, d: i64) -> Result<Self, String> {
        if d == 0 {
            return Err("zero denominator".to_string());
        }
        let sign_flip = if d < 0 { -1 } else { 1 };
        let num = BigInt::from_i64(n).mul_ref(&BigInt::from_i64(sign_flip));
        Self::new(num, BigUint::from_u64(d.unsigned_abs()))
    }

    pub fn numerator(&self) -> &BigInt {
        &self.num
    }

    pub fn denominator(&self) -> &BigUint {
        &self.den
    }

    pub fn is_zero(&self) -> bool {
        self.num.is_zero()
    }

    pub fn is_negative(&self) -> bool {
        self.num.is_negative()
    }

    pub fn is_positive(&self) -> bool {
        self.num.is_positive()
    }

    pub fn is_integer(&self) -> bool {
        self.den.is_one()
    }

    pub fn abs(&self) -> Self {
        Self {
            num: self.num.abs(),
            den: self.den.clone(),
        }
    }

    pub fn parse_canonical_strict(s: &str) -> Result<Self, String> {
        if s == "0" {
            return Ok(Self::zero());
        }
        if let Some((num_s, den_s)) = s.split_once('/') {
            let num = BigInt::parse_strict(num_s)?;
            if num.is_zero() {
                return Err(format!("zero rational must be written '0', got {s:?}"));
            }
            if den_s.is_empty()
                || den_s.starts_with('0')
                || !den_s.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(format!("invalid rational denominator in {s:?}"));
            }
            let den = BigUint::from_dec_str(den_s)?;
            if den.is_zero() || den.is_one() {
                return Err(format!("non-reduced denominator in {s:?}"));
            }
            let g = BigUint::gcd(num.magnitude().clone(), den.clone());
            if !g.is_one() {
                return Err(format!("non-reduced rational string {s:?}"));
            }
            Ok(Self { num, den })
        } else {
            let num = BigInt::parse_strict(s)?;
            Ok(Self {
                num,
                den: BigUint::one(),
            })
        }
    }

    pub fn parse_relaxed(text: &str) -> Result<Self, String> {
        let trimmed = text.trim();
        if trimmed.contains('.') || trimmed.contains('e') || trimmed.contains('E') {
            return Err(format!(
                "floating-point literal '{trimmed}' is forbidden in core cicode"
            ));
        }
        if let Some((a, b)) = trimmed.split_once('/') {
            let n = BigInt::parse_relaxed(a)?;
            let d = BigInt::parse_relaxed(b)?;
            if d.is_zero() {
                return Err("division by zero in exact rational".to_string());
            }
            let sign = n.signum() * d.signum();
            Self::new(
                BigInt::from_parts(sign, n.magnitude().clone()),
                d.magnitude().clone(),
            )
        } else {
            Ok(Self::from_bigint(BigInt::parse_relaxed(trimmed)?))
        }
    }

    pub fn to_canonical_string(&self) -> String {
        if self.num.is_zero() {
            "0".to_string()
        } else if self.den.is_one() {
            self.num.to_string()
        } else {
            format!("{}/{}", self.num, self.den)
        }
    }

    pub fn add_ref(&self, other: &Self) -> Self {
        if self.is_zero() {
            return other.clone();
        }
        if other.is_zero() {
            return self.clone();
        }
        if self.den == other.den {
            return Self::new(self.num.add_ref(&other.num), self.den.clone())
                .expect("non-zero shared denominator");
        }
        let d1 = BigInt::from_parts(1, self.den.clone());
        let d2 = BigInt::from_parts(1, other.den.clone());
        let num = self.num.mul_ref(&d2).add_ref(&other.num.mul_ref(&d1));
        let den = self.den.mul_ref(&other.den);
        Self::new(num, den).expect("product of non-zero denominators is non-zero")
    }

    pub fn sub_ref(&self, other: &Self) -> Self {
        self.add_ref(&(-other.clone()))
    }

    pub fn mul_ref(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let num = self.num.mul_ref(&other.num);
        let den = self.den.mul_ref(&other.den);
        Self::new(num, den).expect("product of non-zero denominators is non-zero")
    }

    pub fn checked_div(&self, other: &Self) -> Result<Self, String> {
        if other.is_zero() {
            return Err("division by zero in BigRational::checked_div".to_string());
        }
        if self.is_zero() {
            return Ok(Self::zero());
        }
        let sign = self.num.signum() * other.num.signum();
        let num_mag = self.num.magnitude().mul_ref(&other.den);
        let den_mag = self.den.mul_ref(other.num.magnitude());
        Self::new(BigInt::from_parts(sign, num_mag), den_mag)
    }
}

impl Neg for BigRational {
    type Output = Self;
    fn neg(self) -> Self::Output {
        Self {
            num: -self.num,
            den: self.den,
        }
    }
}

impl Add for BigRational {
    type Output = Self;
    fn add(self, rhs: Self) -> Self::Output {
        self.add_ref(&rhs)
    }
}

impl Sub for BigRational {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self::Output {
        self.sub_ref(&rhs)
    }
}

impl Mul for BigRational {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self::Output {
        self.mul_ref(&rhs)
    }
}

impl Ord for BigRational {
    fn cmp(&self, other: &Self) -> Ordering {
        let lhs = self.num.mul_ref(&BigInt::from_parts(1, other.den.clone()));
        let rhs = other.num.mul_ref(&BigInt::from_parts(1, self.den.clone()));
        lhs.cmp(&rhs)
    }
}

impl PartialOrd for BigRational {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for BigRational {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_canonical_string())
    }
}

impl fmt::Debug for BigRational {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Solve `A * X = B` exactly over `BigRational` via Gauss-Jordan elimination,
/// verifying `A * X == B` before returning.
pub fn solve_linear_system(
    a: &[Vec<BigRational>],
    b: &[Vec<BigRational>],
) -> Result<Vec<Vec<BigRational>>, String> {
    let n = a.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    if b.len() != n {
        return Err(format!(
            "dimension mismatch in linear solve: A has {n} rows, B has {} rows",
            b.len()
        ));
    }
    let m = b[0].len();
    for (idx, row) in a.iter().enumerate() {
        if row.len() != n {
            return Err(format!(
                "matrix A row {idx} has length {} != {n}",
                row.len()
            ));
        }
    }
    for (idx, row) in b.iter().enumerate() {
        if row.len() != m {
            return Err(format!(
                "matrix B row {idx} has length {} != {m}",
                row.len()
            ));
        }
    }

    let mut aug_a: Vec<Vec<BigRational>> = a.to_vec();
    let mut aug_b: Vec<Vec<BigRational>> = b.to_vec();

    for col in 0..n {
        let pivot_row = (col..n)
            .find(|&r| !aug_a[r][col].is_zero())
            .ok_or_else(|| "singular matrix in exact BigRational linear system".to_string())?;

        if pivot_row != col {
            aug_a.swap(col, pivot_row);
            aug_b.swap(col, pivot_row);
        }

        let piv = aug_a[col][col].clone();
        for j in col..n {
            aug_a[col][j] = aug_a[col][j].checked_div(&piv)?;
        }
        for k in 0..m {
            aug_b[col][k] = aug_b[col][k].checked_div(&piv)?;
        }

        for r in 0..n {
            if r == col || aug_a[r][col].is_zero() {
                continue;
            }
            let factor = aug_a[r][col].clone();
            aug_a[r][col] = BigRational::zero();
            for j in (col + 1)..n {
                if !aug_a[col][j].is_zero() {
                    let prod = factor.mul_ref(&aug_a[col][j]);
                    aug_a[r][j] = aug_a[r][j].sub_ref(&prod);
                }
            }
            for k in 0..m {
                if !aug_b[col][k].is_zero() {
                    let prod = factor.mul_ref(&aug_b[col][k]);
                    aug_b[r][k] = aug_b[r][k].sub_ref(&prod);
                }
            }
        }
    }

    // Independent exact residual verification: A * X == B.
    for i in 0..n {
        for k in 0..m {
            let mut sum = BigRational::zero();
            for j in 0..n {
                if !a[i][j].is_zero() && !aug_b[j][k].is_zero() {
                    sum = sum.add_ref(&a[i][j].mul_ref(&aug_b[j][k]));
                }
            }
            if sum != b[i][k] {
                return Err(format!(
                    "exact linear solve residual check failed at ({i}, {k}): got {sum}, expected {}",
                    b[i][k]
                ));
            }
        }
    }

    Ok(aug_b)
}

#[cfg(test)]
mod tests {
    use super::{BigInt, BigRational, BigUint, solve_linear_system};

    #[test]
    fn i128_boundary_roundtrip_and_beyond() {
        for sample in [
            0_i128,
            1,
            -1,
            i64::MIN as i128,
            i64::MAX as i128,
            i128::MIN,
            i128::MIN + 1,
            i128::MAX - 1,
            i128::MAX,
        ] {
            let bi = BigInt::from_i128(sample);
            assert_eq!(bi.to_i128(), Some(sample));
            assert_eq!(BigInt::parse_strict(&sample.to_string()).unwrap(), bi);
        }

        let above_max = BigInt::from_i128(i128::MAX).add_ref(&BigInt::one());
        assert_eq!(above_max.to_i128(), None);
        assert_eq!(
            above_max.to_string(),
            "170141183460469231731687303715884105728"
        );

        let below_min = BigInt::from_i128(i128::MIN).sub_ref(&BigInt::one());
        assert_eq!(below_min.to_i128(), None);
        assert_eq!(
            below_min.to_string(),
            "-170141183460469231731687303715884105729"
        );
    }

    #[test]
    fn bigrational_reduction_and_exact_linear_solve() {
        let mut p4_66 = BigUint::one();
        for _ in 0..66 {
            p4_66 = p4_66.mul_u32(4);
        }
        assert_eq!(p4_66.to_u128(), None);
        let r = BigRational::new(BigInt::from_u64(4), p4_66.clone()).unwrap();
        let (exp_den, rem) = p4_66.div_rem_u32(4).unwrap();
        assert_eq!(rem, 0);
        assert_eq!(r.numerator(), &BigInt::one());
        assert_eq!(r.denominator(), &exp_den);

        let a = vec![
            vec![BigRational::from_i64(2), BigRational::from_i64(1)],
            vec![BigRational::from_i64(5), BigRational::from_i64(3)],
        ];
        let b = vec![
            vec![BigRational::from_i64(1)],
            vec![BigRational::from_i64(2)],
        ];
        let x = solve_linear_system(&a, &b).unwrap();
        assert_eq!(x[0][0], BigRational::from_i64(1));
        assert_eq!(x[1][0], BigRational::from_i64(-1));
    }
}
