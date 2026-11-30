//! Internal representation of an ASTERIX category spec. `asterix_specs` builds it from the
//! JSON files and the codec reads it. Nothing in this module knows the JSON shape.

/// A loaded spec, the REF Expansion attached to it, and the asterix-specs revision it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct RegisteredSpec {
    pub spec: CategorySpec,
    pub re: Option<CategorySpec>,
    pub spec_rev: String,
}

/// One category (Basic, with a UAP) or one Expansion layout (REF, or SP).
#[derive(Debug, Clone, PartialEq)]
pub struct CategorySpec {
    pub kind: SpecKind,
    pub category: u8,
    pub edition: Edition,
    pub fspec: FspecKind,
    /// FRN order: FRN 1 is `slots[0]`. `None` marks an unused slot.
    pub slots: Vec<Option<ItemDef>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SpecKind {
    Basic,
    Expansion,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Edition {
    pub major: u8,
    pub minor: u8,
}

/// How presence bits are laid out before the record fields.
#[derive(Debug, Clone, PartialEq)]
pub enum FspecKind {
    /// Bit 0x01 of each octet is the FX (more octets follow) bit.
    Fx,
    /// `bytes * 8` presence bits, no FX bit.
    Fixed { bytes: u8 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ItemDef {
    pub name: String,
    pub variation: Variation,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    Spare { bits: u16 },
    Item(ItemDef),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Variation {
    /// 1 to 64 bits.
    Element {
        bit_size: u16,
        content: Rule<Content>,
    },
    Group {
        fields: Vec<Field>,
    },
    /// One FX bit follows each group. Each group plus its FX bit is a whole number of bytes.
    Extended {
        groups: Vec<Vec<Field>>,
    },
    Repetitive {
        kind: RepKind,
        element: Box<Variation>,
    },
    Explicit {
        kind: ExplicitKind,
    },
    /// Its FSPEC is always `Fx`: asterix-specs gives Compound no size.
    Compound {
        slots: Vec<Option<ItemDef>>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum RepKind {
    /// Repetition count (REP) followed by `byte_size` bytes per element.
    Regular { byte_size: u8 },
    /// Repetition count is an FX-extended list of octets.
    Fx,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExplicitKind {
    Plain,
    ReservedExpansion,
    SpecialPurpose,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Rule<T> {
    ContextFree(T),
    Dependent {
        path: Vec<Vec<String>>,
        cases: Vec<(Vec<i64>, T)>,
        default: T,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Content {
    Raw,
    Table(Vec<(u64, String)>),
    String(StrKind),
    Bds,
    Integer {
        signed: bool,
        constraints: Vec<Constraint>,
    },
    Quantity {
        signed: bool,
        lsb: Rational,
        unit: String,
        constraints: Vec<Constraint>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum StrKind {
    Ascii,
    Icao,
    Octal,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Constraint {
    EqualTo(Rational),
    NotEqualTo(Rational),
    GreaterThan(Rational),
    GreaterThanOrEqualTo(Rational),
    LessThan(Rational),
    LessThanOrEqualTo(Rational),
}

/// An exact fraction. Always normalised: `den > 0` and `gcd(|num|, den) == 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rational {
    num: i64,
    den: i64,
}

impl Rational {
    /// Builds a normalised fraction. Returns `None` when `den` is zero or the reduced parts
    /// do not fit in i64.
    pub fn new(num: i64, den: i64) -> Option<Rational> {
        from_i128(i128::from(num), i128::from(den))
    }

    pub fn integer(n: i64) -> Rational {
        Rational { num: n, den: 1 }
    }

    pub fn num(&self) -> i64 {
        self.num
    }

    pub fn den(&self) -> i64 {
        self.den
    }

    /// `self / rhs`, computed in i128. `None` when `rhs` is zero or the result does not fit.
    pub fn checked_div(self, rhs: Rational) -> Option<Rational> {
        let num = i128::from(self.num).checked_mul(i128::from(rhs.den))?;
        let den = i128::from(self.den).checked_mul(i128::from(rhs.num))?;
        from_i128(num, den)
    }

    /// `base` raised to `exp`. `None` when the result does not fit in i64.
    pub fn checked_pow(base: i64, exp: u32) -> Option<Rational> {
        let mut result: i128 = 1;
        let mut square = i128::from(base);
        let mut remaining = exp;
        while remaining > 0 {
            if remaining & 1 == 1 {
                result = result.checked_mul(square)?;
            }
            remaining >>= 1;
            // A squared base is only needed if a higher bit of `exp` is set.
            if remaining > 0 {
                square = square.checked_mul(square)?;
            }
        }
        from_i128(result, 1)
    }
}

/// Normalises in i128 (sign moves to the numerator, then both parts are divided by their gcd).
fn from_i128(num: i128, den: i128) -> Option<Rational> {
    if den == 0 {
        return None;
    }
    let (num, den) = if den < 0 {
        (num.checked_neg()?, den.checked_neg()?)
    } else {
        (num, den)
    };
    let divisor = gcd(num.checked_abs()?, den)?;
    Some(Rational {
        num: i64::try_from(num.checked_div(divisor)?).ok()?,
        den: i64::try_from(den.checked_div(divisor)?).ok()?,
    })
}

/// Euclid's algorithm on non-negative values. `gcd(0, d)` is `d`.
fn gcd(mut a: i128, mut b: i128) -> Option<i128> {
    while b != 0 {
        let rest = a.checked_rem(b)?;
        a = b;
        b = rest;
    }
    Some(a)
}

/// Number of FSPEC octets needed for `slots` slots: ceil(slots / 7), since each octet carries 7 presence bits.
pub fn fx_max_bytes(slots: usize) -> usize {
    slots.saturating_add(6).checked_div(7).unwrap_or(0)
}

impl Field {
    /// Size in bits, or `None` when the field has no fixed size.
    pub fn bit_size(&self) -> Option<u32> {
        match self {
            Field::Spare { bits } => Some(u32::from(*bits)),
            Field::Item(item) => item.variation.bit_size(),
        }
    }
}

impl Variation {
    /// Size in bits for Element and Group. `None` for the other kinds, which have no fixed size.
    pub fn bit_size(&self) -> Option<u32> {
        match self {
            Variation::Element { bit_size, .. } => Some(u32::from(*bit_size)),
            Variation::Group { fields } => fields
                .iter()
                .try_fold(0u32, |acc, field| acc.checked_add(field.bit_size()?)),
            _ => None,
        }
    }
}

impl CategorySpec {
    /// Finds an item by its name path. The first name is a slot. Later names search Group,
    /// Extended and Compound children.
    pub fn find(&self, path: &[&str]) -> Option<&ItemDef> {
        let (first, rest) = path.split_first()?;
        let mut current = self
            .slots
            .iter()
            .flatten()
            .find(|item| item.name == *first)?;
        for name in rest {
            current = find_child(&current.variation, name)?;
        }
        Some(current)
    }
}

fn find_child<'a>(variation: &'a Variation, name: &str) -> Option<&'a ItemDef> {
    let find_in = |fields: &'a [Field]| {
        fields.iter().find_map(|field| match field {
            Field::Item(item) if item.name == name => Some(item),
            _ => None,
        })
    };
    match variation {
        Variation::Group { fields } => find_in(fields.as_slice()),
        Variation::Extended { groups } => {
            groups.iter().find_map(|fields| find_in(fields.as_slice()))
        }
        Variation::Compound { slots } => slots.iter().flatten().find(|item| item.name == name),
        _ => None,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    #[test]
    fn rational_new_reduces_to_lowest_terms() {
        assert_eq!(Rational::new(2, 4), Rational::new(1, 2));
    }

    #[test]
    fn rational_new_moves_the_sign_to_the_numerator() {
        let half_negated = Rational::new(1, -2).unwrap();
        assert_eq!((half_negated.num(), half_negated.den()), (-1, 2));
    }

    #[test]
    fn rational_new_rejects_zero_denominator() {
        assert_eq!(Rational::new(1, 0), None);
    }

    #[test]
    fn rational_new_rejects_a_result_outside_i64() {
        assert_eq!(Rational::new(i64::MIN, -1), None);
    }

    #[test]
    fn rational_checked_div_rejects_a_zero_divisor() {
        assert_eq!(Rational::integer(1).checked_div(Rational::integer(0)), None);
    }

    #[test]
    fn rational_checked_pow_fits_2_to_62_and_not_2_to_63() {
        assert!(Rational::checked_pow(2, 62).is_some());
        assert_eq!(Rational::checked_pow(2, 63), None);
    }

    #[test]
    fn fx_max_bytes_is_ceil_of_slots_over_seven() {
        assert_eq!(fx_max_bytes(49), 7);
        assert_eq!(fx_max_bytes(23), 4);
        assert_eq!(fx_max_bytes(2), 1);
    }
}
