//! Spec registry. `SpecRegistry::builtin` checks and loads the two vendored asterix-specs files
//! (CAT021 2.4 and its REF 1.4 Reserved Expansion layout) once at startup.
pub mod asterix_specs;
pub mod builtin;
pub mod ir;
pub mod overlay;

use crate::codec::value::DecodeCtx;
use asterix_specs::{parse_spec, SpecError};
use builtin::{check_sha256, CAT021_JSON, CAT021_SHA256, REF021_JSON, REF021_SHA256, SPEC_REV};
use ir::{CategorySpec, ExplicitKind, RegisteredSpec, SpecKind, Variation};
use overlay::LoadedOverlay;

#[derive(Debug, Clone, PartialEq)]
pub struct SpecRegistry {
    categories: Vec<RegisteredSpec>,
    /// Overlays loaded by `with_overlay_dir`. Empty for `builtin`.
    overlays: Vec<LoadedOverlay>,
}

impl SpecRegistry {
    pub fn builtin() -> Result<SpecRegistry, SpecError> {
        check_sha256("cat021-2.4.json", CAT021_JSON.as_bytes(), CAT021_SHA256)?;
        check_sha256("ref021-1.4.json", REF021_JSON.as_bytes(), REF021_SHA256)?;
        let spec = parse_spec(CAT021_JSON)?;
        let re = parse_spec(REF021_JSON)?;
        attach_re(&spec, &re)?;
        Ok(SpecRegistry {
            categories: vec![RegisteredSpec {
                spec,
                re: Some(re),
                spec_rev: SPEC_REV.to_string(),
            }],
            overlays: Vec::new(),
        })
    }

    /// The overlays loaded into this registry, in file name order.
    pub fn overlays(&self) -> &[LoadedOverlay] {
        &self.overlays
    }

    /// The decoding context for this registry. It borrows the overlays.
    pub fn decode_ctx(&self) -> DecodeCtx<'_> {
        DecodeCtx::with_overlays(&self.overlays)
    }

    /// The loaded spec for `cat`, or `None` when no spec covers that category.
    pub fn get(&self, cat: u8) -> Option<&RegisteredSpec> {
        self.categories
            .iter()
            .find(|loaded| loaded.spec.category == cat)
    }
}

/// The REF Expansion must match the category, and the Basic spec must hold exactly one
/// `ReservedExpansion` slot for it to attach to.
fn attach_re(basic: &CategorySpec, re: &CategorySpec) -> Result<(), SpecError> {
    if re.kind != SpecKind::Expansion {
        return Err(SpecError::Invalid {
            path: String::new(),
            rule: "the RE spec must be an Expansion".to_string(),
        });
    }
    if re.category != basic.category {
        return Err(SpecError::Invalid {
            path: String::new(),
            rule: format!(
                "RE category {} does not match the Basic category {}",
                re.category, basic.category
            ),
        });
    }
    let reserved_slots = basic
        .slots
        .iter()
        .flatten()
        .filter(|item| {
            matches!(
                item.variation,
                Variation::Explicit {
                    kind: ExplicitKind::ReservedExpansion
                }
            )
        })
        .count();
    if reserved_slots != 1 {
        return Err(SpecError::Invalid {
            path: String::new(),
            rule: format!(
                "the Basic spec has {reserved_slots} ReservedExpansion slots, expected 1"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
mod tests {
    use super::ir::*;
    use super::*;

    fn cat021() -> CategorySpec {
        SpecRegistry::builtin()
            .unwrap()
            .get(21)
            .unwrap()
            .spec
            .clone()
    }

    fn ref014() -> CategorySpec {
        SpecRegistry::builtin()
            .unwrap()
            .get(21)
            .unwrap()
            .re
            .clone()
            .unwrap()
    }

    fn item<'a>(spec: &'a CategorySpec, name: &str) -> &'a ItemDef {
        spec.find(&[name]).expect("item exists")
    }

    /// Counts Compound nodes at any depth, including inside groups and repetitions.
    fn count_compounds(slots: &[Option<ItemDef>]) -> usize {
        slots
            .iter()
            .flatten()
            .map(|item| count_in(&item.variation))
            .sum()
    }

    fn count_in(variation: &Variation) -> usize {
        match variation {
            Variation::Compound { slots } => 1 + count_compounds(slots),
            Variation::Group { fields } => fields.iter().map(field_compounds).sum(),
            Variation::Extended { groups } => groups.iter().flatten().map(field_compounds).sum(),
            Variation::Repetitive { element, .. } => count_in(element),
            _ => 0,
        }
    }

    fn field_compounds(field: &Field) -> usize {
        match field {
            Field::Item(item) => count_in(&item.variation),
            Field::Spare { .. } => 0,
        }
    }

    #[test]
    fn builtin_registry_covers_cat021_and_no_cat023() {
        let registry = SpecRegistry::builtin().unwrap();
        assert!(registry.get(21).is_some());
        assert!(registry.get(23).is_none());
    }

    #[test]
    fn cat021_root_is_basic_with_49_fx_slots_and_44_items() {
        let spec = cat021();
        assert_eq!(spec.kind, SpecKind::Basic);
        assert_eq!(spec.category, 21);
        assert_eq!(spec.edition, Edition { major: 2, minor: 4 });
        assert_eq!(spec.fspec, FspecKind::Fx);
        assert_eq!(spec.slots.len(), 49);
        assert_eq!(spec.slots.iter().flatten().count(), 44);
        assert!((42..=46).all(|frn| spec.slots.get(frn).unwrap().is_none()));
        let re = spec.slots.get(47).unwrap().as_ref().unwrap();
        assert_eq!(re.name, "RE");
        assert_eq!(
            re.variation,
            Variation::Explicit {
                kind: ExplicitKind::ReservedExpansion
            }
        );
        let sp = spec.slots.get(48).unwrap().as_ref().unwrap();
        assert_eq!(sp.name, "SP");
        assert_eq!(
            sp.variation,
            Variation::Explicit {
                kind: ExplicitKind::SpecialPurpose
            }
        );
        assert_eq!(fx_max_bytes(spec.slots.len()), 7);
    }

    #[test]
    fn ref_is_expansion_with_fixed_one_byte_fspec_and_eight_items() {
        let re = ref014();
        assert_eq!(re.kind, SpecKind::Expansion);
        assert_eq!(re.edition, Edition { major: 1, minor: 4 });
        assert_eq!(re.fspec, FspecKind::Fixed { bytes: 1 });
        let names: Vec<&str> = re
            .slots
            .iter()
            .flatten()
            .map(|item| item.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["BPS", "SH", "NAV", "GAO", "SGV", "STA", "TNH", "MES"]
        );
        assert_eq!(re.slots.len(), 8);
    }

    #[test]
    fn compounds_are_three_in_cat021_and_one_in_ref() {
        assert_eq!(count_compounds(&cat021().slots), 3);
        assert_eq!(count_compounds(&ref014().slots), 1);
    }

    #[test]
    fn compound_110_220_295_and_mes_have_the_expected_subfields() {
        let cat = cat021();
        let names = |v: &Variation| -> Vec<String> {
            match v {
                Variation::Compound { slots } => {
                    slots.iter().flatten().map(|i| i.name.clone()).collect()
                }
                other => panic!("not a Compound: {other:?}"),
            }
        };
        assert_eq!(names(&item(&cat, "110").variation), ["TIS", "TID"]);
        assert_eq!(
            names(&item(&cat, "220").variation),
            ["WS", "WD", "TMP", "TRB"]
        );
        assert_eq!(names(&item(&cat, "295").variation).len(), 23);
        let re = ref014();
        assert_eq!(
            names(&item(&re, "MES").variation),
            ["SUM", "PNO", "EM1", "XP", "FOM", "M2"]
        );
    }

    #[test]
    fn fx_max_bytes_is_one_for_small_compounds_and_ceil_for_295() {
        let cat = cat021();
        let slots_of = |name: &str| match &item(&cat, name).variation {
            Variation::Compound { slots } => slots.len(),
            other => panic!("not a Compound: {other:?}"),
        };
        assert_eq!(fx_max_bytes(slots_of("110")), 1);
        assert_eq!(fx_max_bytes(slots_of("220")), 1);
        let re = ref014();
        let mes_slots = match &item(&re, "MES").variation {
            Variation::Compound { slots } => slots.len(),
            other => panic!("not a Compound: {other:?}"),
        };
        assert_eq!(fx_max_bytes(mes_slots), 1);
        assert_eq!(fx_max_bytes(slots_of("295")), 4);
    }

    #[test]
    fn item_220_trb_is_unsigned_between_0_and_15() {
        let cat = cat021();
        let trb = cat.find(&["220", "TRB"]).expect("220/TRB exists");
        assert_eq!(
            trb.variation,
            Variation::Element {
                bit_size: 8,
                content: Rule::ContextFree(Content::Integer {
                    signed: false,
                    constraints: vec![
                        Constraint::GreaterThanOrEqualTo(Rational::integer(0)),
                        Constraint::LessThanOrEqualTo(Rational::integer(15)),
                    ],
                }),
            }
        );
    }

    #[test]
    fn item_150_as_is_dependent_on_150_im_with_two_cases() {
        let cat = cat021();
        let as_item = cat.find(&["150", "AS"]).expect("150/AS exists");
        match &as_item.variation {
            Variation::Element {
                content:
                    Rule::Dependent {
                        path,
                        cases,
                        default,
                    },
                ..
            } => {
                assert_eq!(path, &vec![vec!["150".to_string(), "IM".to_string()]]);
                assert_eq!(default, &Content::Raw);
                let keys: Vec<&Vec<i64>> = cases.iter().map(|(key, _)| key).collect();
                assert_eq!(keys, [&vec![0], &vec![1]]);
            }
            other => panic!("150/AS is not Dependent: {other:?}"),
        }
    }

    #[test]
    fn item_250_is_one_byte_regular_repetition_of_64_bit_bds() {
        let cat = cat021();
        assert_eq!(
            item(&cat, "250").variation,
            Variation::Repetitive {
                kind: RepKind::Regular { byte_size: 1 },
                element: Box::new(Variation::Element {
                    bit_size: 64,
                    content: Rule::ContextFree(Content::Bds),
                }),
            }
        );
    }

    #[test]
    fn quantity_lsbs_are_exact_for_230_295_and_ref_bps() {
        let cat = cat021();
        let re = ref014();
        let lsb_of = |variation: &Variation| match variation {
            Variation::Element {
                content: Rule::ContextFree(Content::Quantity { lsb, .. }),
                ..
            } => *lsb,
            other => panic!("not a Quantity element: {other:?}"),
        };
        assert_eq!(
            lsb_of(&item(&cat, "230").variation),
            Rational::new(1, 100).unwrap()
        );
        let aos = cat.find(&["295", "AOS"]).expect("295/AOS exists");
        assert_eq!(lsb_of(&aos.variation), Rational::new(1, 10).unwrap());
        match &aos.variation {
            Variation::Element {
                content: Rule::ContextFree(Content::Quantity { constraints, .. }),
                ..
            } => assert!(constraints.contains(&Constraint::LessThanOrEqualTo(
                Rational::new(51, 2).unwrap()
            ))),
            other => panic!("295/AOS is not a Quantity: {other:?}"),
        }
        let bps = re.find(&["BPS", "BPS"]).expect("BPS/BPS exists");
        assert_eq!(lsb_of(&bps.variation), Rational::new(1, 10).unwrap());
        match &bps.variation {
            Variation::Element {
                content: Rule::ContextFree(Content::Quantity { constraints, .. }),
                ..
            } => {
                assert!(
                    constraints.contains(&Constraint::GreaterThanOrEqualTo(Rational::integer(0)))
                );
                assert!(constraints.contains(&Constraint::LessThanOrEqualTo(
                    Rational::new(819, 2).unwrap()
                )));
            }
            other => panic!("BPS/BPS is not a Quantity: {other:?}"),
        }
    }

    #[test]
    fn builtin_is_repeatable_and_the_registry_is_send_and_sync() {
        assert_eq!(
            SpecRegistry::builtin().unwrap(),
            SpecRegistry::builtin().unwrap()
        );
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SpecRegistry>();
    }
}
