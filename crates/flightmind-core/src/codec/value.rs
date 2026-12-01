//! Decoded values and the record they make up (ADR-001, "Decoded value (internal type)").
//! Exact types: see plan step 7 (addendum 3).
use crate::fault::{Fault, FaultCode};
use crate::spec::overlay::LoadedOverlay;
use std::sync::Arc;

/// One decoded item. Raw bits are kept so that re-encoding is byte-exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Raw bits, right-aligned; sign and scaling are applied from the IR when read.
    Element {
        raw: u64,
    },
    /// `spares`: one entry per Spare field in field order, zero or not. A spare wider than 64 bits is stored as consecutive 64-bit chunks, most significant first, last chunk the remainder.
    Group {
        items: Vec<(String, Value)>,
        spares: Vec<u64>,
    },
    /// Items and spares of the present groups only, in order; groups_present >= 1.
    Extended {
        groups_present: usize,
        items: Vec<(String, Value)>,
        spares: Vec<u64>,
    },
    Repetitive {
        elements: Vec<Value>,
    },
    /// `raw` is the content after the length octet (0..=254 bytes); L = raw.len() + 1.
    /// `decoded`: the content as `Value::Compound` when an RE layout or an overlay decoded it; None
    /// for Plain, SP without overlay, or a contained inner fault.
    /// `overlay`: the key is always present. It is the label `<id>@<version>` of the overlay
    /// applied to this content, whether decoding succeeded or failed, and None when no overlay
    /// was applied.
    Explicit {
        raw: Vec<u8>,
        decoded: Option<Box<Value>>,
        overlay: Option<Arc<str>>,
    },
    /// Present items in FRN order.
    Compound {
        items: Vec<(String, Value)>,
    },
}

/// The decoded items of one record, with every fault raised while decoding it.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub items: Vec<(String, Value)>,
    pub faults: Vec<Fault>,
}

impl Record {
    /// The top-level item with this name.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.items
            .iter()
            .find(|(item_name, _)| item_name == name)
            .map(|(_, value)| value)
    }

    /// Walks items by name through Group, Extended and Compound; must end on Element. Does not enter Repetitive or Explicit. None if any step is missing.
    pub fn element_raw(&self, path: &[String]) -> Option<u64> {
        let (first, rest) = path.split_first()?;
        let mut value = self.get(first)?;
        for name in rest {
            value = child(value, name)?;
        }
        match value {
            Value::Element { raw } => Some(*raw),
            _ => None,
        }
    }

    /// True if any fault is WarnNoncanonicalFx.
    pub fn has_noncanonical_fspec(&self) -> bool {
        self.faults
            .iter()
            .any(|fault| fault.code == FaultCode::WarnNoncanonicalFx)
    }
}

/// The named child of a value that holds named items.
fn child<'v>(value: &'v Value, name: &str) -> Option<&'v Value> {
    let items = match value {
        Value::Group { items, .. } | Value::Extended { items, .. } | Value::Compound { items } => {
            items
        }
        _ => return None,
    };
    items
        .iter()
        .find(|(item_name, _)| item_name == name)
        .map(|(_, child)| child)
}

/// Context for decoding. It borrows the overlays of a registry.
#[derive(Debug, Clone, Copy, Default)]
pub struct DecodeCtx<'r> {
    overlays: &'r [LoadedOverlay],
}

impl DecodeCtx<'static> {
    /// A context with no overlays loaded.
    pub fn none() -> DecodeCtx<'static> {
        DecodeCtx { overlays: &[] }
    }
}

impl<'r> DecodeCtx<'r> {
    pub fn with_overlays(overlays: &'r [LoadedOverlay]) -> DecodeCtx<'r> {
        DecodeCtx { overlays }
    }

    pub fn overlays(&self) -> &'r [LoadedOverlay] {
        self.overlays
    }
}

/// A record that failed to decode. `partial` holds the top-level items decoded before the fault.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordFault {
    pub fault: Fault,
    pub partial: Record,
}
