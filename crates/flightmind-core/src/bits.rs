//! Bit-level reader and writer for packed fields. Positions count bits from the
//! start of the buffer, most significant bit first within each byte.

use thiserror::Error;

/// The FX (field extension) flag: bit 0 of an octet.
pub const FX_BIT: u8 = 0x01;

/// The presence bit of position `index` in one FSPEC octet. Position 0 is the most significant
/// bit (0x80), position 7 is the bit before FX (0x01). None for any position of 8 or more.
pub(crate) fn presence_bit(index: usize) -> Option<u8> {
    const FIRST_PRESENCE_BIT: u8 = 0x80;
    u8::try_from(index)
        .ok()
        .and_then(|shift| FIRST_PRESENCE_BIT.checked_shr(u32::from(shift)))
}

#[derive(Debug, PartialEq, Error)]
pub enum BitError {
    #[error("need {need_bits} bits but only {have_bits} remain")]
    Short { need_bits: u64, have_bits: u64 },
    #[error("bit position {bit_pos} is not byte-aligned")]
    Misaligned { bit_pos: u64 },
    #[error("bit width {n} is outside 1..=64")]
    BadWidth { n: u32 },
    #[error("value {value} does not fit in {n} bits")]
    ValueTooWide { value: u64, n: u32 },
}

#[derive(Debug, Clone, Copy)]
pub struct BitReader<'a> {
    data: &'a [u8],
    pos: u64,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn bit_pos(&self) -> u64 {
        self.pos
    }

    pub fn remaining_bits(&self) -> u64 {
        self.total_bits().saturating_sub(self.pos)
    }

    fn total_bits(&self) -> u64 {
        (self.data.len() as u64).saturating_mul(8)
    }

    /// The bit at absolute position `pos`, or `None` past the end of the data.
    fn bit_at(&self, pos: u64) -> Option<u64> {
        let byte = *self.data.get(usize::try_from(pos / 8).ok()?)?;
        let shift = 7u64.checked_sub(pos % 8)?;
        Some(u64::from((byte >> shift) & 1))
    }

    /// Reads `n` bits (1 to 64) as an unsigned value. On error the position does not move.
    pub fn read_bits(&mut self, n: u32) -> Result<u64, BitError> {
        if !(1..=64).contains(&n) {
            return Err(BitError::BadWidth { n });
        }
        let need_bits = u64::from(n);
        let have_bits = self.remaining_bits();
        if need_bits > have_bits {
            return Err(BitError::Short {
                need_bits,
                have_bits,
            });
        }
        let start = self.pos;
        let mut value: u64 = 0;
        for offset in 0..need_bits {
            let bit = self
                .bit_at(start.saturating_add(offset))
                .ok_or(BitError::Short {
                    need_bits,
                    have_bits,
                })?;
            value = value.wrapping_shl(1) | bit;
        }
        self.pos = start.saturating_add(need_bits);
        Ok(value)
    }

    /// Reads 8 bits at any bit position.
    pub fn read_u8(&mut self) -> Result<u8, BitError> {
        // read_bits(8) returns at most 255, so the cast cannot truncate.
        Ok(self.read_bits(8)? as u8)
    }

    /// Reads `n` whole bytes. The position must be byte-aligned.
    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], BitError> {
        if !self.pos.is_multiple_of(8) {
            return Err(BitError::Misaligned { bit_pos: self.pos });
        }
        let need_bits = (n as u64).saturating_mul(8);
        let have_bits = self.remaining_bits();
        if need_bits > have_bits {
            return Err(BitError::Short {
                need_bits,
                have_bits,
            });
        }
        let data = self.data;
        let bytes = usize::try_from(self.pos / 8)
            .ok()
            .and_then(|start| data.get(start..start.checked_add(n)?))
            .ok_or(BitError::Short {
                need_bits,
                have_bits,
            })?;
        self.pos = self.pos.saturating_add(need_bits);
        Ok(bytes)
    }

    /// Reads `n_bytes` whole bytes (consuming them) and returns a reader over just those
    /// bytes. Positions in the returned reader start at zero.
    pub fn sub_reader(&mut self, n_bytes: usize) -> Result<BitReader<'a>, BitError> {
        self.read_bytes(n_bytes).map(BitReader::new)
    }
}

#[derive(Debug, Default)]
pub struct BitWriter {
    bytes: Vec<u8>,
    bit_len: u64,
}

impl BitWriter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends the low `n` bits of `value` (1 to 64), most significant bit first.
    pub fn write_bits(&mut self, value: u64, n: u32) -> Result<(), BitError> {
        if !(1..=64).contains(&n) {
            return Err(BitError::BadWidth { n });
        }
        let fits = n == 64 || value >> n == 0;
        if !fits {
            return Err(BitError::ValueTooWide { value, n });
        }
        for shift in (0..n).rev() {
            if self.bit_len.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let bit = (value >> shift) & 1;
            if bit == 1 {
                // A byte was pushed above whenever bit_len is at a byte boundary, so a last byte exists.
                if let Some(last) = self.bytes.last_mut() {
                    *last |= 0x80 >> (self.bit_len % 8);
                }
            }
            self.bit_len = self.bit_len.saturating_add(1);
        }
        Ok(())
    }

    /// Appends whole bytes. The writer must be byte-aligned.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), BitError> {
        if !self.bit_len.is_multiple_of(8) {
            return Err(BitError::Misaligned {
                bit_pos: self.bit_len,
            });
        }
        self.bytes.extend_from_slice(bytes);
        let added_bits = (bytes.len() as u64).saturating_mul(8);
        self.bit_len = self.bit_len.saturating_add(added_bits);
        Ok(())
    }

    /// Returns the written bytes. Fails if the written bits do not fill whole bytes.
    pub fn into_bytes(self) -> Result<Vec<u8>, BitError> {
        if !self.bit_len.is_multiple_of(8) {
            return Err(BitError::Misaligned {
                bit_pos: self.bit_len,
            });
        }
        Ok(self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn read_bits_crosses_byte_boundaries() -> Result<(), BitError> {
        let data = [0b1010_1100u8, 0b1111_0000];
        let mut reader = BitReader::new(&data);
        assert_eq!(reader.read_bits(3)?, 0b101);
        assert_eq!(reader.read_bits(7)?, 0b0110011);
        assert_eq!(reader.read_bits(6)?, 0b110000);
        assert_eq!(reader.bit_pos(), 16);
        assert_eq!(reader.remaining_bits(), 0);
        Ok(())
    }

    #[test]
    fn read_past_end_is_short_and_keeps_position() -> Result<(), BitError> {
        let data = [0xFFu8];
        let mut reader = BitReader::new(&data);
        reader.read_bits(4)?;
        assert_eq!(
            reader.read_bits(8),
            Err(BitError::Short {
                need_bits: 8,
                have_bits: 4
            })
        );
        assert_eq!(reader.bit_pos(), 4);
        assert_eq!(reader.read_bits(4)?, 0xF);
        Ok(())
    }

    #[test]
    fn presence_bit_is_msb_first_and_none_past_eight() {
        assert_eq!(presence_bit(0), Some(0x80));
        assert_eq!(presence_bit(6), Some(0x02));
        assert_eq!(presence_bit(7), Some(0x01));
        assert_eq!(presence_bit(8), None);
        assert_eq!(presence_bit(usize::MAX), None);
    }

    #[test]
    fn zero_and_65_bit_reads_are_bad_width() {
        let data = [0u8; 9];
        let mut reader = BitReader::new(&data);
        assert_eq!(reader.read_bits(0), Err(BitError::BadWidth { n: 0 }));
        assert_eq!(reader.read_bits(65), Err(BitError::BadWidth { n: 65 }));
        assert_eq!(reader.bit_pos(), 0);
    }

    #[test]
    fn sub_reader_past_end_is_short() {
        let data = [1u8, 2, 3];
        let mut reader = BitReader::new(&data);
        assert_eq!(
            reader.sub_reader(4).err(),
            Some(BitError::Short {
                need_bits: 32,
                have_bits: 24
            })
        );
    }

    proptest! {
        #[test]
        fn write_then_read_returns_the_input(n in 1u32..=64, raw in any::<u64>()) {
            let mask = u64::MAX.checked_shr(64u32.saturating_sub(n)).unwrap_or(0);
            let value = raw & mask;

            let mut writer = BitWriter::new();
            prop_assert!(writer.write_bits(value, n).is_ok());
            // into_bytes needs whole bytes, so pad the written bits with zeros.
            let pad = 8u32.saturating_sub(n % 8) % 8;
            if pad > 0 {
                prop_assert!(writer.write_bits(0, pad).is_ok());
            }
            let bytes = writer
                .into_bytes()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let mut reader = BitReader::new(&bytes);
            prop_assert_eq!(reader.read_bits(n).ok(), Some(value));
        }
    }
}
