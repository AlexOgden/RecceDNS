use thiserror::Error;

pub const INLINE_PACKET_SIZE: usize = 512;
pub const MAX_PACKET_SIZE: usize = 65_535;
pub const MAX_QNAME_WIRE_LEN: usize = 255;
const MAX_QNAME_JUMPS: usize = 128;
const DNS_HEADER_LEN: usize = 12;
const MAX_QNAME_LENGTH: usize = 253;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketBufferError {
    #[error("exceeds maximum DNS packet size")]
    PacketTooLarge,
    #[error("end of buffer")]
    EndOfBuffer,
    #[error("position overflow")]
    PositionOverflow,
    #[error("position out of bounds")]
    PositionOutOfBounds,
    #[error("compression jump limit exceeded")]
    JumpLimitExceeded,
    #[error("compression pointer out of bounds")]
    CompressionPointerOutOfBounds,
    #[error("compression pointer into DNS header")]
    CompressionPointerIntoHeader,
    #[error("compression pointer must point backward")]
    CompressionPointerNotBackward,
    #[error("qname exceeds maximum length")]
    QnameTooLong,
    #[error("invalid DNS label type flags")]
    InvalidLabelFlags,
    #[error("empty domain label")]
    EmptyLabel,
    #[error("domain label exceeds 63 bytes")]
    LabelTooLong,
}

type Result<T> = std::result::Result<T, PacketBufferError>;

// Intentional: avoids heap allocation on the hot path for <=512B UDP DNS packets.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum BufferStorage {
    Inline([u8; INLINE_PACKET_SIZE]),
    Heap(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct PacketBuffer {
    storage: BufferStorage,
    pos: usize,
    len: usize,
}

impl PartialEq for PacketBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.pos == other.pos
            && self.len == other.len
            && self.as_slice()[..self.len] == other.as_slice()[..self.len]
    }
}

impl Eq for PacketBuffer {}

impl Default for PacketBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketBuffer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            storage: BufferStorage::Inline([0; INLINE_PACKET_SIZE]),
            pos: 0,
            len: 0,
        }
    }

    #[cfg(test)]
    pub fn with_capacity(capacity: usize) -> Result<Self> {
        if capacity > MAX_PACKET_SIZE {
            return Err(PacketBufferError::PacketTooLarge);
        }
        if capacity <= INLINE_PACKET_SIZE {
            return Ok(Self::new());
        }
        Ok(Self {
            storage: BufferStorage::Heap(vec![0; capacity]),
            pos: 0,
            len: 0,
        })
    }

    pub fn from_vec(data: Vec<u8>) -> Result<Self> {
        if data.len() > MAX_PACKET_SIZE {
            return Err(PacketBufferError::PacketTooLarge);
        }
        let len = data.len();
        Ok(Self {
            storage: BufferStorage::Heap(data),
            pos: 0,
            len,
        })
    }

    pub fn from_slice(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_PACKET_SIZE {
            return Err(PacketBufferError::PacketTooLarge);
        }
        if data.len() > INLINE_PACKET_SIZE {
            return Ok(Self {
                storage: BufferStorage::Heap(data.to_vec()),
                pos: 0,
                len: data.len(),
            });
        }
        let mut buffer = Self::new();
        buffer.set_data(data)?;
        Ok(buffer)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    const fn capacity(&self) -> usize {
        match &self.storage {
            BufferStorage::Inline(_) => INLINE_PACKET_SIZE,
            BufferStorage::Heap(buf) => buf.len(),
        }
    }

    fn as_slice(&self) -> &[u8] {
        match &self.storage {
            BufferStorage::Inline(buf) => buf,
            BufferStorage::Heap(buf) => buf,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match &mut self.storage {
            BufferStorage::Inline(buf) => buf,
            BufferStorage::Heap(buf) => buf,
        }
    }

    #[must_use]
    pub fn get_buffer_to_pos(&self) -> &[u8] {
        let end = self.pos.min(self.len);
        &self.as_slice()[..end]
    }

    pub fn set_data(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PACKET_SIZE {
            return Err(PacketBufferError::PacketTooLarge);
        }

        if data.len() <= INLINE_PACKET_SIZE {
            match &mut self.storage {
                BufferStorage::Inline(buf) => buf[..data.len()].copy_from_slice(data),
                BufferStorage::Heap(_) => {
                    let mut buf = [0u8; INLINE_PACKET_SIZE];
                    buf[..data.len()].copy_from_slice(data);
                    self.storage = BufferStorage::Inline(buf);
                }
            }
        } else if let BufferStorage::Heap(buf) = &mut self.storage {
            buf.clear();
            buf.extend_from_slice(data);
        } else {
            self.storage = BufferStorage::Heap(data.to_vec());
        }

        self.len = data.len();
        self.pos = 0;

        Ok(())
    }

    pub fn step(&mut self, steps: usize) -> Result<()> {
        let new_pos = self
            .pos
            .checked_add(steps)
            .ok_or(PacketBufferError::PositionOverflow)?;
        if new_pos > self.len {
            return Err(PacketBufferError::EndOfBuffer);
        }
        self.pos = new_pos;

        Ok(())
    }

    pub const fn set_pos(&mut self, pos: usize) -> Result<()> {
        if pos > self.len {
            return Err(PacketBufferError::PositionOutOfBounds);
        }
        self.pos = pos;

        Ok(())
    }

    #[cfg(test)]
    pub fn set_u16(&mut self, pos: usize, val: u16) -> Result<()> {
        let hi_pos = pos
            .checked_add(1)
            .ok_or(PacketBufferError::PositionOverflow)?;
        if hi_pos >= self.len {
            return Err(PacketBufferError::PositionOutOfBounds);
        }
        let bytes = self.as_mut_slice();
        bytes[pos] = (val >> 8) as u8;
        bytes[hi_pos] = (val & 0xFF) as u8;
        Ok(())
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        if self.pos >= self.len {
            return Err(PacketBufferError::EndOfBuffer);
        }
        let result = self.as_slice()[self.pos];
        self.pos += 1;

        Ok(result)
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        let new_pos = self
            .pos
            .checked_add(2)
            .ok_or(PacketBufferError::PositionOverflow)?;
        if new_pos > self.len {
            return Err(PacketBufferError::EndOfBuffer);
        }
        let slice = self.as_slice();
        let result = u16::from_be_bytes([slice[self.pos], slice[self.pos + 1]]);
        self.pos = new_pos;

        Ok(result)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        let new_pos = self
            .pos
            .checked_add(4)
            .ok_or(PacketBufferError::PositionOverflow)?;
        if new_pos > self.len {
            return Err(PacketBufferError::EndOfBuffer);
        }
        let slice = self.as_slice();
        let result = u32::from_be_bytes([
            slice[self.pos],
            slice[self.pos + 1],
            slice[self.pos + 2],
            slice[self.pos + 3],
        ]);
        self.pos = new_pos;

        Ok(result)
    }

    pub fn read_slice(&mut self, len: usize) -> Result<&[u8]> {
        let new_pos = self
            .pos
            .checked_add(len)
            .ok_or(PacketBufferError::PositionOverflow)?;
        if new_pos > self.len {
            return Err(PacketBufferError::EndOfBuffer);
        }
        let start = self.pos;
        self.pos = new_pos;
        Ok(&self.as_slice()[start..new_pos])
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>> {
        Ok(self.read_slice(len)?.to_vec())
    }

    pub fn read_qname(&mut self, outstr: &mut String) -> Result<()> {
        let orig_out_len = outstr.len();
        match self.read_qname_inner(outstr) {
            Ok(end_pos) => self.set_pos(end_pos),
            Err(err) => {
                outstr.truncate(orig_out_len);
                Err(err)
            }
        }
    }

    fn read_qname_inner(&self, outstr: &mut String) -> Result<usize> {
        let start_pos = self.pos();
        let mut pos = start_pos;
        let mut max_offset = start_pos;
        let mut first_jump_next_pos: Option<usize> = None;
        let mut jumps_performed = 0;
        let mut decoded_len = 0usize;
        let mut delim = "";

        loop {
            let len = self.get_byte(pos)?;
            match len & 0xC0 {
                0xC0 => {
                    if jumps_performed >= MAX_QNAME_JUMPS {
                        return Err(PacketBufferError::JumpLimitExceeded);
                    }
                    let next_pos = pos
                        .checked_add(2)
                        .ok_or(PacketBufferError::PositionOverflow)?;
                    if next_pos > self.len {
                        return Err(PacketBufferError::EndOfBuffer);
                    }

                    let b2 = u16::from(self.get_byte(pos + 1)?);
                    let offset = usize::from(((u16::from(len) & 0x3F) << 8) | b2);
                    if offset >= self.len {
                        return Err(PacketBufferError::CompressionPointerOutOfBounds);
                    }
                    // RFC 1035 §4.1.4 compression pointers must point backward within the message
                    // and cannot point into the fixed 12-byte DNS header.
                    if start_pos >= DNS_HEADER_LEN && offset < DNS_HEADER_LEN {
                        return Err(PacketBufferError::CompressionPointerIntoHeader);
                    }
                    if offset >= max_offset {
                        return Err(PacketBufferError::CompressionPointerNotBackward);
                    }
                    first_jump_next_pos.get_or_insert(next_pos);
                    max_offset = offset;
                    pos = offset;

                    jumps_performed += 1;
                }
                0x00 => {
                    pos += 1;

                    if len == 0 {
                        break;
                    }

                    let label_len = usize::from(len);
                    decoded_len = decoded_len
                        .saturating_add(delim.len())
                        .saturating_add(label_len);
                    if decoded_len > MAX_QNAME_LENGTH {
                        return Err(PacketBufferError::QnameTooLong);
                    }

                    outstr.reserve(delim.len() + label_len);
                    outstr.push_str(delim);
                    let label_bytes = self.get_range(pos, label_len)?;
                    if label_bytes.is_ascii() {
                        if label_bytes.iter().any(u8::is_ascii_uppercase) {
                            let mut lower_buf = [0u8; 63];
                            let n = label_bytes.len().min(lower_buf.len());
                            for (dst, &src) in lower_buf[..n].iter_mut().zip(&label_bytes[..n]) {
                                *dst = src.to_ascii_lowercase();
                            }
                            if let Ok(s) = std::str::from_utf8(&lower_buf[..n]) {
                                outstr.push_str(s);
                            }
                        } else if let Ok(s) = std::str::from_utf8(label_bytes) {
                            outstr.push_str(s);
                        }
                    } else {
                        for &b in label_bytes {
                            outstr.push(char::from(b).to_ascii_lowercase());
                        }
                    }

                    delim = ".";
                    pos += label_len;
                }
                _ => {
                    return Err(PacketBufferError::InvalidLabelFlags);
                }
            }
        }

        Ok(first_jump_next_pos.unwrap_or(pos))
    }

    pub fn get_byte(&self, pos: usize) -> Result<u8> {
        if pos >= self.len {
            return Err(PacketBufferError::EndOfBuffer);
        }
        Ok(self.as_slice()[pos])
    }

    fn get_range(&self, start: usize, len: usize) -> Result<&[u8]> {
        let end = start
            .checked_add(len)
            .ok_or(PacketBufferError::PositionOverflow)?;
        if end > self.len {
            return Err(PacketBufferError::EndOfBuffer);
        }
        Ok(&self.as_slice()[start..end])
    }

    pub fn write(&mut self, val: u8) -> Result<()> {
        if self.pos >= self.capacity() {
            return Err(PacketBufferError::EndOfBuffer);
        }
        let pos = self.pos;
        self.as_mut_slice()[pos] = val;
        self.pos = pos + 1;
        if self.pos > self.len {
            self.len = self.pos;
        }
        Ok(())
    }

    pub fn write_u8(&mut self, val: u8) -> Result<()> {
        self.write(val)
    }

    pub fn write_u16(&mut self, val: u16) -> Result<()> {
        self.write_slice(&val.to_be_bytes())
    }

    #[cfg(test)]
    pub fn write_u32(&mut self, val: u32) -> Result<()> {
        self.write_slice(&val.to_be_bytes())
    }

    pub fn write_slice(&mut self, data: &[u8]) -> Result<()> {
        let new_pos = self
            .pos
            .checked_add(data.len())
            .ok_or(PacketBufferError::PositionOverflow)?;
        if new_pos > self.capacity() {
            return Err(PacketBufferError::EndOfBuffer);
        }
        let start = self.pos;
        self.as_mut_slice()[start..new_pos].copy_from_slice(data);
        self.pos = new_pos;
        if self.pos > self.len {
            self.len = self.pos;
        }
        Ok(())
    }

    pub fn write_qname(&mut self, domain: &str) -> Result<()> {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.is_empty() {
            return self.write_u8(0);
        }

        let mut wire_len = 1usize; // trailing 0-length root label
        for part in domain.split('.') {
            if part.is_empty() {
                return Err(PacketBufferError::EmptyLabel);
            }
            if part.len() > 63 {
                return Err(PacketBufferError::LabelTooLong);
            }
            wire_len = wire_len.saturating_add(1).saturating_add(part.len());
            if wire_len > MAX_QNAME_WIRE_LEN {
                return Err(PacketBufferError::QnameTooLong);
            }
        }

        let end_pos = self
            .pos
            .checked_add(wire_len)
            .ok_or(PacketBufferError::PositionOverflow)?;
        if end_pos > self.capacity() {
            return Err(PacketBufferError::EndOfBuffer);
        }

        for part in domain.split('.') {
            let Ok(q_length) = u8::try_from(part.len()) else {
                return Err(PacketBufferError::LabelTooLong);
            };
            self.write_u8(q_length)?;
            self.write_slice(part.as_bytes())?;
        }
        self.write_u8(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        let buffer = PacketBuffer::new();
        assert_eq!(buffer.pos(), 0);
        assert_eq!(buffer.len(), 0);
        assert!(buffer.is_empty());
        assert_eq!(buffer.capacity(), INLINE_PACKET_SIZE);
    }

    #[test]
    fn test_set_data() {
        let mut buffer = PacketBuffer::new();
        let data = [1, 2, 3, 4, 5];
        buffer.set_data(&data).unwrap();
        assert_eq!(&buffer.as_slice()[0..5], &data);
        assert_eq!(buffer.pos(), 0);
        assert_eq!(buffer.len(), 5);
    }

    #[test]
    fn test_set_data_too_large() {
        let mut buffer = PacketBuffer::new();
        let data = vec![0u8; MAX_PACKET_SIZE + 1];
        assert!(buffer.set_data(&data).is_err());
    }

    #[test]
    fn test_from_slice_large_tcp_packet() {
        let data = vec![0xAB; 2048];
        let mut buffer = PacketBuffer::from_slice(&data).unwrap();
        assert_eq!(buffer.len(), 2048);
        assert_eq!(buffer.read_u16().unwrap(), 0xABAB);
        buffer.set_pos(2047).unwrap();
        assert_eq!(buffer.read_u8().unwrap(), 0xAB);
        assert!(buffer.read_u8().is_err());
    }

    #[test]
    fn test_read_u8() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[1, 2, 3]).unwrap();
        assert_eq!(buffer.read_u8().unwrap(), 1);
        assert_eq!(buffer.read_u8().unwrap(), 2);
        assert_eq!(buffer.read_u8().unwrap(), 3);
    }

    #[test]
    fn test_read_u8_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[1, 2]).unwrap();
        assert_eq!(buffer.read_u8().unwrap(), 1);
        assert_eq!(buffer.read_u8().unwrap(), 2);
        assert!(buffer.read_u8().is_err());
    }

    #[test]
    fn test_read_u16() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0x12, 0x34]).unwrap();
        assert_eq!(buffer.read_u16().unwrap(), 0x1234);
    }

    #[test]
    fn test_read_u16_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0x12]).unwrap();
        assert!(buffer.read_u16().is_err());
    }

    #[test]
    fn test_read_u32() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0x12, 0x34, 0x56, 0x78]).unwrap();
        assert_eq!(buffer.read_u32().unwrap(), 0x1234_5678);
    }

    #[test]
    fn test_read_u32_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0x12, 0x34, 0x56]).unwrap();
        assert!(buffer.read_u32().is_err());
    }

    #[test]
    fn test_set_u16_large_value() {
        let mut buffer = PacketBuffer::new();
        buffer.write_u16(0).unwrap();
        buffer.set_u16(0, 0x1234).unwrap();
        buffer.set_pos(0).unwrap();
        assert_eq!(buffer.read_u16().unwrap(), 0x1234);
    }

    #[test]
    fn test_write_u8() {
        let mut buffer = PacketBuffer::new();
        buffer.write_u8(0x12).unwrap();
        assert_eq!(buffer.as_slice()[0], 0x12);
    }

    #[test]
    fn test_write_u8_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0u8; 512]).unwrap();
        buffer.set_pos(512).unwrap();
        assert!(buffer.write_u8(0x12).is_err());
    }

    #[test]
    fn test_write_u16() {
        let mut buffer = PacketBuffer::new();
        buffer.write_u16(0x1234).unwrap();
        assert_eq!(buffer.as_slice()[0], 0x12);
        assert_eq!(buffer.as_slice()[1], 0x34);
    }

    #[test]
    fn test_write_u16_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0u8; 512]).unwrap();
        buffer.set_pos(511).unwrap();
        assert!(buffer.write_u16(0x1234).is_err());
    }

    #[test]
    fn test_write_u32() {
        let mut buffer = PacketBuffer::new();
        buffer.write_u32(0x1234_5678).unwrap();
        assert_eq!(buffer.as_slice()[0], 0x12);
        assert_eq!(buffer.as_slice()[1], 0x34);
        assert_eq!(buffer.as_slice()[2], 0x56);
        assert_eq!(buffer.as_slice()[3], 0x78);
    }

    #[test]
    fn test_write_u32_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0u8; 512]).unwrap();
        buffer.set_pos(509).unwrap();
        assert!(buffer.write_u32(0x1234_5678).is_err());
    }

    #[test]
    fn test_write_qname() {
        let mut buffer = PacketBuffer::new();
        buffer.write_qname("example.com").unwrap();
        let bytes = buffer.get_buffer_to_pos();
        assert_eq!(bytes[0], 7);
        assert_eq!(&bytes[1..8], b"example");
        assert_eq!(bytes[8], 3);
        assert_eq!(&bytes[9..12], b"com");
        assert_eq!(bytes[12], 0);
    }

    #[test]
    fn test_write_qname_root_and_empty_label() {
        let mut root_buf = PacketBuffer::new();
        root_buf.write_qname("").unwrap();
        assert_eq!(root_buf.get_buffer_to_pos(), &[0]);

        let mut bad_buf = PacketBuffer::new();
        assert!(bad_buf.write_qname("example..com").is_err());
    }

    #[test]
    fn test_write_qname_too_long() {
        let mut buffer = PacketBuffer::new();
        let long_label = "a".repeat(65);
        assert!(buffer.write_qname(&long_label).is_err());
    }

    #[test]
    fn test_read_qname() {
        let mut buffer = PacketBuffer::new();
        buffer.write_qname("example.com").unwrap();
        buffer.set_pos(0).unwrap();
        let mut outstr = String::new();
        buffer.read_qname(&mut outstr).unwrap();
        assert_eq!(outstr, "example.com");
    }

    #[test]
    fn test_read_qname_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[1, b'a']).unwrap();
        buffer.set_pos(2).unwrap();
        let mut outstr = String::new();
        assert!(buffer.read_qname(&mut outstr).is_err());
    }

    #[test]
    fn test_read_qname_rejects_reserved_label_bits() {
        let mut buffer = PacketBuffer::from_slice(&[0x40, 0x00]).unwrap();
        let mut outstr = String::new();
        assert!(buffer.read_qname(&mut outstr).is_err());

        let mut buffer2 = PacketBuffer::from_slice(&[0x80, 0x00]).unwrap();
        assert!(buffer2.read_qname(&mut outstr).is_err());
    }

    #[test]
    fn test_read_qname_rejects_forward_and_header_pointers() {
        // Forward pointer at offset 12 pointing to offset 20.
        let mut forward = vec![0u8; 24];
        forward[12] = 0xC0;
        forward[13] = 20;
        forward[20] = 1;
        forward[21] = b'a';
        forward[22] = 0;
        let mut fwd_buf = PacketBuffer::from_slice(&forward).unwrap();
        fwd_buf.set_pos(12).unwrap();
        let mut out = String::new();
        assert!(fwd_buf.read_qname(&mut out).is_err());

        // Header pointer at offset 14 pointing to offset 2 inside 12-byte header.
        let mut hdr_ptr = vec![0u8; 16];
        hdr_ptr[14] = 0xC0;
        hdr_ptr[15] = 2;
        let mut hdr_buf = PacketBuffer::from_slice(&hdr_ptr).unwrap();
        hdr_buf.set_pos(14).unwrap();
        out.clear();
        assert!(hdr_buf.read_qname(&mut out).is_err());
    }

    #[test]
    fn test_read_qname_allows_deep_backward_compression_chain() {
        let mut data = vec![0u8; 12];
        // Root base: 1 'a' 3 'com' 0 (at offset 12..19)
        let mut offset_prev = data.len();
        data.extend_from_slice(&[1, b'a', 3, b'c', b'o', b'm', 0]);

        // Add 7 backward-compressed labels (b..=h) exceeding old MAX_QNAME_JUMPS = 5.
        for &ch in b"bcdefgh" {
            let next_offset = data.len();
            data.push(1);
            data.push(ch);
            data.push(0xC0);
            data.push(u8::try_from(offset_prev).unwrap());
            offset_prev = next_offset;
        }

        let mut buf = PacketBuffer::from_slice(&data).unwrap();
        buf.set_pos(offset_prev).unwrap();
        let mut out = String::new();
        buf.read_qname(&mut out).unwrap();
        assert_eq!(out, "h.g.f.e.d.c.b.a.com");
    }

    #[test]
    fn test_read_qname_rejects_oversized_compressed_name() {
        // 50-byte label followed by a self-referential pointer chain (5 jumps) exceeding 253 bytes
        let mut data = Vec::new();
        data.push(60);
        data.extend_from_slice(&[b'a'; 60]);
        data.extend_from_slice(&[0xC0, 0x00]);
        let mut buffer = PacketBuffer::from_slice(&data).unwrap();
        let mut outstr = String::new();
        assert!(buffer.read_qname(&mut outstr).is_err());
    }

    #[test]
    fn test_step() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0u8; 10]).unwrap();
        buffer.step(5).unwrap();
        assert_eq!(buffer.pos(), 5);
    }

    #[test]
    fn test_step_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0u8; 4]).unwrap();
        assert!(buffer.step(5).is_err());
    }

    #[test]
    fn test_set_pos() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0u8; 16]).unwrap();
        buffer.set_pos(10).unwrap();
        assert_eq!(buffer.pos(), 10);
    }

    #[test]
    fn test_set_pos_out_of_bounds() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[0u8; 10]).unwrap();
        assert!(buffer.set_pos(11).is_err());
    }

    #[test]
    fn test_get_buffer_to_pos() {
        let mut buffer = PacketBuffer::new();
        buffer.set_data(&[1, 2, 3, 4, 5]).unwrap();
        buffer.set_pos(3).unwrap();
        assert_eq!(buffer.get_buffer_to_pos(), &[1, 2, 3]);
    }

    #[test]
    fn test_from_vec_write_slice_and_mixed_case_qname() {
        let mut out_buf = PacketBuffer::new();
        out_buf.write_slice(&[0xAA, 0xBB]).unwrap();
        out_buf.write_qname("Api.ExAmPlE.Com").unwrap();
        let bytes = out_buf.get_buffer_to_pos().to_vec();
        assert_eq!(&bytes[..2], &[0xAA, 0xBB]);

        let mut vec_buf = PacketBuffer::from_vec(bytes).unwrap();
        assert_eq!(vec_buf.read_u16().unwrap(), 0xAABB);
        let mut name = String::new();
        vec_buf.read_qname(&mut name).unwrap();
        assert_eq!(name, "api.example.com");

        assert!(PacketBuffer::from_vec(vec![0u8; MAX_PACKET_SIZE + 1]).is_err());
    }

    #[test]
    fn test_atomic_write_u16_u32_and_qname_bounds() {
        let mut buf = PacketBuffer::new();
        buf.pos = INLINE_PACKET_SIZE - 1;
        buf.len = INLINE_PACKET_SIZE - 1;
        assert_eq!(buf.write_u16(0x1234), Err(PacketBufferError::EndOfBuffer));
        assert_eq!(buf.pos(), INLINE_PACKET_SIZE - 1);
        assert_eq!(buf.len(), INLINE_PACKET_SIZE - 1);

        assert_eq!(
            buf.write_u32(0x1234_5678),
            Err(PacketBufferError::EndOfBuffer)
        );
        assert_eq!(buf.pos(), INLINE_PACKET_SIZE - 1);
        assert_eq!(buf.len(), INLINE_PACKET_SIZE - 1);

        // 4 * 60 + 10 + 4 dots = 254 domain chars -> 4*(1+60) + (1+10) + 1 = 256 wire bytes > 255.
        let mut qbuf = PacketBuffer::new();
        let over_wire = format!(
            "{}.{}.{}.{}.{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(10)
        );
        assert_eq!(
            qbuf.write_qname(&over_wire),
            Err(PacketBufferError::QnameTooLong)
        );
        assert_eq!(qbuf.pos(), 0);
        assert_eq!(qbuf.len(), 0);
    }

    #[test]
    fn test_read_qname_preserves_state_on_error_and_partial_eq_and_heap_reuse() {
        let mut data = vec![0u8; 16];
        data[12] = 1;
        data[13] = b'w';
        data[14] = 0xC0;
        data[15] = 2; // invalid pointer into DNS header
        let mut buf = PacketBuffer::from_slice(&data).unwrap();
        buf.set_pos(12).unwrap();
        let mut out = "prefix:".to_string();
        assert_eq!(
            buf.read_qname(&mut out),
            Err(PacketBufferError::CompressionPointerIntoHeader)
        );
        assert_eq!(buf.pos(), 12);
        assert_eq!(out, "prefix:");

        // Heap capacity reuse
        let large1 = vec![1u8; INLINE_PACKET_SIZE + 64];
        let large2 = vec![2u8; INLINE_PACKET_SIZE + 16];
        let mut heap_buf = PacketBuffer::from_vec(large1).unwrap();
        let cap_before = match &heap_buf.storage {
            BufferStorage::Heap(v) => v.capacity(),
            BufferStorage::Inline(_) => 0,
        };
        heap_buf.set_data(&large2).unwrap();
        let cap_after = match &heap_buf.storage {
            BufferStorage::Heap(v) => v.capacity(),
            BufferStorage::Inline(_) => 0,
        };
        assert_eq!(cap_before, cap_after);

        // PartialEq across Inline vs Heap with identical active bytes & pos
        let inline = PacketBuffer::from_slice(&[1, 2, 3]).unwrap();
        let heap = PacketBuffer::from_vec(vec![1, 2, 3]).unwrap();
        assert_eq!(inline, heap);
    }
}
