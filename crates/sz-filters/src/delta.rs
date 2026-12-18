//! Port of 7z2606-src/C/Delta.c, C/Delta.h and CPP/7zip/Compress/DeltaFilter.cpp.

use sz_core::codec::CoderProps;
use sz_core::{CoderPropId, Filter, Result, SzError};

/// DELTA_STATE_SIZE
pub const DELTA_STATE_SIZE: usize = 256;

/// Delta_Encode: `state` holds the last `delta` bytes of the previous block.
pub fn delta_encode(state: &mut [u8; DELTA_STATE_SIZE], delta: usize, data: &mut [u8]) {
    let size = data.len();
    if size == 0 {
        return;
    }
    debug_assert!((1..=DELTA_STATE_SIZE).contains(&delta));
    let mut temp = [0u8; DELTA_STATE_SIZE];
    temp[..delta].copy_from_slice(&state[..delta]);

    if size <= delta {
        let mut i = 0;
        while i != size {
            let b = data[i];
            data[i] = b.wrapping_sub(temp[i]);
            temp[i] = b;
            i += 1;
        }
        for k in 0..delta {
            if i == delta {
                i = 0;
            }
            state[k] = temp[i];
            i += 1;
        }
        return;
    }

    state[..delta].copy_from_slice(&data[size - delta..]);
    // Process backwards so that data[i - delta] is still the original byte.
    let mut i = size;
    while i != delta {
        i -= 1;
        data[i] = data[i].wrapping_sub(data[i - delta]);
    }
    for j in 0..delta {
        data[j] = data[j].wrapping_sub(temp[j]);
    }
}

/// Delta_Decode
pub fn delta_decode(state: &mut [u8; DELTA_STATE_SIZE], delta: usize, data: &mut [u8]) {
    let size = data.len();
    if size == 0 {
        return;
    }
    debug_assert!((1..=DELTA_STATE_SIZE).contains(&delta));
    if size <= delta {
        for (d, s) in data.iter_mut().zip(state.iter()) {
            *d = d.wrapping_add(*s);
        }
        // shift state left by `size`, then append the decoded bytes
        state.copy_within(size..delta, 0);
        state[delta - size..delta].copy_from_slice(data);
        return;
    }
    for j in 0..delta {
        data[j] = data[j].wrapping_add(state[j]);
    }
    if delta == 1 {
        let mut prev = data[0];
        for b in &mut data[1..] {
            prev = b.wrapping_add(prev);
            *b = prev;
        }
    } else {
        for i in delta..size {
            data[i] = data[i].wrapping_add(data[i - delta]);
        }
    }
    state[..delta].copy_from_slice(&data[size - delta..]);
}

/// Delta filter (method id 3). Encoder: NCompress::NDelta::CEncoder; decoder: CDecoder.
pub struct DeltaFilter {
    encode: bool,
    delta: usize,
    state: [u8; DELTA_STATE_SIZE],
}

impl DeltaFilter {
    pub fn new(encode: bool) -> Self {
        DeltaFilter {
            encode,
            delta: 1,
            state: [0; DELTA_STATE_SIZE],
        }
    }
    /// Delta distance in bytes (1..=256).
    pub fn distance(&self) -> usize {
        self.delta
    }
    pub fn set_distance(&mut self, delta: usize) -> Result<()> {
        if !(1..=DELTA_STATE_SIZE).contains(&delta) {
            return Err(SzError::InvalidArg(format!("delta distance {delta}")));
        }
        self.delta = delta;
        Ok(())
    }
}

impl Filter for DeltaFilter {
    fn init(&mut self) -> Result<()> {
        self.state = [0; DELTA_STATE_SIZE];
        Ok(())
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        if self.encode {
            delta_encode(&mut self.state, self.delta, data);
        } else {
            delta_decode(&mut self.state, self.delta, data);
        }
        data.len()
    }
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        if props.len() != 1 {
            return Err(SzError::InvalidArg("Delta props size".into()));
        }
        self.delta = props[0] as usize + 1;
        Ok(())
    }
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let mut delta = self.delta;
        for (id, val) in props {
            if (*id as u32) >= CoderPropId::ReduceSize as u32 {
                continue;
            }
            let v = match val {
                sz_core::PropValue::U32(v) => *v,
                _ => return Err(SzError::InvalidArg("Delta prop type".into())),
            };
            match id {
                CoderPropId::DefaultProp => {
                    if !(1..=256).contains(&v) {
                        return Err(SzError::InvalidArg(format!("delta distance {v}")));
                    }
                    delta = v as usize;
                }
                CoderPropId::NumThreads | CoderPropId::Level => {}
                _ => return Err(SzError::InvalidArg(format!("Delta prop {id:?}"))),
            }
        }
        self.delta = delta;
        Ok(())
    }
    fn props(&self) -> Vec<u8> {
        vec![(self.delta - 1) as u8]
    }
}
