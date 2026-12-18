//! Port of 7z2606-src/CPP/7zip/Common/MethodProps.{h,cpp}: parsing of `-m` method strings and
//! property values into coder properties (CProps / CMethodProps / COneMethodInfo).

use sz_core::{CoderPropId, PropValue, Result, SzError};

fn invalid(msg: &str) -> SzError {
    SzError::InvalidArg(msg.to_string())
}

/// Calc_From_Val_Percents_Less100.
pub fn calc_from_val_percents_less100(val: u64, percents: u64) -> u64 {
    if percents == 0 {
        return 0;
    }
    if val <= u64::MAX / percents { val * percents / 100 } else { val / 100 * percents }
}

/// Calc_From_Val_Percents.
pub fn calc_from_val_percents(val: u64, percents: u64) -> u64 {
    let q = percents / 100;
    let r = percents % 100;
    let mut res = 0u64;
    if q != 0 {
        // if (val > (UInt64)(Int64)-1 / q) return (UInt64)(Int64)-1;
        match val.checked_mul(q) {
            Some(v) => res = v,
            None => return u64::MAX,
        }
    }
    if r != 0 {
        // val <= max / r ? val * r / 100 : val / 100 * r
        let v2 = match val.checked_mul(r) {
            Some(v) => v / 100,
            None => val / 100 * r,
        };
        res = res.wrapping_add(v2);
        if res < v2 {
            return u64::MAX;
        }
    }
    res
}

/// ConvertStringToUInt32: parses leading decimal digits. Returns (value, number of chars
/// consumed); on overflow returns (0, 0) like 7-Zip.
pub fn parse_u32_prefix(s: &str) -> (u32, usize) {
    let b = s.as_bytes();
    let mut res: u32 = 0;
    let mut i = 0;
    while i < b.len() {
        let v = b[i].wrapping_sub(b'0') as u32;
        if v > 9 {
            break;
        }
        if res > u32::MAX / 10 {
            return (0, 0);
        }
        res *= 10;
        if res > u32::MAX - v {
            return (0, 0);
        }
        res += v;
        i += 1;
    }
    (res, i)
}

/// ConvertStringToUInt64.
pub fn parse_u64_prefix(s: &str) -> (u64, usize) {
    let b = s.as_bytes();
    let mut res: u64 = 0;
    let mut i = 0;
    while i < b.len() {
        let v = b[i].wrapping_sub(b'0') as u64;
        if v > 9 {
            break;
        }
        if res > u64::MAX / 10 {
            return (0, 0);
        }
        res *= 10;
        if res > u64::MAX - v {
            return (0, 0);
        }
        res += v;
        i += 1;
    }
    (res, i)
}

/// StringToBool.
pub fn string_to_bool(s: &str) -> Option<bool> {
    if s.is_empty() || s == "+" || s.eq_ignore_ascii_case("ON") {
        return Some(true);
    }
    if s == "-" || s.eq_ignore_ascii_case("OFF") {
        return Some(false);
    }
    None
}

/// PROPVARIANT_to_bool.
pub fn prop_to_bool(prop: &PropValue) -> Result<bool> {
    match prop {
        PropValue::Empty => Ok(true),
        PropValue::Bool(b) => Ok(*b),
        PropValue::Str(s) => string_to_bool(s).ok_or_else(|| invalid(s)),
        _ => Err(invalid("bool expected")),
    }
}

/// ParsePropToUInt32: `name` holds a number suffix (e.g. "x9" -> "9") or the value comes in
/// `prop`. With empty name and empty prop, `res` is left unchanged.
pub fn parse_prop_to_u32(name: &str, prop: &PropValue, res: &mut u32) -> Result<()> {
    match prop {
        PropValue::U32(v) => {
            if !name.is_empty() {
                return Err(invalid(name));
            }
            *res = *v;
            Ok(())
        }
        PropValue::U64(v) if name.is_empty() && *v <= u32::MAX as u64 => {
            *res = *v as u32;
            Ok(())
        }
        PropValue::Empty => {
            if name.is_empty() {
                return Ok(());
            }
            let (v, n) = parse_u32_prefix(name);
            if n != name.len() {
                return Err(invalid(name));
            }
            *res = v;
            Ok(())
        }
        // Convenience: textual numbers ("-mx=9" passed as string).
        PropValue::Str(s) if name.is_empty() => {
            let (v, n) = parse_u32_prefix(s);
            if n != s.len() || n == 0 {
                return Err(invalid(s));
            }
            *res = v;
            Ok(())
        }
        _ => Err(invalid(name)),
    }
}

/// ParseMtProp2. Input `num_threads` = number of processors. Returns (num_threads, forced).
pub fn parse_mt_prop2(name: &str, prop: &PropValue, num_threads: &mut u32, force: &mut bool) -> Result<()> {
    *force = false;
    let s: String;
    if name.is_empty() {
        if let PropValue::U32(v) = prop {
            *num_threads = *v;
            *force = true;
            return Ok(());
        }
        if let PropValue::U64(v) = prop {
            *num_threads = (*v).min(u32::MAX as u64) as u32;
            *force = true;
            return Ok(());
        }
        match prop_to_bool(prop) {
            Ok(val) => {
                if !val {
                    *num_threads = 1;
                    *force = true;
                }
                return Ok(());
            }
            Err(e) => {
                let PropValue::Str(st) = prop else { return Err(e) };
                if st.is_empty() {
                    return Err(invalid("mt"));
                }
                s = st.clone();
            }
        }
    } else {
        if !prop.is_empty() {
            return Err(invalid(name));
        }
        s = name.to_string();
    }
    let s = s.to_ascii_lowercase();
    let b = s.as_bytes();
    let mut start = 0;
    let mut v = *num_threads;
    let mut force_loc = true;
    while start < b.len() {
        let c = b[start];
        if c == b'd' {
            force_loc = false;
            start += 1;
            continue;
        }
        if c == b'u' {
            force_loc = true;
            start += 1;
            continue;
        }
        let mut is_percent = false;
        if c == b'p' {
            is_percent = true;
            start += 1;
        }
        let (val, n) = parse_u32_prefix(&s[start..]);
        if n == 0 {
            return Err(invalid(&s));
        }
        v = val;
        if is_percent {
            v = ((*num_threads as u64 * v as u64) / 100) as u32;
        }
        start += n;
    }
    *num_threads = v;
    *force = force_loc;
    Ok(())
}

fn set_log_size_prop(number: u64) -> Result<PropValue> {
    if number >= 64 {
        return Err(invalid("log size"));
    }
    if number < 32 { Ok(PropValue::U32(1u32 << number)) } else { Ok(PropValue::U64(1u64 << number)) }
}

/// StringToDictSize.
pub fn string_to_dict_size(s: &str) -> Result<PropValue> {
    let (number, num_digits) = parse_u64_prefix(s);
    if num_digits == 0 || s.len() > num_digits + 1 {
        return Err(invalid(s));
    }
    if s.len() == num_digits {
        return set_log_size_prop(number);
    }
    let num_bits = match s.as_bytes()[num_digits].to_ascii_lowercase() {
        b'b' => 0,
        b'k' => 10,
        b'm' => 20,
        b'g' => 30,
        _ => return Err(invalid(s)),
    };
    let range4g = 1u64 << (32 - num_bits);
    if number < range4g {
        Ok(PropValue::U32(((number as u32) as u64).wrapping_shl(num_bits) as u32))
    } else if num_bits == 0 {
        Ok(PropValue::U64(number))
    } else if number >= (1u64 << (64 - num_bits)) {
        Err(invalid(s))
    } else {
        Ok(PropValue::U64(number << num_bits))
    }
}

fn prop_to_dict_size(prop: &PropValue) -> Result<PropValue> {
    match prop {
        PropValue::U32(v) => set_log_size_prop(*v as u64),
        PropValue::Str(s) => string_to_dict_size(s),
        _ => Err(invalid("dict size")),
    }
}

/// Value type of a coder property (VARTYPE in g_NameToPropID).
#[derive(Clone, Copy, PartialEq, Eq)]
enum VarType {
    U32,
    U64,
    Str,
    Bool,
}

/// g_NameToPropID (index == NCoderPropID value).
const NAME_TO_PROP_ID: &[(VarType, &str)] = &[
    (VarType::U32, ""),
    (VarType::U32, "d"),
    (VarType::U32, "mem"),
    (VarType::U32, "o"),
    (VarType::U64, "c"),
    (VarType::U32, "pb"),
    (VarType::U32, "lc"),
    (VarType::U32, "lp"),
    (VarType::U32, "fb"),
    (VarType::Str, "mf"),
    (VarType::U32, "mc"),
    (VarType::U32, "pass"),
    (VarType::U32, "a"),
    (VarType::U32, "mt"),
    (VarType::Bool, "eos"),
    (VarType::U32, "x"),
    (VarType::U64, "reduce"),
    (VarType::U64, "expect"),
    (VarType::U64, "cc"),
    (VarType::U32, "check"),
    (VarType::Str, "filter"),
    (VarType::U64, "memuse"),
    (VarType::U64, "aff"),
    (VarType::U32, "offset"),
    (VarType::U32, "zhb"),
];

const PROP_IDS: [CoderPropId; 25] = [
    CoderPropId::DefaultProp,
    CoderPropId::DictionarySize,
    CoderPropId::UsedMemorySize,
    CoderPropId::Order,
    CoderPropId::BlockSize,
    CoderPropId::PosStateBits,
    CoderPropId::LitContextBits,
    CoderPropId::LitPosBits,
    CoderPropId::NumFastBytes,
    CoderPropId::MatchFinder,
    CoderPropId::MatchFinderCycles,
    CoderPropId::NumPasses,
    CoderPropId::Algorithm,
    CoderPropId::NumThreads,
    CoderPropId::EndMarker,
    CoderPropId::Level,
    CoderPropId::ReduceSize,
    CoderPropId::ExpectedDataSize,
    CoderPropId::BlockSize2,
    CoderPropId::CheckSize,
    CoderPropId::Filter,
    CoderPropId::MemUse,
    CoderPropId::Affinity,
    CoderPropId::BranchOffset,
    CoderPropId::HashBits,
];

fn find_prop_id_exact(name: &str) -> Option<usize> {
    NAME_TO_PROP_ID.iter().position(|(_, n)| name.eq_ignore_ascii_case(n))
}

fn convert_property(src: &PropValue, vt: VarType) -> Option<PropValue> {
    match (vt, src) {
        (VarType::U32, PropValue::U32(_))
        | (VarType::U64, PropValue::U64(_))
        | (VarType::Str, PropValue::Str(_))
        | (VarType::Bool, PropValue::Bool(_)) => Some(src.clone()),
        (VarType::U64, PropValue::U32(v)) => Some(PropValue::U64(*v as u64)),
        (VarType::Bool, _) => prop_to_bool(src).ok().map(PropValue::Bool),
        (_, PropValue::Empty) => Some(PropValue::Empty),
        _ => None,
    }
}

fn is_log_size_prop(id: CoderPropId) -> bool {
    matches!(id, CoderPropId::DictionarySize | CoderPropId::UsedMemorySize | CoderPropId::BlockSize | CoderPropId::BlockSize2)
}

/// SplitParam: "d=24" -> ("d","24"); "x9" -> ("x","9").
fn split_param(param: &str) -> (&str, &str) {
    if let Some(eq) = param.find('=') {
        return (&param[..eq], &param[eq + 1..]);
    }
    let i = param.bytes().position(|c| c.is_ascii_digit()).unwrap_or(param.len());
    (&param[..i], &param[i..])
}

/// CProp.
#[derive(Debug, Clone, PartialEq)]
pub struct Prop {
    pub id: CoderPropId,
    pub is_optional: bool,
    pub value: PropValue,
}

/// CProps + CMethodProps.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MethodProps {
    pub props: Vec<Prop>,
}

impl MethodProps {
    pub fn clear(&mut self) {
        self.props.clear();
    }

    pub fn are_there_non_optional_props(&self) -> bool {
        self.props.iter().any(|p| !p.is_optional)
    }

    pub fn add_prop32(&mut self, id: CoderPropId, val: u32) {
        self.props.push(Prop { id, is_optional: true, value: PropValue::U32(val) });
    }

    pub fn add_prop_bool(&mut self, id: CoderPropId, val: bool) {
        self.props.push(Prop { id, is_optional: true, value: PropValue::Bool(val) });
    }

    pub fn add_prop_ascii(&mut self, id: CoderPropId, s: &str) {
        self.props.push(Prop { id, is_optional: true, value: PropValue::Str(s.to_string()) });
    }

    /// FindProp: index of the *last* property with `id`.
    pub fn find_prop(&self, id: CoderPropId) -> Option<usize> {
        self.props.iter().rposition(|p| p.id == id)
    }

    pub fn get(&self, id: CoderPropId) -> Option<&PropValue> {
        self.find_prop(id).map(|i| &self.props[i].value)
    }

    /// Properties to pass to ICompressSetCoderProperties (+ kReduceSize if given).
    pub fn coder_props(&self, data_size_reduce: Option<u64>) -> Vec<(CoderPropId, PropValue)> {
        let mut v: Vec<(CoderPropId, PropValue)> = self.props.iter().map(|p| (p.id, p.value.clone())).collect();
        if let Some(r) = data_size_reduce {
            v.push((CoderPropId::ReduceSize, PropValue::U64(r)));
        }
        v
    }

    /// GetLevel: 5 if not set, clamped to 9.
    pub fn get_level(&self) -> u32 {
        match self.get(CoderPropId::Level) {
            None => 5,
            Some(PropValue::U32(l)) => (*l).min(9),
            Some(_) => 9,
        }
    }

    pub fn get_num_threads(&self) -> i32 {
        match self.get(CoderPropId::NumThreads) {
            Some(PropValue::U32(v)) => *v as i32,
            _ => -1,
        }
    }

    pub fn get_dic_size(&self) -> Option<u64> {
        match self.get(CoderPropId::DictionarySize) {
            Some(PropValue::U32(v)) => Some(*v as u64),
            Some(PropValue::U64(v)) => Some(*v),
            _ => None,
        }
    }

    pub fn get_lzma_algo(&self) -> u32 {
        if let Some(PropValue::U32(v)) = self.get(CoderPropId::Algorithm) {
            return *v;
        }
        if self.get_level() >= 5 { 1 } else { 0 }
    }

    pub fn get_lzma_dic_size(&self) -> u64 {
        if let Some(v) = self.get_dic_size() {
            return v;
        }
        let level = self.get_level();
        let ptr_half = (std::mem::size_of::<usize>() / 2) as u32;
        if level <= 4 {
            1u64 << (level * 2 + 16)
        } else if level <= ptr_half + 4 {
            1u64 << (level + 20)
        } else {
            1u64 << (ptr_half + 24)
        }
    }

    pub fn get_lzma_match_finder_is_bt(&self) -> bool {
        if let Some(PropValue::Str(s)) = self.get(CoderPropId::MatchFinder) {
            return s.as_bytes().first().map(|c| c | 0x20) != Some(b'h');
        }
        self.get_level() >= 5
    }

    pub fn get_lzma_eos(&self) -> bool {
        matches!(self.get(CoderPropId::EndMarker), Some(PropValue::Bool(true)))
    }

    pub fn get_lzma_num_threads(&self) -> u32 {
        if self.get_lzma_algo() == 0 {
            return 1;
        }
        let n = self.get_num_threads();
        if n >= 0 {
            return if n < 2 { 1 } else { 2 };
        }
        2
    }

    /// Get_Lzma_MemUsage.
    pub fn get_lzma_mem_usage(&self, add_sliding_window_size: bool) -> u64 {
        const K_LZMA_MAX_DICT_SIZE: u32 = 15 << 28;
        let dic_size = self.get_lzma_dic_size();
        let is_bt = self.get_lzma_match_finder_is_bt();
        let dict32 = if dic_size >= K_LZMA_MAX_DICT_SIZE as u64 { K_LZMA_MAX_DICT_SIZE } else { dic_size as u32 };
        let num_threads = self.get_lzma_num_threads();
        let mut size = memory_usage_lzma(dict32, is_bt, num_threads);
        if add_sliding_window_size {
            let k_block_size_max: u32 = 0u32.wrapping_sub(1 << 16);
            let mut block_size = dict32 as u64 + (1 << 16) + if num_threads > 1 { 1 << 20 } else { 0 };
            block_size += block_size >> (if block_size < (1u64 << 30) { 1 } else { 2 });
            if block_size >= k_block_size_max as u64 {
                block_size = k_block_size_max as u64;
            }
            size += block_size;
        }
        size
    }

    /// Get_Xz_NumThreads: returns (-1 if unknown, lzma threads).
    pub fn get_xz_num_threads(&self) -> (i32, u32) {
        let mut lzma_threads = 1;
        let n = self.get_num_threads();
        if (0..=1).contains(&n) {
            return (1, lzma_threads);
        }
        if self.get_lzma_algo() != 0 {
            lzma_threads = 2;
        }
        (n, lzma_threads)
    }

    pub fn get_prop_block_size(&self, id: CoderPropId) -> u64 {
        match self.get(id) {
            Some(PropValue::U32(v)) => *v as u64,
            Some(PropValue::U64(v)) => *v,
            _ => 0,
        }
    }

    pub fn get_xz_block_size(&self) -> u64 {
        let b1 = self.get_prop_block_size(CoderPropId::BlockSize);
        let b2 = self.get_prop_block_size(CoderPropId::BlockSize2);
        let min = b1.min(b2);
        if min != 0 {
            return min;
        }
        let max = b1.max(b2);
        if max != 0 {
            return max;
        }
        const K_MIN: u64 = 1 << 20;
        const K_MAX: u64 = 1 << 28;
        let dict = self.get_lzma_dic_size();
        let mut bs = dict << 2;
        bs = bs.clamp(K_MIN, K_MAX);
        if bs < dict {
            bs = dict;
        }
        bs += K_MIN - 1;
        bs &= !(K_MIN - 1);
        bs
    }

    /// Get_BZip2_NumThreads: (threads, fixed).
    pub fn get_bzip2_num_threads(&self) -> (u32, bool) {
        let n = self.get_num_threads();
        if n >= 0 {
            if n < 1 {
                return (1, true);
            }
            return ((n as u32).min(64), true);
        }
        (1, false)
    }

    pub fn get_bzip2_block_size(&self) -> u32 {
        if let Some(PropValue::U32(v)) = self.get(CoderPropId::DictionarySize) {
            return (*v).clamp(100_000, 900_000);
        }
        let level = self.get_level();
        100_000
            * if level >= 5 {
                9
            } else if level >= 1 {
                level * 2 - 1
            } else {
                1
            }
    }

    pub fn get_ppmd_mem_size(&self) -> u64 {
        match self.get(CoderPropId::UsedMemorySize) {
            Some(PropValue::U32(v)) => *v as u64,
            Some(PropValue::U64(v)) => *v,
            _ => 1u64 << (self.get_level() + 19),
        }
    }

    pub fn add_prop_level(&mut self, level: u32) {
        self.add_prop32(CoderPropId::Level, level);
    }

    pub fn add_prop_num_threads(&mut self, n: u32) {
        self.add_prop32(CoderPropId::NumThreads, n);
    }

    pub fn add_prop_end_marker_if_not_found(&mut self, eos: bool) {
        if self.find_prop(CoderPropId::EndMarker).is_none() {
            self.add_prop_bool(CoderPropId::EndMarker, eos);
        }
    }

    pub fn add_prop_block_size2(&mut self, bs: u64) {
        if self.find_prop(CoderPropId::BlockSize2).is_none() {
            self.props.push(Prop { id: CoderPropId::BlockSize2, is_optional: true, value: PropValue::U64(bs) });
        }
    }

    /// CMethodProps::SetParam.
    fn set_param(&mut self, name: &str, value: &str) -> Result<()> {
        let index = match find_prop_id_exact(name) {
            Some(i) => i,
            None => {
                // 'b' was used as NCoderPropID::kBlockSize2 before v23
                if !name.eq_ignore_ascii_case("b") || value.contains(':') {
                    return Err(invalid(name));
                }
                CoderPropId::BlockSize2 as usize
            }
        };
        let (vt, _) = NAME_TO_PROP_ID[index];
        let id = PROP_IDS[index];
        let value_prop = if is_log_size_prop(id) {
            string_to_dict_size(value)?
        } else {
            let pv = match vt {
                VarType::Str => PropValue::Str(value.to_string()),
                VarType::Bool => PropValue::Bool(string_to_bool(value).ok_or_else(|| invalid(value))?),
                _ if value.is_empty() => PropValue::Empty,
                VarType::U32 => {
                    let (n, len) = parse_u32_prefix(value);
                    if len == value.len() { PropValue::U32(n) } else { PropValue::Str(value.to_string()) }
                }
                VarType::U64 => {
                    let (n, len) = parse_u64_prefix(value);
                    if len == value.len() { PropValue::U64(n) } else { PropValue::Str(value.to_string()) }
                }
            };
            convert_property(&pv, vt).ok_or_else(|| invalid(name))?
        };
        self.props.push(Prop { id, is_optional: false, value: value_prop });
        Ok(())
    }

    /// ParseParamsFromString: "x=9:fb=64" style.
    pub fn parse_params_from_string(&mut self, s: &str) -> Result<()> {
        if s.is_empty() {
            return Ok(());
        }
        for param in s.split(':') {
            let (name, value) = split_param(param);
            self.set_param(name, value)?;
        }
        Ok(())
    }

    /// ParseParamsFromPROPVARIANT.
    pub fn parse_params_from_prop(&mut self, real_name: &str, value: &PropValue) -> Result<()> {
        if real_name.is_empty() {
            return Err(invalid("empty property name"));
        }
        if value.is_empty() {
            let (name, v) = split_param(real_name);
            return self.set_param(name, v);
        }
        let index = find_prop_id_exact(real_name).ok_or_else(|| invalid(real_name))?;
        let (vt, _) = NAME_TO_PROP_ID[index];
        let id = PROP_IDS[index];
        let v = if is_log_size_prop(id) {
            prop_to_dict_size(value)?
        } else {
            // Convenience for string-typed numeric values ("fb" = "64").
            let value = match (vt, value) {
                (VarType::U32, PropValue::Str(s)) => {
                    let (n, len) = parse_u32_prefix(s);
                    if len == s.len() && len != 0 { PropValue::U32(n) } else { value.clone() }
                }
                (VarType::U64, PropValue::Str(s)) => {
                    let (n, len) = parse_u64_prefix(s);
                    if len == s.len() && len != 0 { PropValue::U64(n) } else { value.clone() }
                }
                _ => value.clone(),
            };
            convert_property(&value, vt).ok_or_else(|| invalid(real_name))?
        };
        self.props.push(Prop { id, is_optional: false, value: v });
        Ok(())
    }
}

/// GetMemoryUsage_LZMA.
fn memory_usage_lzma(dict: u32, is_bt: bool, num_threads: u32) -> u64 {
    let mut hs = dict.wrapping_sub(1);
    hs |= hs >> 1;
    hs |= hs >> 2;
    hs |= hs >> 4;
    hs |= hs >> 8;
    hs >>= 1;
    if hs >= (1 << 24) {
        hs >>= 1;
    }
    hs |= (1 << 16) - 1;
    if !is_bt {
        hs |= (256 << 10) - 1;
    }
    hs = hs.wrapping_add(1);
    let mut size1 = hs as u64 * 4;
    size1 += dict as u64 * 4;
    if is_bt {
        size1 += dict as u64 * 4;
    }
    size1 += 2 << 20;
    if num_threads > 1 && is_bt {
        size1 += (2 << 20) + (4 << 20);
    }
    size1
}

/// COneMethodInfo.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OneMethodInfo {
    pub props: MethodProps,
    pub method_name: String,
    pub props_string: String,
}

impl std::ops::Deref for OneMethodInfo {
    type Target = MethodProps;
    fn deref(&self) -> &MethodProps {
        &self.props
    }
}

impl std::ops::DerefMut for OneMethodInfo {
    fn deref_mut(&mut self) -> &mut MethodProps {
        &mut self.props
    }
}

impl OneMethodInfo {
    pub fn clear(&mut self) {
        self.props.clear();
        self.method_name.clear();
        self.props_string.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.method_name.is_empty() && self.props.props.is_empty()
    }

    /// ParseMethodFromString: "LZMA:d=24:fb=64".
    pub fn parse_method_from_string(&mut self, s: &str) -> Result<()> {
        self.method_name.clear();
        let split = s.find(':');
        let name = match split {
            Some(p) => &s[..p],
            None => s,
        };
        if !name.is_ascii() {
            return Err(invalid(s));
        }
        self.method_name = name.to_string();
        let Some(p) = split else { return Ok(()) };
        self.props_string = s[p + 1..].to_string();
        let ps = self.props_string.clone();
        self.props.parse_params_from_string(&ps)
    }

    /// ParseMethodFromPROPVARIANT.
    pub fn parse_method_from_prop(&mut self, real_name: &str, value: &PropValue) -> Result<()> {
        if !real_name.is_empty() && !real_name.eq_ignore_ascii_case("m") {
            return self.props.parse_params_from_prop(real_name, value);
        }
        match value {
            PropValue::Str(s) => {
                let s = s.clone();
                self.parse_method_from_string(&s)
            }
            _ => Err(invalid("method name expected")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_prop() {
        let mut n = 8;
        let mut f = false;
        parse_mt_prop2("", &PropValue::U32(3), &mut n, &mut f).unwrap();
        assert_eq!((n, f), (3, true));
        let mut n = 8;
        parse_mt_prop2("", &PropValue::Bool(false), &mut n, &mut f).unwrap();
        assert_eq!((n, f), (1, true));
        let mut n = 8;
        parse_mt_prop2("", &PropValue::Empty, &mut n, &mut f).unwrap();
        assert_eq!((n, f), (8, false));
        let mut n = 8;
        parse_mt_prop2("p50", &PropValue::Empty, &mut n, &mut f).unwrap();
        assert_eq!((n, f), (4, true));
        let mut n = 8;
        parse_mt_prop2("d4", &PropValue::Empty, &mut n, &mut f).unwrap();
        assert_eq!((n, f), (4, false));
    }

    #[test]
    fn method_string() {
        let mut m = OneMethodInfo::default();
        m.parse_method_from_string("LZMA:d=24:fb64:eos").unwrap();
        assert_eq!(m.method_name, "LZMA");
        assert_eq!(m.get(CoderPropId::DictionarySize), Some(&PropValue::U32(1 << 24)));
        assert_eq!(m.get(CoderPropId::NumFastBytes), Some(&PropValue::U32(64)));
        assert!(m.get_lzma_eos());
        assert_eq!(string_to_dict_size("64m").unwrap(), PropValue::U32(64 << 20));
        assert_eq!(string_to_dict_size("4g").unwrap(), PropValue::U64(4 << 30));
    }
}
