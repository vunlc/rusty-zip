//! Port of 7z2606-src/CPP/7zip/Archive/Common/HandlerOut.{h,cpp} (and ParseProperties):
//! common handler properties `mt`, `memuse`, `x`, `yx`, `crc`, `f`, method list `m0..m64`
//! (CCommonMethodProps / CMultiMethodProps / CSingleMethodProps) and time options `tm`/`ta`/`tc`/`tp`
//! (CHandlerTimeOptions). Reusable by the 7z / tar / gz / xz handlers.

use super::method_props::{
    OneMethodInfo, calc_from_val_percents, calc_from_val_percents_less100, parse_mt_prop2, parse_prop_to_u32, parse_u32_prefix,
    parse_u64_prefix, prop_to_bool,
};
use super::sys;
use sz_core::{CoderPropId, PropValue, Result, SzError};

/// ParseSizeString: "64m", "p50" / "50%" (percents of `percents_base`), "123" or a numeric prop.
pub fn parse_size_string(s: &str, prop: &PropValue, percents_base: u64) -> Option<u64> {
    let owned;
    let s = if s.is_empty() {
        match prop {
            PropValue::U32(v) => return Some(*v as u64),
            PropValue::U64(v) => return Some(*v),
            PropValue::Str(v) => {
                owned = v.clone();
                owned.as_str()
            }
            _ => return None,
        }
    } else {
        if !prop.is_empty() {
            return None;
        }
        s
    };
    let mut s = s;
    let mut percent_mode = false;
    if s.as_bytes().first().map(|c| c.to_ascii_lowercase()) == Some(b'p') {
        percent_mode = true;
        s = &s[1..];
    }
    let (v, n) = parse_u64_prefix(s);
    if n == 0 {
        return None;
    }
    let rest = &s[n..];
    if percent_mode {
        if !rest.is_empty() {
            return None;
        }
        return Some(calc_from_val_percents(percents_base, v));
    }
    if rest.is_empty() {
        return Some(v);
    }
    if rest.len() != 1 {
        return None;
    }
    let c = rest.as_bytes()[0];
    if c == b'%' {
        return Some(calc_from_val_percents(percents_base, v));
    }
    let num_bits = match c.to_ascii_lowercase() {
        b'b' => 0,
        b'k' => 10,
        b'm' => 20,
        b'g' => 30,
        b't' => 40,
        _ => return None,
    };
    let val2 = v.checked_shl(num_bits)?;
    if (val2 >> num_bits) != v {
        return None;
    }
    Some(val2)
}

/// CCommonMethodProps: threads and memory limits.
#[derive(Debug, Clone)]
pub struct CommonMethodProps {
    pub num_threads: u32,
    pub num_processors: u32,
    pub num_threads_was_forced: bool,
    pub mem_usage_was_set: bool,
    pub mem_usage_compress: u64,
    pub mem_usage_decompress: u64,
    pub mem_avail: u64,
}

impl Default for CommonMethodProps {
    fn default() -> Self {
        let mut p = CommonMethodProps {
            num_threads: 1,
            num_processors: 1,
            num_threads_was_forced: false,
            mem_usage_was_set: false,
            mem_usage_compress: 0,
            mem_usage_decompress: 0,
            mem_avail: 0,
        };
        p.init_common();
        p
    }
}

impl CommonMethodProps {
    /// InitCommon.
    pub fn init_common(&mut self) {
        self.num_threads_was_forced = false;
        let n = sys::number_of_processors();
        self.num_processors = n;
        self.num_threads = n;
        let mem_avail: u64 = (std::mem::size_of::<usize>() as u64) << 28;
        self.mem_avail = mem_avail;
        self.mem_usage_compress = mem_avail;
        self.mem_usage_decompress = mem_avail;
        self.mem_usage_was_set = false;
        if let Some(ram) = sys::ram_size() {
            self.mem_usage_was_set = true;
            self.mem_avail = ram;
            self.mem_usage_compress = calc_from_val_percents_less100(ram, 80);
            self.mem_usage_decompress = ram / 32 * 17;
        }
    }

    /// SetCommonProperty: handles `mt*` and `memuse*`. Returns `Ok(false)` if not processed.
    pub fn set_common_property(&mut self, name: &str, value: &PropValue) -> Result<bool> {
        let lower = name.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("mt") {
            self.num_threads = self.num_processors;
            self.num_threads_was_forced = false;
            let mut n = self.num_threads;
            let mut forced = false;
            parse_mt_prop2(rest, value, &mut n, &mut forced)?;
            self.num_threads = n;
            self.num_threads_was_forced = forced;
            return Ok(true);
        }
        if let Some(rest) = lower.strip_prefix("memuse") {
            let v = parse_size_string(rest, value, self.mem_avail).ok_or_else(|| SzError::InvalidArg(format!("memuse{rest}")))?;
            self.mem_usage_decompress = v;
            self.mem_usage_compress = v;
            self.mem_usage_was_set = true;
            return Ok(true);
        }
        Ok(false)
    }
}

/// CMultiMethodProps: `x` level, `m0..m64` methods with their parameters, `f` filter.
#[derive(Debug, Clone)]
pub struct MultiMethodProps {
    pub common: CommonMethodProps,
    /// `u32::MAX` = not set.
    level: u32,
    analysis_level: i32,
    pub crc_size: u32,
    pub methods: Vec<OneMethodInfo>,
    pub filter_method: OneMethodInfo,
    pub auto_filter: bool,
}

impl Default for MultiMethodProps {
    fn default() -> Self {
        MultiMethodProps {
            common: CommonMethodProps::default(),
            level: u32::MAX,
            analysis_level: -1,
            crc_size: 4,
            methods: Vec::new(),
            filter_method: OneMethodInfo::default(),
            auto_filter: true,
        }
    }
}

impl std::ops::Deref for MultiMethodProps {
    type Target = CommonMethodProps;
    fn deref(&self) -> &CommonMethodProps {
        &self.common
    }
}

impl std::ops::DerefMut for MultiMethodProps {
    fn deref_mut(&mut self) -> &mut CommonMethodProps {
        &mut self.common
    }
}

impl MultiMethodProps {
    /// Init.
    pub fn init(&mut self) {
        *self = MultiMethodProps::default();
    }

    /// GetLevel: 5 if not set.
    pub fn get_level(&self) -> u32 {
        if self.level == u32::MAX { 5 } else { self.level }
    }

    /// Level as explicitly set (`None` if not set).
    pub fn level_opt(&self) -> Option<u32> {
        (self.level != u32::MAX).then_some(self.level)
    }

    pub fn get_analysis_level(&self) -> i32 {
        self.analysis_level
    }

    /// GetNumEmptyMethods.
    pub fn get_num_empty_methods(&self) -> usize {
        self.methods.iter().take_while(|m| m.is_empty()).count()
    }

    /// SetGlobalLevelTo: adds kLevel to the method unless it has one.
    pub fn set_global_level_to(&self, m: &mut OneMethodInfo) {
        if self.level != u32::MAX && m.find_prop(CoderPropId::Level).is_none() {
            m.add_prop32(CoderPropId::Level, self.level);
        }
    }

    /// SetMethodThreadsTo_IfNotFinded.
    pub fn set_method_threads_to_if_not_found(m: &mut OneMethodInfo, num_threads: u32) {
        if m.find_prop(CoderPropId::NumThreads).is_none() {
            m.add_prop32(CoderPropId::NumThreads, num_threads);
        }
    }

    /// SetMethodThreadsTo_Replace.
    pub fn set_method_threads_to_replace(m: &mut OneMethodInfo, num_threads: u32) {
        if let Some(i) = m.find_prop(CoderPropId::NumThreads) {
            m.props.props[i].value = PropValue::U32(num_threads);
        } else {
            m.add_prop32(CoderPropId::NumThreads, num_threads);
        }
    }

    /// SetProperty.
    pub fn set_property(&mut self, name: &str, value: &PropValue) -> Result<()> {
        let name = name.to_ascii_lowercase();
        if name.is_empty() {
            return Err(SzError::InvalidArg("empty property name".into()));
        }
        if let Some(rest) = name.strip_prefix('x') {
            self.level = 9;
            let mut l = self.level;
            parse_prop_to_u32(rest, value, &mut l)?;
            self.level = l;
            return Ok(());
        }
        if let Some(rest) = name.strip_prefix("yx") {
            let mut v = 9;
            parse_prop_to_u32(rest, value, &mut v)?;
            self.analysis_level = v as i32;
            return Ok(());
        }
        if let Some(rest) = name.strip_prefix("crc") {
            self.crc_size = 4;
            let mut v = self.crc_size;
            parse_prop_to_u32(rest, value, &mut v)?;
            self.crc_size = v;
            return Ok(());
        }
        if self.common.set_common_property(&name, value)? {
            return Ok(());
        }
        let (mut number, index) = parse_u32_prefix(&name);
        let real_name = &name[index..];
        if index == 0 {
            if name == "f" {
                if let Ok(b) = prop_to_bool(value) {
                    self.auto_filter = b;
                    return Ok(());
                }
                if !matches!(value, PropValue::Str(_)) {
                    return Err(SzError::InvalidArg("f".into()));
                }
                return self.filter_method.parse_method_from_prop("", value);
            }
            number = 0;
        }
        if number > 64 {
            return Err(SzError::InvalidArg(name.clone()));
        }
        while self.methods.len() <= number as usize {
            self.methods.push(OneMethodInfo::default());
        }
        self.methods[number as usize].parse_method_from_prop(real_name, value)
    }
}

/// CSingleMethodProps: one method's parameters + level + threads / memory.
#[derive(Debug, Clone)]
pub struct SingleMethodProps {
    pub method: OneMethodInfo,
    pub common: CommonMethodProps,
    level: u32,
}

impl Default for SingleMethodProps {
    fn default() -> Self {
        SingleMethodProps { method: OneMethodInfo::default(), common: CommonMethodProps::default(), level: u32::MAX }
    }
}

impl SingleMethodProps {
    /// Init.
    pub fn init(&mut self) {
        *self = SingleMethodProps::default();
    }

    /// GetLevel: 5 if not set.
    pub fn get_level(&self) -> u32 {
        if self.level == u32::MAX { 5 } else { self.level }
    }

    /// SetProperty.
    pub fn set_property(&mut self, name: &str, value: &PropValue) -> Result<()> {
        let name = name.to_ascii_lowercase();
        if name.is_empty() {
            return Err(SzError::InvalidArg("empty property name".into()));
        }
        if let Some(rest) = name.strip_prefix('x') {
            let mut a = 9;
            parse_prop_to_u32(rest, value, &mut a)?;
            self.level = a;
            self.method.add_prop_level(a);
            return Ok(());
        }
        if self.common.set_common_property(&name, value)? {
            return Ok(());
        }
        self.method.parse_method_from_prop(&name, value)
    }

    /// SetProperties.
    pub fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.init();
        for (n, v) in props {
            self.set_property(n, v)?;
        }
        Ok(())
    }

    /// Coder properties of the method (CMethodProps::SetCoderProps).
    pub fn coder_props(&self) -> Vec<(CoderPropId, PropValue)> {
        self.method.coder_props(None)
    }
}

/// CBoolPair.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BoolPair {
    pub val: bool,
    pub def: bool,
}

/// CHandlerTimeOptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandlerTimeOptions {
    pub write_mtime: BoolPair,
    pub write_atime: BoolPair,
    pub write_ctime: BoolPair,
    /// Time precision (k_PropVar_TimePrec_*), `u32::MAX` = not set.
    pub prec: u32,
}

impl Default for HandlerTimeOptions {
    fn default() -> Self {
        HandlerTimeOptions {
            write_mtime: BoolPair { val: true, def: false },
            write_atime: BoolPair::default(),
            write_ctime: BoolPair::default(),
            prec: u32::MAX,
        }
    }
}

impl HandlerTimeOptions {
    pub fn init(&mut self) {
        *self = HandlerTimeOptions::default();
    }

    /// Parse: `tm`, `ta`, `tc`, `tp<N>`. Returns whether the property was processed.
    pub fn parse(&mut self, name: &str, prop: &PropValue) -> Result<bool> {
        let set = |dest: &mut BoolPair| -> Result<bool> {
            dest.val = prop_to_bool(prop)?;
            dest.def = true;
            Ok(true)
        };
        if name.eq_ignore_ascii_case("tm") {
            return set(&mut self.write_mtime);
        }
        if name.eq_ignore_ascii_case("ta") {
            return set(&mut self.write_atime);
        }
        if name.eq_ignore_ascii_case("tc") {
            return set(&mut self.write_ctime);
        }
        if name.len() >= 2 && name[..2].eq_ignore_ascii_case("tp") {
            let mut v = 0;
            parse_prop_to_u32(&name[2..], prop, &mut v)?;
            self.prec = v;
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_props() {
        let mut p = SingleMethodProps::default();
        p.set_properties(&[("x".into(), PropValue::U32(7)), ("mt".into(), PropValue::U32(3))]).unwrap();
        assert_eq!(p.get_level(), 7);
        assert_eq!(p.common.num_threads, 3);
        assert_eq!(p.coder_props(), vec![(CoderPropId::Level, PropValue::U32(7))]);
    }

    #[test]
    fn size_string() {
        assert_eq!(parse_size_string("", &PropValue::Str("64m".into()), 0), Some(64 << 20));
        assert_eq!(parse_size_string("2g", &PropValue::Empty, 0), Some(2 << 30));
        assert_eq!(parse_size_string("p50", &PropValue::Empty, 1000), Some(500));
        assert_eq!(parse_size_string("10%", &PropValue::Empty, 1000), Some(100));
        assert_eq!(parse_size_string("1q", &PropValue::Empty, 0), None);
    }

    #[test]
    fn multi() {
        let mut p = MultiMethodProps::default();
        p.set_property("x", &PropValue::U32(7)).unwrap();
        assert_eq!(p.get_level(), 7);
        p.set_property("x9", &PropValue::Empty).unwrap();
        assert_eq!(p.get_level(), 9);
        p.set_property("m", &PropValue::Str("Deflate64".into())).unwrap();
        assert_eq!(p.methods[0].method_name, "Deflate64");
        p.set_property("fb", &PropValue::U32(128)).unwrap();
        assert_eq!(p.methods[0].get(CoderPropId::NumFastBytes), Some(&PropValue::U32(128)));
        p.set_property("mt", &PropValue::U32(3)).unwrap();
        assert_eq!(p.num_threads, 3);
        assert!(p.num_threads_was_forced);
        p.set_property("memuse", &PropValue::Str("1g".into())).unwrap();
        assert_eq!(p.mem_usage_compress, 1 << 30);
        let mut t = HandlerTimeOptions::default();
        assert!(t.parse("tc", &PropValue::Empty).unwrap());
        assert!(t.write_ctime.val && t.write_ctime.def);
        assert!(t.parse("tp1", &PropValue::Empty).unwrap());
        assert_eq!(t.prec, 1);
    }
}
