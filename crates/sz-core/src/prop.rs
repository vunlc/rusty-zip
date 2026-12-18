//! Property ids and values. Port of 7z2606-src/CPP/7zip/PropID.h and the PROPVARIANT usage
//! in CPP/Windows/PropVariant.*.

use crate::time::FileTime;

/// Property identifiers; numeric values equal 7-Zip's `kpid*` constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u32)]
pub enum PropId {
    NoProperty = 0,
    MainSubfile,
    HandlerItemIndex,
    Path,
    Name,
    Extension,
    IsDir,
    Size,
    PackSize,
    Attrib,
    CTime,
    ATime,
    MTime,
    Solid,
    Commented,
    Encrypted,
    SplitBefore,
    SplitAfter,
    DictionarySize,
    Crc,
    Type,
    IsAnti,
    Method,
    HostOS,
    FileSystem,
    User,
    Group,
    Block,
    Comment,
    Position,
    Prefix,
    NumSubDirs,
    NumSubFiles,
    UnpackVer,
    Volume,
    IsVolume,
    Offset,
    Links,
    NumBlocks,
    NumVolumes,
    TimeType,
    Bit64,
    BigEndian,
    Cpu,
    PhySize,
    HeadersSize,
    Checksum,
    Characts,
    Va,
    Id,
    ShortName,
    CreatorApp,
    SectorSize,
    PosixAttrib,
    SymLink,
    Error,
    TotalSize,
    FreeSpace,
    ClusterSize,
    VolumeName,
    LocalName,
    Provider,
    NtSecure,
    IsAltStream,
    IsAux,
    IsDeleted,
    IsTree,
    Sha1,
    Sha256,
    ErrorType,
    NumErrors,
    ErrorFlags,
    WarningFlags,
    Warning,
    NumStreams,
    NumAltStreams,
    AltStreamsSize,
    VirtualSize,
    UnpackSize,
    TotalPhySize,
    VolumeIndex,
    SubType,
    ShortComment,
    CodePage,
    IsNotArcType,
    PhySizeCantBeDetected,
    ZerosTailIsAllowed,
    TailSize,
    EmbeddedStubSize,
    NtReparse,
    HardLink,
    INode,
    StreamId,
    ReadOnly,
    OutName,
    CopyLink,
    ArcFileName,
    IsHash,
    ChangeTime,
    UserId,
    GroupId,
    DeviceMajor,
    DeviceMinor,
    DevMajor,
    DevMinor,
}

impl PropId {
    /// Display name used by 7-Zip (`l -slt` field names and FM column headers).
    /// Port of the kPropIdToName table in UI/Common/PropIDUtils.cpp / PropertyName.rc.
    pub fn name(self) -> &'static str {
        use PropId::*;
        match self {
            NoProperty => "",
            MainSubfile => "",
            HandlerItemIndex => "",
            Path => "Path",
            Name => "Name",
            Extension => "Extension",
            IsDir => "Folder",
            Size => "Size",
            PackSize => "Packed Size",
            Attrib => "Attributes",
            CTime => "Created",
            ATime => "Accessed",
            MTime => "Modified",
            Solid => "Solid",
            Commented => "Commented",
            Encrypted => "Encrypted",
            SplitBefore => "Split Before",
            SplitAfter => "Split After",
            DictionarySize => "Dictionary Size",
            Crc => "CRC",
            Type => "Type",
            IsAnti => "Anti",
            Method => "Method",
            HostOS => "Host OS",
            FileSystem => "File System",
            User => "User",
            Group => "Group",
            Block => "Block",
            Comment => "Comment",
            Position => "Position",
            Prefix => "Path Prefix",
            NumSubDirs => "Folders",
            NumSubFiles => "Files",
            UnpackVer => "Version",
            Volume => "Volume",
            IsVolume => "Multivolume",
            Offset => "Offset",
            Links => "Links",
            NumBlocks => "Blocks",
            NumVolumes => "Volumes",
            TimeType => "Time Type",
            Bit64 => "64-bit",
            BigEndian => "Big-endian",
            Cpu => "CPU",
            PhySize => "Physical Size",
            HeadersSize => "Headers Size",
            Checksum => "Checksum",
            Characts => "Characteristics",
            Va => "Virtual Address",
            Id => "ID",
            ShortName => "Short Name",
            CreatorApp => "Creator Application",
            SectorSize => "Sector Size",
            PosixAttrib => "Mode",
            SymLink => "Symbolic Link",
            Error => "Error",
            TotalSize => "Total Size",
            FreeSpace => "Free Space",
            ClusterSize => "Cluster Size",
            VolumeName => "Label",
            LocalName => "Local Name",
            Provider => "Provider",
            NtSecure => "NT Security",
            IsAltStream => "Alternate Stream",
            IsAux => "Aux",
            IsDeleted => "Deleted",
            IsTree => "Is Tree",
            Sha1 => "SHA-1",
            Sha256 => "SHA-256",
            ErrorType => "Error Type",
            NumErrors => "Errors",
            ErrorFlags => "Errors",
            WarningFlags => "Warnings",
            Warning => "Warning",
            NumStreams => "Streams",
            NumAltStreams => "Alternate Streams",
            AltStreamsSize => "Alternate Streams Size",
            VirtualSize => "Virtual Size",
            UnpackSize => "Unpack Size",
            TotalPhySize => "Total Physical Size",
            VolumeIndex => "Volume Index",
            SubType => "SubType",
            ShortComment => "Short Comment",
            CodePage => "Code Page",
            IsNotArcType => "Is not archive type",
            PhySizeCantBeDetected => "Physical Size can't be detected",
            ZerosTailIsAllowed => "Zeros Tail Is Allowed",
            TailSize => "Tail Size",
            EmbeddedStubSize => "Embedded Stub Size",
            NtReparse => "Link",
            HardLink => "Hard Link",
            INode => "iNode",
            StreamId => "Stream ID",
            ReadOnly => "Read-only",
            OutName => "Out Name",
            CopyLink => "Copy Link",
            ArcFileName => "ArcFileName",
            IsHash => "IsHash",
            ChangeTime => "Metadata Changed",
            UserId => "User ID",
            GroupId => "Group ID",
            DeviceMajor => "Device Major",
            DeviceMinor => "Device Minor",
            DevMajor => "Dev Major",
            DevMinor => "Dev Minor",
        }
    }

    pub fn from_u32(v: u32) -> Option<PropId> {
        if v <= PropId::DevMinor as u32 {
            // SAFETY: PropId is repr(u32) with contiguous discriminants 0..=DevMinor.
            Some(unsafe { std::mem::transmute::<u32, PropId>(v) })
        } else {
            None
        }
    }
}

/// A property value (subset of PROPVARIANT that 7-Zip handlers return).
#[derive(Debug, Clone, PartialEq, Default)]
pub enum PropValue {
    #[default]
    Empty,
    Bool(bool),
    U32(u32),
    U64(u64),
    I64(i64),
    Time(FileTime),
    Str(String),
    Bytes(Vec<u8>),
}

impl PropValue {
    pub fn is_empty(&self) -> bool {
        matches!(self, PropValue::Empty)
    }
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            PropValue::U32(v) => Some(v as u64),
            PropValue::U64(v) => Some(v),
            PropValue::I64(v) if v >= 0 => Some(v as u64),
            _ => None,
        }
    }
    pub fn as_u32(&self) -> Option<u32> {
        match *self {
            PropValue::U32(v) => Some(v),
            PropValue::U64(v) => u32::try_from(v).ok(),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            PropValue::Bool(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PropValue::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_time(&self) -> Option<FileTime> {
        match *self {
            PropValue::Time(t) => Some(t),
            _ => None,
        }
    }
}

impl From<bool> for PropValue {
    fn from(v: bool) -> Self {
        PropValue::Bool(v)
    }
}
impl From<u32> for PropValue {
    fn from(v: u32) -> Self {
        PropValue::U32(v)
    }
}
impl From<u64> for PropValue {
    fn from(v: u64) -> Self {
        PropValue::U64(v)
    }
}
impl From<String> for PropValue {
    fn from(v: String) -> Self {
        PropValue::Str(v)
    }
}
impl From<&str> for PropValue {
    fn from(v: &str) -> Self {
        PropValue::Str(v.to_string())
    }
}
impl From<FileTime> for PropValue {
    fn from(v: FileTime) -> Self {
        PropValue::Time(v)
    }
}
impl<T: Into<PropValue>> From<Option<T>> for PropValue {
    fn from(v: Option<T>) -> Self {
        v.map(Into::into).unwrap_or(PropValue::Empty)
    }
}

/// Windows file attribute bits used by archive formats.
pub mod attrib {
    pub const READONLY: u32 = 0x01;
    pub const HIDDEN: u32 = 0x02;
    pub const SYSTEM: u32 = 0x04;
    pub const DIRECTORY: u32 = 0x10;
    pub const ARCHIVE: u32 = 0x20;
    pub const NORMAL: u32 = 0x80;
    pub const REPARSE_POINT: u32 = 0x400;
    /// 7-Zip extension: high 16 bits hold the unix mode.
    pub const UNIX_EXTENSION: u32 = 0x8000;

    pub fn unix_mode(attrib: u32) -> Option<u32> {
        if attrib & UNIX_EXTENSION != 0 {
            Some(attrib >> 16)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_match_7zip() {
        assert_eq!(PropId::Path as u32, 3);
        assert_eq!(PropId::Crc as u32, 19);
        assert_eq!(PropId::PosixAttrib as u32, 53);
        assert_eq!(PropId::from_u32(PropId::DevMinor as u32), Some(PropId::DevMinor));
        assert_eq!(PropId::from_u32(10_000), None);
    }
}
