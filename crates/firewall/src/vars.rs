//! The variables rules can look at.

macro_rules! variables {
    ($($variant:ident $name:literal),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum Var { $($variant),* }

        impl Var {
            pub const ALL: &[Self] = &[$(Self::$variant),*];

            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),* }
            }

            pub fn parse(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.name().eq_ignore_ascii_case(name))
            }
        }
    };
}

variables! {
    Args "ARGS",
    ArgsCombinedSize "ARGS_COMBINED_SIZE",
    ArgsGet "ARGS_GET",
    ArgsGetNames "ARGS_GET_NAMES",
    ArgsNames "ARGS_NAMES",
    ArgsPost "ARGS_POST",
    ArgsPostNames "ARGS_POST_NAMES",
    AuthType "AUTH_TYPE",
    Duration "DURATION",
    Env "ENV",
    Geo "GEO",
    Files "FILES",
    FilesTmpContent "FILES_TMP_CONTENT",
    FilesTmpNames "FILES_TMPNAMES",
    FilesCombinedSize "FILES_COMBINED_SIZE",
    FilesNames "FILES_NAMES",
    FilesSizes "FILES_SIZES",
    FullRequest "FULL_REQUEST",
    FullRequestLength "FULL_REQUEST_LENGTH",
    Global "GLOBAL",
    HighestSeverity "HIGHEST_SEVERITY",
    InboundDataError "INBOUND_DATA_ERROR",
    Ip "IP",
    MatchedVar "MATCHED_VAR",
    MatchedVarName "MATCHED_VAR_NAME",
    MatchedVars "MATCHED_VARS",
    MatchedVarsNames "MATCHED_VARS_NAMES",
    ModsecBuild "MODSEC_BUILD",
    MscPcreError "MSC_PCRE_ERROR",
    MscPcreLimitsExceeded "MSC_PCRE_LIMITS_EXCEEDED",
    MultipartBoundaryQuoted "MULTIPART_BOUNDARY_QUOTED",
    MultipartBoundaryWhitespace "MULTIPART_BOUNDARY_WHITESPACE",
    MultipartDataAfter "MULTIPART_DATA_AFTER",
    MultipartDataBefore "MULTIPART_DATA_BEFORE",
    MultipartDuplicatePartHeader "MULTIPART_DUPLICATE_PART_HEADER",
    MultipartFileLimitExceeded "MULTIPART_FILE_LIMIT_EXCEEDED",
    MultipartCrlfLfLines "MULTIPART_CRLF_LF_LINES",
    MultipartFilenameCharset "MULTIPART_FILENAME_CHARSET",
    MultipartFilenameLanguage "MULTIPART_FILENAME_LANGUAGE",
    MultipartFilename "MULTIPART_FILENAME",
    MultipartHeaderFolding "MULTIPART_HEADER_FOLDING",
    MultipartInvalidHeaderFolding "MULTIPART_INVALID_HEADER_FOLDING",
    MultipartInvalidPart "MULTIPART_INVALID_PART",
    MultipartInvalidQuoting "MULTIPART_INVALID_QUOTING",
    MultipartLfLine "MULTIPART_LF_LINE",
    MultipartMissingSemicolon "MULTIPART_MISSING_SEMICOLON",
    MultipartName "MULTIPART_NAME",
    MultipartPartHeaders "MULTIPART_PART_HEADERS",
    MultipartStrictError "MULTIPART_STRICT_ERROR",
    MultipartUnmatchedBoundary "MULTIPART_UNMATCHED_BOUNDARY",
    OutboundDataError "OUTBOUND_DATA_ERROR",
    PathInfo "PATH_INFO",
    QueryString "QUERY_STRING",
    RemoteAddr "REMOTE_ADDR",
    RemoteHost "REMOTE_HOST",
    RemotePort "REMOTE_PORT",
    RemoteUser "REMOTE_USER",
    ReqbodyError "REQBODY_ERROR",
    ReqbodyErrorMsg "REQBODY_ERROR_MSG",
    ReqbodyProcessor "REQBODY_PROCESSOR",
    ReqbodyProcessorError "REQBODY_PROCESSOR_ERROR",
    ReqbodyProcessorErrorMsg "REQBODY_PROCESSOR_ERROR_MSG",
    RequestBasename "REQUEST_BASENAME",
    RequestBody "REQUEST_BODY",
    RequestBodyLength "REQUEST_BODY_LENGTH",
    RequestCookies "REQUEST_COOKIES",
    RequestCookiesNames "REQUEST_COOKIES_NAMES",
    RequestFilename "REQUEST_FILENAME",
    RequestHeaders "REQUEST_HEADERS",
    RequestHeadersNames "REQUEST_HEADERS_NAMES",
    RequestLine "REQUEST_LINE",
    RequestMethod "REQUEST_METHOD",
    RequestProtocol "REQUEST_PROTOCOL",
    RequestUri "REQUEST_URI",
    RequestUriRaw "REQUEST_URI_RAW",
    Resource "RESOURCE",
    ResponseBody "RESPONSE_BODY",
    ResponseContentLength "RESPONSE_CONTENT_LENGTH",
    ResponseContentType "RESPONSE_CONTENT_TYPE",
    ResponseHeaders "RESPONSE_HEADERS",
    ResponseHeadersNames "RESPONSE_HEADERS_NAMES",
    ResponseProtocol "RESPONSE_PROTOCOL",
    ResponseStatus "RESPONSE_STATUS",
    Rule "RULE",
    ServerAddr "SERVER_ADDR",
    ServerName "SERVER_NAME",
    ServerPort "SERVER_PORT",
    Session "SESSION",
    Time "TIME",
    TimeDay "TIME_DAY",
    TimeEpoch "TIME_EPOCH",
    TimeHour "TIME_HOUR",
    TimeMin "TIME_MIN",
    TimeMon "TIME_MON",
    TimeSec "TIME_SEC",
    TimeWday "TIME_WDAY",
    TimeYear "TIME_YEAR",
    Tx "TX",
    UniqueId "UNIQUE_ID",
    UrlencodedError "URLENCODED_ERROR",
    User "USER",
    WebAppId "WEBAPPID",
    XmlAttributes "XML://@*",
    XmlText "XML:/*",
    Xml "XML",
    XmlPath "XML_PATH",
}

impl Var {
    pub fn is_persistent(self) -> bool {
        matches!(self, Self::Ip | Self::Global | Self::Session | Self::User | Self::Resource)
    }

    /// TX, ENV and GEO last for one request. Persistent stores can use shared memory.
    pub fn is_store(self) -> bool {
        self.is_persistent() || matches!(self, Self::Tx | Self::Env | Self::Geo)
    }

    /// Variables that are worked out when a rule asks for them, because they change while rules run.
    pub fn is_live(self) -> bool {
        use Var::*;
        self.is_store()
            || matches!(
                self,
                ArgsCombinedSize
                    | Duration
                    | FilesCombinedSize
                    | HighestSeverity
                    | MatchedVar
                    | MatchedVarName
                    | MatchedVars
                    | MatchedVarsNames
                    | ModsecBuild
                    | MscPcreError
                    | MscPcreLimitsExceeded
                    | MultipartBoundaryQuoted
                    | MultipartBoundaryWhitespace
                    | MultipartDataAfter
                    | MultipartDataBefore
                    | MultipartDuplicatePartHeader
                    | MultipartCrlfLfLines
                    | MultipartFileLimitExceeded
                    | MultipartHeaderFolding
                    | MultipartInvalidHeaderFolding
                    | MultipartInvalidPart
                    | MultipartInvalidQuoting
                    | MultipartLfLine
                    | MultipartMissingSemicolon
                    | MultipartStrictError
                    | MultipartUnmatchedBoundary
                    | ReqbodyError
                    | ReqbodyErrorMsg
                    | ReqbodyProcessor
                    | ReqbodyProcessorError
                    | ReqbodyProcessorErrorMsg
                    | RemotePort
                    | RequestBodyLength
                    | Rule
                    | ServerAddr
                    | ServerPort
                    | Time
                    | TimeDay
                    | TimeEpoch
                    | TimeHour
                    | TimeMin
                    | TimeMon
                    | TimeSec
                    | TimeWday
                    | TimeYear
                    | UniqueId
                    | UrlencodedError
                    | WebAppId
            )
    }
}

const PAIRS: [[Var; 2]; 4] =
    [[Var::Args, Var::ArgsGet], [Var::ArgsNames, Var::ArgsGetNames], [Var::Args, Var::ArgsPost], [Var::ArgsNames, Var::ArgsPostNames]];

/// What a value belongs to: one variable, or two that share it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Source(u8);

impl Source {
    pub const COUNT: usize = Var::ALL.len() + PAIRS.len();
    const FIRST_PAIR: u8 = Var::ALL.len() as u8;
    /// An argument from the query string, and its name.
    pub const QUERY: [Self; 2] = [Self(Self::FIRST_PAIR), Self(Self::FIRST_PAIR + 1)];
    /// An argument from the body, and its name.
    pub const BODY: [Self; 2] = [Self(Self::FIRST_PAIR + 2), Self(Self::FIRST_PAIR + 3)];

    pub fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT).map(|i| Self(i as u8))
    }

    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    /// Whether values of this source belong to the variable.
    pub fn is(self, v: Var) -> bool {
        self.0 == v as u8 || self.0 >= Self::FIRST_PAIR && PAIRS[self.index() - Var::ALL.len()].contains(&v)
    }

    pub fn vars(self) -> VarSet {
        match Var::ALL.get(self.index()) {
            Some(v) => VarSet::of(&[*v]),
            None => VarSet::of(&PAIRS[self.index() - Var::ALL.len()]),
        }
    }
}

impl From<Var> for Source {
    fn from(v: Var) -> Self {
        Self(v as u8)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct VarSet(u128);

impl VarSet {
    pub fn of(vars: &[Var]) -> Self {
        vars.iter().fold(Self::default(), |s, v| s.with(*v))
    }

    pub fn with(self, v: Var) -> Self {
        Self(self.0 | 1 << v as u8)
    }

    pub fn has(self, v: Var) -> bool {
        self.0 >> v as u8 & 1 == 1
    }

    pub fn meets(self, o: Self) -> bool {
        self.0 & o.0 != 0
    }

    pub fn union(self, o: Self) -> Self {
        Self(self.0 | o.0)
    }

    /// The position of every variable of the set in `Var::ALL`.
    pub fn indices(self) -> impl Iterator<Item = usize> {
        let mut bits = self.0;
        std::iter::from_fn(move || {
            let i = (bits != 0).then(|| bits.trailing_zeros() as usize);
            bits &= bits.wrapping_sub(1);
            i
        })
    }
}
