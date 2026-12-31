//! Applications for which the OWASP project publishes no exceptions. Each row was found by using the application behind these rules.

/// Where the users of an application send what looks like an attack. The addresses need a login there. Whatever strangers can send, such as
/// the login itself, a webhook or a public page, is not in the row and stays checked.
pub(super) struct Application {
    pub name: &'static str,
    /// An address, and the fields there in which people write texts, code and queries. Both are the beginning of a regular expression.
    texts: &'static [(&'static str, &'static str)],
    /// Addresses that receive files as they are, and no form around them.
    files: &'static [&'static str],
    /// Addresses whose names only look like those of files that nobody should get.
    names: &'static [&'static str],
}

/// The kinds of attacks that a text can look like. Rules about the protocol, such as those about bytes that are zero, hold for it too.
const LOOKS_LIKE: &[&str] = &[
    "attack-rce",
    "attack-sqli",
    "attack-xss",
    "attack-injection-php",
    "attack-injection-generic",
    "attack-injection-java",
    "attack-lfi",
    "attack-rfi",
    "attack-ssrf",
    "attack-ssti",
    "attack-generic",
];

/// The files of a repository, and the calls of git.
const REPOSITORY: &str = "/[^/.][^/]*/[^/]+/";
const GITEA: Application = Application {
    name: "gitea",
    texts: &[
        (
            "/[^/.][^/]*/[^/]+/(?:_new|_edit|_preview|_diffpatch|_delete|_upload|_cherrypick|markup|issues|pulls|compare|comments|releases|wiki|projects|milestones|labels|settings)(?:/|$)",
            "(?:content|text|title|body|description|search|commit_summary|commit_message|merge_title_field|merge_message_field|payload_url|website)$",
        ),
        ("/api/v1/(?:repos|user/repos|orgs|markdown|markup)(?:/|$)", "(?:body|title|description|message|website|text|config\\.url)$"),
        ("/[^/.][^/]*/[^/]+/(?:issues|pulls|search)(?:/|$)", "q$"),
    ],
    files: &["/[^/.][^/]*/[^/]+/(?:git-upload-pack|git-receive-pack|info/lfs/objects/)", "/api/packages/", "/v2/"],
    names: &[REPOSITORY],
};

pub(super) const ALL: &[Application] = &[
    // A webhook can be called by everybody.
    Application {
        name: "n8n",
        texts: &[
            ("/(?:rest|api/v1)/workflows(?:/|$)", "(?:workflowData\\.)?(?:nodes|pinData|settings|staticData|name)\\b"),
            ("/rest/(?:dynamic-node-parameters|executions|ai|expressions)(?:/|$)", "."),
            ("/rest/credentials(?:/|$)", "(?:credentials\\.)?(?:data|name)\\b"),
        ],
        files: &[],
        names: &[],
    },
    Application {
        name: "grafana",
        texts: &[
            (
                "/api/(?:ds/query|dashboards|annotations|snapshots|library-elements|datasources|query-history|v1/provisioning|ruler|alertmanager|folders)(?:/|$)",
                ".",
            ),
            ("/apis/", "(?:spec|metadata)\\."),
            ("/(?:explore|d|d-solo)(?:/|$)", "(?:panes|left|right|var-.*)$"),
        ],
        files: &[],
        names: &[],
    },
    GITEA,
    Application { name: "forgejo", ..GITEA },
    // Everything in a vault is encrypted. What comes out by chance looks like commands now and then.
    Application {
        name: "vaultwarden",
        texts: &[
            ("/api/(?:ciphers|folders|sends|collections|organizations|accounts|emergency-access)(?:/|$)", "."),
            ("/identity/accounts/register(?:/|$)", "(?:key|userSymmetricKey|.*\\.encryptedPrivateKey)$"),
        ],
        files: &[],
        names: &[],
    },
    Application {
        name: "immich",
        texts: &[
            (
                "/api/(?:assets|albums|activities|shared-links|libraries|people|tags|memories|search)(?:/|$)",
                "(?:description|albumName|comment|name|originalFileName|originalPath|query|password|importPaths|exclusionPatterns)\\b",
            ),
            ("/api/system-config(?:/|$)", "."),
        ],
        files: &[],
        names: &[],
    },
    Application {
        name: "jellyfin",
        texts: &[("/(?:System/Configuration|Plugins|Library)(?:/|$)", "."), ("/(?:Items|Playlists|Collections|LiveTv)(?:/|$)", ".")],
        files: &["/(?:Items/[^/]+/Images|UserImage|Users/[^/]+/Images|ClientLog)(?:/|$)"],
        names: &[],
    },
    // The addresses below /api/webhook and /auth belong to strangers as well.
    Application {
        name: "home-assistant",
        texts: &[("/api/(?:template|config|services|states|events|intent|conversation)(?:/|$)", ".")],
        files: &[],
        names: &[],
    },
    Application {
        name: "ghost",
        texts: &[(
            "/ghost/api/admin/(?:posts|pages|snippets|settings|members|webhooks|newsletters|tags|tiers|offers|users|email_previews|integrations)(?:/|$)",
            "(?:posts|pages|snippets|settings|members|webhooks|newsletters|tags|tiers|offers|users|email_previews|integrations)\\.",
        )],
        files: &[],
        names: &[],
    },
];

/// An application may stand below one folder of the site, as in /grafana/api.
const BELOW: &str = "^(?:/[\\w-]+)?";

pub(super) fn rules(name: &str) -> String {
    let Some(place) = ALL.iter().position(|application| application.name == name) else { return String::new() };
    let application = &ALL[place];
    // 30 numbers for each, after 200000 to 200099 of the server itself.
    let mut number = 200_100 + place * 30;
    let mut next = || {
        number += 1;
        number - 1
    };
    let mut rules = String::new();
    for (address, fields) in application.texts {
        let without: String =
            LOOKS_LIKE.iter().map(|kind| format!(",\\\n    ctl:ruleRemoveTargetByTag={kind};ARGS:/^(?:json\\.)?{fields}/")).collect();
        rules +=
            &format!("SecRule REQUEST_FILENAME \"@rx {BELOW}{address}\" \\\n    \"id:{},phase:1,t:none,pass,nolog{without}\"\n", next());
    }
    for address in application.files {
        // Only what no application reads as a form, so nothing passes here that the rules could have read.
        rules += &format!(
            "SecRule REQUEST_FILENAME \"@rx {BELOW}{address}\" \"id:{},phase:1,t:none,pass,nolog,chain\"\n    \
             SecRule REQUEST_HEADERS:Content-Type \"!@rx (?i)json|xml|form\" \"t:none,ctl:ruleRemoveById=920420,ctl:requestBodyAccess=Off\"\n",
            next()
        );
    }
    for address in application.names {
        rules += &format!(
            "SecRule REQUEST_FILENAME \"@rx {BELOW}{address}\" \"id:{},phase:1,t:none,pass,nolog,ctl:ruleRemoveById=930130\"\n",
            next()
        );
    }
    rules
}
