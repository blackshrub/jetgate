//! Applications for which the OWASP project publishes no exceptions. Each row was found by using the application behind these rules.

/// Where the users of an application send what looks like an attack. The addresses need a login there. Whatever strangers can send, such as
/// the login itself, a webhook or a public page, is not in the row and stays checked.
pub(super) struct Application {
    pub name: &'static str,
    /// An address, and the fields there in which people write texts, code and queries. Both are the beginning of a regular expression.
    texts: &'static [(&'static str, &'static str)],
    /// The same for fields that strangers fill in, with a search or a message. These may name commands and files, and nothing more.
    open: &'static [(&'static str, &'static str)],
    /// Addresses that receive files as they are, and no form around them.
    files: &'static [&'static str],
    /// Addresses whose names only look like those of files that nobody should get.
    names: &'static [&'static str],
    /// Addresses below which every PUT is a file, whatever its type says.
    stores: &'static [&'static str],
}

const PLAIN: Application = Application { name: "", texts: &[], open: &[], files: &[], names: &[], stores: &[] };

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

/// What a sentence can look like that only speaks about commands and files.
const NAMES_COMMANDS: &[&str] = &["language-shell", "attack-lfi"];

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
    ..PLAIN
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
        ..PLAIN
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
        ..PLAIN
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
        ..PLAIN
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
        ..PLAIN
    },
    Application {
        name: "jellyfin",
        texts: &[("/(?:System/Configuration|Plugins|Library)(?:/|$)", "."), ("/(?:Items|Playlists|Collections|LiveTv)(?:/|$)", ".")],
        files: &["/(?:Items/[^/]+/Images|UserImage|Users/[^/]+/Images|ClientLog)(?:/|$)"],
        ..PLAIN
    },
    // The addresses below /api/webhook and /auth belong to strangers as well.
    Application {
        name: "home-assistant",
        texts: &[("/api/(?:template|config|services|states|events|intent|conversation)(?:/|$)", ".")],
        ..PLAIN
    },
    Application {
        name: "ghost",
        texts: &[(
            "/ghost/api/admin/(?:posts|pages|snippets|settings|members|webhooks|newsletters|tags|tiers|offers|users|email_previews|integrations)(?:/|$)",
            "(?:posts|pages|snippets|settings|members|webhooks|newsletters|tags|tiers|offers|users|email_previews|integrations)\\.",
        )],
        ..PLAIN
    },
    Application {
        name: "bookstack",
        texts: &[
            ("/(?:books|shelves)(?:/|$)", "(?:name|description_html|html|markdown|summary|tags\\[\\w+\\]\\[(?:name|value)\\])$"),
            ("/ajax/page/\\d+/save-draft$", "(?:name|html|markdown)$"),
            ("/comment/\\d+", "html$"),
            ("/attachments/(?:link|\\d+)", "attachment_(?:link|edit)_(?:url|name)$"),
            ("/settings/customization$", "setting-app-custom-head$"),
            ("/settings/webhooks/", "endpoint$"),
        ],
        open: &[("/search(?:/suggest)?$", "term$")],
        ..PLAIN
    },
    // Wiki.js has one address for everybody. The fields are those of an editor. The login and the search are not among them.
    Application {
        name: "wikijs",
        texts: &[("/graphql$", "(?:array_\\d+\\.)?variables\\.(?:content|description|scriptJs|scriptCss|injectHead|injectBody)$")],
        ..PLAIN
    },
    Application {
        name: "memos",
        texts: &[
            ("/memos\\.api\\.(?:v1\\.)?MemoService/(?:Create|Update)Memo$", "memo\\.content$"),
            ("/memos\\.api\\.(?:v1\\.)?UserService/UpdateUser$", "user\\.description$"),
            ("/api/(?:v1/)?memos(?:/|$)", "content$"),
        ],
        open: &[("/(?:memos\\.api\\.(?:v1\\.)?MemoService/ListMemos|api/v1/memos)$", "filter$")],
        ..PLAIN
    },
    Application {
        name: "paperless-ngx",
        texts: &[
            ("/api/documents/", "(?:title|content|note|query|title_content)$"),
            ("/api/saved_views/", "filter_rules\\."),
            ("/api/workflows/", "(?:actions|triggers)\\."),
            ("/api/mail_accounts/", "password$"),
            ("/api/mail_rules/", "filter_\\w+$"),
        ],
        ..PLAIN
    },
    Application {
        name: "vikunja",
        texts: &[("/api/v1/(?:projects|tasks|labels|filters|teams)(?:/|$)", "(?:title|description|comment|filters\\.filter|filter|s)$")],
        ..PLAIN
    },
    Application {
        name: "docmost",
        texts: &[
            ("/api/(?:pages|comments|spaces|groups)/", "(?:title|content|selection|description)$"),
            ("/api/search$", "query$"),
            ("/api/workspace/update$", "description$"),
        ],
        ..PLAIN
    },
    Application {
        name: "open-webui",
        texts: &[
            ("/api/v1/chats/", "chat\\."),
            ("/api/v1/notes/", "(?:title$|data\\.)"),
            ("/api/v1/(?:prompts|tools|functions|models|knowledge)/", "(?:content|description|meta\\.description|params\\.system)$"),
            ("/api/v1/folders/", "data\\.system_prompt$"),
            ("/api/v1/(?:files|memories)/", "content$"),
            ("/api/v1/users/user/settings/update$", "ui\\.system$"),
            ("/api/v1/configs/banners$", "banners\\."),
        ],
        ..PLAIN
    },
    Application {
        name: "mealie",
        texts: &[
            ("/api/recipes(?:/|$)", "(?:description$|data$|search$|queryFilter$|recipeInstructions\\.|notes\\.|extras\\.)"),
            ("/api/comments(?:/|$)", "text$"),
            ("/api/households/(?:cookbooks|mealplans|webhooks)(?:/|$)", "(?:description|text|url)$"),
        ],
        ..PLAIN
    },
    Application {
        name: "karakeep",
        texts: &[
            ("/api/trpc/(?:bookmarks|highlights|prompts)\\.", "(?:input|\\d+\\.json\\.(?:text|title|note))$"),
            ("/api/v1/bookmarks(?:/|$)", "(?:text|title|note)$"),
        ],
        ..PLAIN
    },
    // FreshRSS has one address for everybody. The fields are those of its settings.
    Application {
        name: "freshrss",
        texts: &[("/i/$", "(?:description|path_entries_conditions|filteractions_\\w+|xPath\\w+|queries\\[\\d+\\]\\[search\\]|css-rules)$")],
        open: &[("/i/$", "search$")],
        ..PLAIN
    },
    Application {
        name: "metabase",
        texts: &[("/api/(?:dataset|card|dashboard|collection|native-query-snippet|timeline|timeline-event|table)(?:/|$)", ".")],
        ..PLAIN
    },
    // A webhook of a flow can be called by everybody.
    Application {
        name: "directus",
        texts: &[
            ("/(?:items|collections|fields|operations|panels|dashboards|comments|files|settings|translations)(?:/|$)", "."),
            ("/flows(?:/[0-9a-f-]{36})?$", "."),
        ],
        ..PLAIN
    },
    Application {
        name: "nocodb",
        texts: &[
            ("/api/v[12]/db/data/", "."),
            ("/api/v2/tables/", "."),
            ("/api/v2/meta/(?:bases|tables|views|forms|comments)(?:/|$)", "."),
        ],
        open: &[("/api/v[12]/public/shared-view/", "data\\b")],
        ..PLAIN
    },
    Application { name: "node-red", texts: &[("/(?:flows|flow|inject|library)(?:/|$)", ".")], ..PLAIN },
    // Everybody who opens a page sends its title.
    Application {
        name: "umami",
        texts: &[("/api/reports(?:/|$)", "(?:name|description)$")],
        open: &[("/api/(?:send|batch)$", "(?:array_\\d+\\.)?payload\\.(?:title|url|referrer|name|tag|data\\..+)$")],
        ..PLAIN
    },
    Application {
        name: "pgadmin",
        texts: &[("/browser/[a-z_]+/(?:obj|msql)/", "."), ("/sqleditor/(?:query_tool|save_file)/", "."), ("/settings/store", "value$")],
        ..PLAIN
    },
    // Adminer has one address for everybody. It reads these fields only after a login, whose own fields stay checked.
    Application { name: "adminer", texts: &[("/(?:adminer[^/]*\\.php)?$", "(?:query|sql|select|Comment|fields\\[|where\\[)")], ..PLAIN },
    Application { name: "keycloak", texts: &[("/admin/realms(?:/|$)", ".")], ..PLAIN },
    Application {
        name: "mattermost",
        texts: &[
            (
                "/api/v4/(?:posts|drafts|channels|teams|commands|hooks|config)(?:/|$)",
                "(?:message|purpose|header|terms|description|command|url|TeamSettings\\.CustomDescriptionText)$",
            ),
            ("/api/v4/users/(?:me|[a-z0-9]{26})/patch$", "(?:position|nickname)$"),
            // Only who knows its address can call a webhook, and it brings alerts and the output of builds.
            ("/hooks/[a-z0-9]{26}$", "(?:payload|text|attachments\\..+)$"),
        ],
        ..PLAIN
    },
    // A store of files checks the signature of each request itself.
    Application {
        name: "s3",
        texts: &[("/[^/]+/?$", "(?:prefix|start-after|marker)$")],
        names: &["/[^/]+/."],
        stores: &["/[^/]+/."],
        ..PLAIN
    },
    // From here on it is no single application, but an interface that many of them have, or a kind of application. The addresses are not theirs
    // alone, so the default rules cannot know them.
    Application {
        name: "llm",
        texts: &[(
            "(?:/[\\w.-]+){0,2}/(?:v\\d+(?:(?:alpha|beta)\\d*)?/(?:responses(?:/[\\w-]+)?|embed|chat|rerank(?:ings)?|moderations|messages(?:/count_tokens|/batches)?|audio/speech|images/(?:generations|edits)|score|classify|realtime/sessions)|api/(?:chat|generate|embed|embeddings|completion)|generate(?:_stream)?|completions?|infill|rerank|embed(?:ding)?s?|tokenize|apply-template)/?$",
            "(?:messages|prompt|input|inputs|system|instructions|documents|texts|text|query|queries|suffix|template|input_prefix|input_suffix|tools|functions|stop|stop_sequences|response_format|prediction)\\b",
        )],
        ..PLAIN
    },
    // People write about their machines: commands and names of files stand in every long text.
    Application {
        name: "markdown",
        open: &[("/", "(?:.*\\.)?(?:body|description|content|text|message|comment|markdown|notes?|readme|summary)$")],
        ..PLAIN
    },
    // A package says which commands build and test it, and brings its description.
    Application {
        name: "npm",
        texts: &[(
            "/(?:@[^/]+(?:/|%2[fF])[^/]+|[^/@]+)$",
            "(?:versions\\..*\\.(?:scripts\\..*|readme|description|bin.*|exports.*)|readme|description)$",
        )],
        ..PLAIN
    },
    // Mimir, Thanos and VictoriaMetrics have the same addresses, below folders of their own.
    Application {
        name: "prometheus",
        texts: &[(
            "(?:/[\\w.-]+){0,3}/api/v1/(?:query|query_range|query_exemplars|format_query|series|labels|label/[^/]+/values|export|status/tsdb)$",
            "(?:query|match\\[\\])$",
        )],
        ..PLAIN
    },
    Application {
        name: "tempo",
        texts: &[("(?:/[\\w.-]+)?/api/(?:traces|search|v2/search/tags?|metrics/query(?:_range)?)$", "(?:q|query|tags)$")],
        ..PLAIN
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
    let texts = application.texts.iter().map(|row| (row, LOOKS_LIKE));
    for ((address, fields), kinds) in texts.chain(application.open.iter().map(|row| (row, NAMES_COMMANDS))) {
        let without: String =
            kinds.iter().map(|kind| format!(",\\\n    ctl:ruleRemoveTargetByTag={kind};ARGS:/^(?:json\\.)?{fields}/")).collect();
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
        let without: String = [200_027, 200_074, 200_076, 200_077, 200_078, 202_007, 202_008, 202_009, 920_440, 930_130]
            .map(|rule| format!(",ctl:ruleRemoveById={rule}"))
            .concat()
            + ",ctl:ruleRemoveTargetById=202021;REQUEST_FILENAME";
        rules += &format!("SecRule REQUEST_FILENAME \"@rx {BELOW}{address}\" \"id:{},phase:1,t:none,pass,nolog{without}\"\n", next());
    }
    for address in application.stores {
        rules += &format!(
            "SecRule REQUEST_FILENAME \"@rx {BELOW}{address}\" \"id:{},phase:1,t:none,pass,nolog,chain\"\n    \
             SecRule REQUEST_METHOD \"@streq PUT\" \"t:none,ctl:ruleRemoveById=920420,ctl:requestBodyAccess=Off\"\n",
            next()
        );
    }
    if !application.stores.is_empty() {
        // A list of names to remove, which is signed like everything else.
        rules += &format!(
            "SecRule REQUEST_METHOD \"@streq POST\" \"id:{},phase:1,t:none,pass,nolog,chain\"\n    \
             SecRule QUERY_STRING \"@rx ^delete=?$\" \"t:none,ctl:requestBodyAccess=Off\"\n",
            next()
        );
    }
    rules
}
