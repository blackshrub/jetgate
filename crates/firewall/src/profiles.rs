//! Exceptions for applications that the OWASP rules refuse by mistake: here those that the OWASP project publishes, in `today` our own.

mod today;

use std::collections::HashMap;

/// The exceptions for one application.
struct Profile {
    name: &'static str,
    /// In the order in which they are read.
    files: &'static [&'static str],
    /// Exceptions in them that would also hold for strangers, by their numbers. The files stay as they were published.
    without: &'static [u32],
    /// Strangers see nothing but a login, so an exception may hold for all fields of an address at once.
    is_private: bool,
}

/// A new one is a row here and a folder in `profiles`, whose README says where the files come from. What a form without a login accepts
/// stays checked. A single field may be exempt from single rules there, and a password from all: it is never shown again.
const ALL: &[Profile] = &[
    Profile {
        name: "wordpress",
        files: &[
            include_str!("../profiles/wordpress/wordpress-rule-exclusions-config.conf"),
            include_str!("../profiles/wordpress/wordpress-rule-exclusions-before.conf"),
        ],
        // Everybody can write a comment, and it could carry anything.
        without: &[9_507_120],
        is_private: false,
    },
    Profile {
        name: "nextcloud",
        files: &[
            include_str!("../profiles/nextcloud/nextcloud-rule-exclusions-config.conf"),
            include_str!("../profiles/nextcloud/nextcloud-rule-exclusions-before.conf"),
        ],
        // Texts behind a public link, the login with a security key, and the chat, where guests write too.
        without: &[9_508_313, 9_508_314, 9_508_402, 9_508_750],
        is_private: false,
    },
    Profile {
        name: "drupal",
        files: &[
            include_str!("../profiles/drupal/drupal-rule-exclusions-config.conf"),
            include_str!("../profiles/drupal/drupal-rule-exclusions-before.conf"),
        ],
        // The contact form of a user, which can be open to strangers.
        without: &[9_506_212],
        is_private: false,
    },
    Profile {
        name: "phpmyadmin",
        files: &[
            include_str!("../profiles/phpmyadmin/phpmyadmin-rule-exclusions-config.conf"),
            include_str!("../profiles/phpmyadmin/phpmyadmin-rule-exclusions-before.conf"),
        ],
        // Nothing of its login is exempt as a whole.
        without: &[],
        is_private: true,
    },
    Profile {
        name: "phpbb",
        files: &[
            include_str!("../profiles/phpbb/phpbb-rule-exclusions-config.conf"),
            include_str!("../profiles/phpbb/phpbb-rule-exclusions-before.conf"),
        ],
        // Posts, because a forum can let guests write.
        without: &[9_512_140],
        is_private: false,
    },
    Profile {
        name: "dokuwiki",
        files: &[
            include_str!("../profiles/dokuwiki/defaults.conf"),
            include_str!("../profiles/dokuwiki/dokuwiki-rule-exclusions-config.conf"),
            include_str!("../profiles/dokuwiki/dokuwiki-rule-exclusions-before.conf"),
        ],
        // The text of a page. The rule asks for the cookie of a login, but only for its name, which anybody can send.
        without: &[9_509_100],
        is_private: false,
    },
];

/// The names that a configuration may use.
pub fn names() -> impl Iterator<Item = &'static str> + Clone {
    today::ALL.iter().map(|application| application.name).chain(ALL.iter().map(|profile| profile.name))
}

/// The rules of this profile. They have to stand before those that they are about: the engine, or the OWASP rules.
pub fn rules(name: &str, is_engine: bool) -> String {
    let Some(profile) = ALL.iter().find(|profile| profile.name == name) else { return today::rules(name) };
    let without = profile.without.iter().map(|number| format!("SecRuleRemoveById {number}\n"));
    if !is_engine {
        return profile.files.iter().map(|file| format!("{file}\n")).chain(without).collect();
    }
    let files = profile.files.iter().map(|file| for_engine(file, profile.is_private) + "\n");
    files.chain(without).chain((name == "wordpress").then(|| WIDGETS.to_owned())).collect()
}

/// The page for widgets of WordPress saves several of them at once, each with HTML of one's own. The published exceptions switch single rules off for
/// everything at this address, which strangers can use as well.
const WIDGETS: &str = r#"SecRule REQUEST_FILENAME|ARGS_GET:rest_route "@rx (?:/wp-json|^)/batch/v\d+$" \
    "id:201200,phase:1,t:none,pass,nolog,ctl:ruleRemoveTargetByTag=attack-(?:xss|sqli|rce|injection);ARGS:/^json\.requests\.array_\d+\.body\.(?:content|title|excerpt|instance\.raw\.\w+)$/"
"#;

/// The kinds of attacks that the engine finds in a text, as the end of `attack-`.
const KINDS: &str = "(?:rce|sqli|xss|injection|lfi|rfi|ssrf|ssti|generic)";
/// So many single rules about one kind of attack are switched off for a field that holds such texts by its nature.
const SEVERAL: usize = 3;

/// The published exceptions, in the words of the engine. It has other numbers, and one rule for each kind of attack: a field that is free of all OWASP
/// rules is free of all kinds, and one that is free of several rules about SQL holds SQL. An exception from one or two rules stood for a mistake of
/// these rules.
fn for_engine(file: &str, is_private: bool) -> String {
    const EACH: &str = "ctl:ruleRemoveTargetById=";
    let mut text = String::with_capacity(file.len());
    let mut counts = HashMap::new();
    for line in file.split_inclusive('\n') {
        if line.contains("\"id:") || line.trim_start().starts_with("SecAction") {
            counts.clear();
        }
        let exception = line.split_once(EACH).and_then(|(before, rest)| Some((before, rest.split_once(';')?)));
        let kind = exception.and_then(|(_, (rule, _))| match rule.get(..3)? {
            "930" => Some("lfi"),
            "931" => Some("(?:rfi|ssrf)"),
            "932" => Some("rce"),
            "933" => Some("injection-php"),
            "934" => Some("(?:injection-generic|ssti|ssrf)"),
            "941" => Some("xss"),
            "942" => Some("sqli"),
            "944" => Some("injection-java"),
            _ => None,
        });
        if let (Some((before, (_, field))), Some(kind)) = (exception, kind) {
            let name = field.trim_end_matches(['\n', '\\', ',', '"', ' ']);
            let count = counts.entry((kind, name)).or_insert(0);
            *count += 1;
            if *count == SEVERAL && (is_private || name != "ARGS") {
                text += &format!("{before}ctl:ruleRemoveTargetByTag=attack-{kind};{field}");
                continue;
            }
        }
        text += &line.replace("ctl:ruleRemoveTargetByTag=OWASP_CRS;", &format!("ctl:ruleRemoveTargetByTag=attack-{KINDS};"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::load_text;
    use std::path::Path;

    #[test]
    fn every_profile_can_be_read_beside_all_others() {
        for is_engine in [false, true] {
            let all = names().map(|name| rules(name, is_engine)).fold("SecRuleEngine On\n".to_owned(), |all, one| all + &one);
            let program = load_text(&all, Path::new("")).unwrap_or_else(|errors| panic!("{}", errors[0]));
            assert!(program.notes.is_empty(), "{:?}", program.notes);
            assert!(names().all(|name| rules(name, is_engine).contains("ctl:ruleRemove")));
        }
        // A new version of the files may have given them other numbers.
        for profile in ALL {
            let is_there = |number: &u32| profile.files.iter().any(|file| file.contains(&format!("id:{number},")));
            assert!(profile.without.iter().all(is_there), "{}", profile.name);
        }
    }

    #[test]
    fn exceptions_from_several_rules_are_one_for_the_kind_of_attack() {
        let rule = |fields: &[&str]| {
            let without = fields.iter().map(|field| format!(",\\\n    ctl:{field}")).collect::<String>();
            format!("SecRule REQUEST_FILENAME \"@endsWith /a\" \\\n    \"id:1,\\\n    phase:1,\\\n    pass{without}\"\n")
        };
        let one = "ruleRemoveTargetById=942100;ARGS:q";
        let published = rule(&[
            "ruleRemoveTargetByTag=OWASP_CRS;ARGS:text",
            one,
            "ruleRemoveTargetById=942200;ARGS:q",
            "ruleRemoveTargetById=942300;ARGS:q",
        ]) + &rule(&[one]);
        let own = rule(&[
            &format!("ruleRemoveTargetByTag=attack-{KINDS};ARGS:text"),
            one,
            "ruleRemoveTargetById=942200;ARGS:q",
            "ruleRemoveTargetByTag=attack-sqli;ARGS:q",
        ]);
        assert_eq!(for_engine(&published, false), own.clone() + &rule(&[one]));
        let (published, own) = (published.replace("ARGS:q", "ARGS"), (own + &rule(&[one])).replace("ARGS:q", "ARGS"));
        assert_eq!(for_engine(&published, true), own);
        assert_eq!(for_engine(&published, false), own.replace("ruleRemoveTargetByTag=attack-sqli;", "ruleRemoveTargetById=942300;"));
    }
}
