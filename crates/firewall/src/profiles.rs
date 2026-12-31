//! Exceptions for applications that the OWASP rules refuse by mistake: here those that the OWASP project publishes, in `today` our own.

mod today;

/// The exceptions for one application.
struct Profile {
    name: &'static str,
    /// In the order in which they are read.
    files: &'static [&'static str],
    /// Exceptions in them that would also hold for strangers, by their numbers. The files stay as they were published.
    without: &'static [u32],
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
    },
    Profile {
        name: "nextcloud",
        files: &[
            include_str!("../profiles/nextcloud/nextcloud-rule-exclusions-config.conf"),
            include_str!("../profiles/nextcloud/nextcloud-rule-exclusions-before.conf"),
        ],
        // Texts behind a public link, the login with a security key, and the chat, where guests write too.
        without: &[9_508_313, 9_508_314, 9_508_402, 9_508_750],
    },
    Profile {
        name: "drupal",
        files: &[
            include_str!("../profiles/drupal/drupal-rule-exclusions-config.conf"),
            include_str!("../profiles/drupal/drupal-rule-exclusions-before.conf"),
        ],
        // The contact form of a user, which can be open to strangers.
        without: &[9_506_212],
    },
    Profile {
        name: "phpmyadmin",
        files: &[
            include_str!("../profiles/phpmyadmin/phpmyadmin-rule-exclusions-config.conf"),
            include_str!("../profiles/phpmyadmin/phpmyadmin-rule-exclusions-before.conf"),
        ],
        // Strangers only see its login, and nothing of that is exempt as a whole.
        without: &[],
    },
    Profile {
        name: "phpbb",
        files: &[
            include_str!("../profiles/phpbb/phpbb-rule-exclusions-config.conf"),
            include_str!("../profiles/phpbb/phpbb-rule-exclusions-before.conf"),
        ],
        // Posts, because a forum can let guests write.
        without: &[9_512_140],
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
    },
];

/// The names that a configuration may use.
pub fn names() -> impl Iterator<Item = &'static str> + Clone {
    today::ALL.iter().map(|application| application.name).chain(ALL.iter().map(|profile| profile.name))
}

/// The rules of this profile. They have to stand before those of OWASP.
pub fn rules(name: &str) -> String {
    let Some(profile) = ALL.iter().find(|profile| profile.name == name) else { return today::rules(name) };
    let without = profile.without.iter().map(|number| format!("SecRuleRemoveById {number}\n"));
    profile.files.iter().map(|file| format!("{file}\n")).chain(without).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::load_text;
    use std::path::Path;

    #[test]
    fn every_profile_can_be_read_beside_all_others() {
        let text = names().map(rules).fold("SecRuleEngine On\n".to_owned(), |all, one| all + &one);
        let program = load_text(&text, Path::new("")).unwrap_or_else(|errors| panic!("{}", errors[0]));
        assert!(program.notes.is_empty(), "{:?}", program.notes);
        assert!(names().all(|name| rules(name).contains("ctl:ruleRemove")));
        // A new version of the files may have given them other numbers.
        for profile in ALL {
            let is_there = |number: &u32| profile.files.iter().any(|file| file.contains(&format!("id:{number},")));
            assert!(profile.without.iter().all(is_there), "{}", profile.name);
        }
    }
}
