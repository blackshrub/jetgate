//! Names and passwords, over any version of HTTP.
use super::{
    bearer::{Ask, base64url},
    origin::Origin,
};

/// alice has the password "secret", and one check of it takes a while. bob has "bobs". Nobody can check the one of carol.
pub const USERS: &str =
    "# staff\nalice:$2y$10$abcdefghijklmnopqrstuuqflPDzB6gcMhKa1rZqKiun2YGL5sa2u\nbob:{PLAIN}bobs\ncarol:rl0uE5lhgmpEQ\n";
/// The same password for alice, with a check that takes four times as long.
pub const SLOW: &str = "alice:$2y$12$abcdefghijklmnopqrstuuT1Iwu6o8Wx7BoOyIMHfgVJq6JO/IJhW\n";

/// The header for `name:password`.
pub fn basic(who: &str) -> String {
    format!("Basic {}", base64url(who.as_bytes()).replace('-', "+").replace('_', "/"))
}

/// The lines of a site whose application is only for those with a password.
pub fn lines(app: &str) -> String {
    format!(
        "rules off\nlogin ./users \"Staff only\"\napp {app}\napp-header X-User {{user}}
        /some/* login ./users \"Some\" for bob\n/open/* login off\n\
        /members {{ if {{method}} is GET {{ respond 204 }} }}\n"
    )
}

/// Checks who comes in, over any version of HTTP.
pub fn check_logins(house: &Origin, ask: &mut Ask) {
    let want = |title: &str| (401, format!("Basic realm=\"{title}\", charset=\"UTF-8\""));
    let (fine, alice, bob) = ((200, String::new()), basic("alice:secret"), basic("bob:bobs"));
    assert_eq!(ask("/a", &[]), want("Staff only"));
    assert_eq!(ask("/members", &[]), want("Staff only"));
    assert_eq!(ask("/members", &[("authorization", &bob)]), (204, String::new()));
    assert_eq!(ask("/a", &[("authorization", &alice), ("x-user", "mallory")]), fine);
    let seen = house.asked("/a").remove(0).to_ascii_lowercase();
    assert!(seen.contains("x-user: alice\r\n") && !seen.contains("mallory"), "{seen}");
    assert!(seen.contains(&format!("authorization: {}\r\n", alice.to_ascii_lowercase())), "{seen}");
    for wrong in ["alice:Secret", "alice:", "mallory:secret", "bob:secret", "carol:secret"] {
        assert_eq!(ask("/a", &[("authorization", &basic(wrong))]), want("Staff only"), "{wrong}");
    }
    assert_eq!(ask("/a", &[("authorization", "Bearer YWxpY2U6c2VjcmV0")]), want("Staff only"));
    assert_eq!(ask("/a", &[("authorization", &alice), ("authorization", &bob)]).0, 400);
    assert_eq!(ask("/some/a", &[("authorization", &alice)]), want("Some"), "her name is not in the list");
    assert_eq!(ask("/some/a", &[("authorization", &bob)]), fine);
    assert_eq!(ask("/open/a", &[]), fine);
}
