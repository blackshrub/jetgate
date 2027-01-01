use std::process::Command;

#[test]
fn a_comparison_needs_pages_workers_and_protocols() {
    for (args, subject) in [
        (&["--at-once", "0"][..], "--at-once"),
        (&["--protocols", ""], "--protocols"),
        (&["--protocols", "4"], "--protocols"),
        (&["--round", "1"], "--round"),
        (&[][..], "no pages"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_compare"))
            .args(["127.0.0.1:0", "127.0.0.1:0", "/dev/null", "--roots", "/dev/null"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.lines().next().unwrap().contains(subject), "{error}");
        assert!(output.stdout.is_empty());
    }
}
