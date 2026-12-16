// Isolate child processes from concurrent journal tests. A child can inherit a lock until exec.
#[cfg(unix)]
use installer::Runner;

#[cfg(unix)]
#[test]
fn archive_transport_rejects_warnings_large_streams_and_nonzero_exits() {
    use installer::System;
    for script in [
        "printf data; printf 'unarchived hard link' >&2",
        "printf data; exit 1",
        "printf 'more than four bytes'",
        "printf '%0100000d' 1 >&2",
    ] {
        let mut out = Vec::new();
        assert!(System
            .capture(&["/bin/sh", "-c", script], &[], &mut out, 4)
            .is_err());
    }
    let mut out = Vec::new();
    System
        .capture(&["/bin/sh", "-c", "printf data"], &[], &mut out, 4)
        .unwrap();
    assert_eq!(out, b"data");
}

#[cfg(unix)]
#[test]
fn gateway_archive_warnings_are_never_included_in_the_error() {
    use installer::System;
    let error = System
        .capture(
            &[
                "/bin/sh",
                "-c",
                "printf archive; printf sensitive-warning >&2",
            ],
            &[],
            &mut Vec::new(),
            1024,
        )
        .unwrap_err();
    assert!(!error.0.contains("sensitive-warning"));
    assert!(!error.0.contains("Catalog"));
}
