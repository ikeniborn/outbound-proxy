#![cfg(target_os = "linux")]

use std::{fs, os::unix::fs::MetadataExt, process::Command};

#[test]
fn host_update_selects_one_source_and_preserves_the_last_verified_file() {
    // Exercise the real staging and publication steps without host files, Docker or a network.
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let live = dir.join("GeoLite2-Country.mmdb");
    let script = include_str!("../../../scripts/update-geoip.sh")
        .replace("dir=/var/lib/outbound-proxy-geoip", "dir=.")
        .replace(
            "config=/etc/outbound-proxy/GeoIP.conf",
            "config=./GeoIP.conf",
        );
    assert!(script.contains("\ndir=.\n") && script.contains("\nconfig=./GeoIP.conf\n"));
    let mocks = r#"
chgrp() { test "$1" = 10001; }
curl() {
    while [ "$1" != --output ]; do shift; done
    case "$3" in
        */checksum/server-country-ipv4.mmdb.sha256)
            printf sapics | sha256sum | sed 's/  -$/  server-country-ipv4.mmdb/' > "$2"
            ;;
        */latest/server-country-ipv4.mmdb)
            printf '%s' "$payload" > "$2"
            ;;
        *) exit 1 ;;
    esac
}
geoipupdate() {
    test "$1 $2 $3" = "-f ./GeoIP.conf -d"
    printf maxmind > "$4/GeoLite2-Country.mmdb"
}
docker() {
    test "$6" = check-geoip
    test "$7" = "$expected_source"
    sha256sum .candidate.mmdb | cut -d' ' -f1
}
"#;
    let run = |source: &str, payload: &str, success: bool, expected: &str| {
        let out = Command::new("sh")
            .current_dir(dir)
            .args(["-c", &format!("{mocks}\n{script}"), "update", "test-proxy"])
            .env("GEOIP_SOURCE", source)
            .env("payload", payload)
            .env(
                "expected_source",
                if source.is_empty() { expected } else { source },
            )
            .output()
            .unwrap();
        assert_eq!(out.status.success(), success, "{out:?}");
        let status: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("update.json")).unwrap()).unwrap();
        assert_eq!(status["ok"], success);
        assert_eq!(fs::read_to_string(&live).unwrap(), expected);
        assert!(!dir.join(".candidate.mmdb").exists());
    };
    fs::write(dir.join("GeoIP.conf"), "# AccountID template\n").unwrap();
    run("", "sapics", true, "sapics");
    let inode = live.metadata().unwrap().ino();
    run("sapics", "sapics", true, "sapics");
    assert_eq!(live.metadata().unwrap().ino(), inode);
    fs::write(dir.join("GeoIP.conf"), "AccountID 123\n").unwrap();
    run("", "", true, "maxmind");
    run("sapics", "bad checksum", false, "maxmind");
    run("unknown", "", false, "maxmind");
    run("sapics", "sapics", true, "sapics");
    run("maxmind", "", true, "maxmind");
}
