//! Test-only executable copied to the Docker and installer paths by bootstrap.rs.
use std::{env, fs, io::Write, path::Path};

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    if env::current_exe().unwrap().file_stem().unwrap() != "docker" {
        assert!(!Path::new("container").exists());
        let mut marker = fs::File::create("ran").unwrap();
        for name in ["OP_SELECTED_IMAGE", "OP_UTILITY_IMAGE", "DOCKER_HOST"] {
            writeln!(marker, "{}", env::var(name).unwrap_or_default()).unwrap();
        }
        writeln!(marker, "{}", args.join("\n")).unwrap();
        if env::var_os("BLOCK_RECEIPT").is_some() {
            let receipt = env::current_exe().unwrap().with_file_name("utility-image");
            fs::rename(&receipt, receipt.with_extension("saved")).unwrap();
            fs::create_dir(receipt).unwrap();
        }
        if let Ok(code) = env::var("MARKER_EXIT") {
            std::process::exit(code.parse().unwrap());
        }
        return;
    }
    let endpoint = env::var("ENDPOINT").unwrap();
    let fault = env::var("FIXTURE_ERROR").unwrap_or_default();
    let id = env::var("FIXTURE_ID").unwrap();
    let repository = "ghcr.io/ikeniborn/outbound-proxy";
    let mut trace = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open("trace")
        .unwrap();
    writeln!(trace, "{}", args.join(" ")).unwrap();
    if args[0] != "context" {
        assert_eq!(env::var("DOCKER_HOST").unwrap(), endpoint);
        assert!(env::var("DOCKER_CONTEXT").unwrap_or_default().is_empty());
    }
    match args[0].as_str() {
        "image" if env::var("REMOVED_IMAGE").ok().as_ref() == args.last() => std::process::exit(1),
        "image" if env::var("OTHER_ID").ok().as_ref() == args.last() => {
            let other = args.last().unwrap();
            if endpoint.starts_with("npipe:") {
                println!(r#"[{{"Id":"{other}"}}]"#)
            } else {
                println!("{other} ")
            }
        }
        "context" if args[1] == "show" => println!("default"),
        "context" if args[1] == "inspect" => println!("{endpoint}"),
        "info" if fault == "windows" => println!("windows"),
        "info" => println!("linux"),
        "pull" if fault == "pull" => std::process::exit(1),
        "pull" if fault == "ambiguous" => println!("Digest: {id}\nDigest: {id}"),
        "pull" => println!("Digest: {id}"),
        "image" if args.last().unwrap().ends_with(":test") => println!("sha256:{}", "b".repeat(64)),
        "image" if endpoint.starts_with("npipe:") => {
            println!(r#"[{{"Id":"{id}","RepoDigests":["{repository}@{id}"]}}]"#)
        }
        "image" if args.iter().any(|arg| arg.contains("RepoDigests")) => {
            println!("{repository}@{id}")
        }
        "image" if env::var_os("MALFORMED_ID").is_some() => println!("malformed {id}"),
        "image" => println!("{id} "),
        "create" => {
            let pos = args.iter().position(|v| v == "--cidfile").unwrap();
            fs::write(&args[pos + 1], "0".repeat(64)).unwrap();
            let token = args
                .iter()
                .find_map(|s| s.strip_prefix("io.github.ikeniborn.outbound-proxy.bootstrap="))
                .unwrap_or("");
            fs::write("container", format!("{} {}", args.last().unwrap(), token)).unwrap();
            println!("{}", "0".repeat(64));
        }
        "cp" => {
            fs::write("copied", "").unwrap();
            let Ok(bytes) = fs::read("payload.tar") else {
                std::process::exit(1);
            };
            std::io::stdout().write_all(&bytes).unwrap();
        }
        "container" if args[1] == "ls" => {
            if Path::new("container").exists() {
                println!("{}", "0".repeat(64));
            }
        }
        "container" if args[1] == "inspect" => {
            let cid = "0".repeat(64);
            assert_eq!(args.last().unwrap(), &cid);
            let record = fs::read_to_string("container").unwrap();
            let (image, token) = record.split_once(' ').unwrap();
            let image = env::var("CLEANUP_IMAGE").unwrap_or_else(|_| image.to_string());
            let status = env::var("CLEANUP_STATUS").unwrap_or_else(|_| "created".into());
            let token = if env::var_os("WRONG_OWNER").is_some() {
                "foreign"
            } else {
                token
            };
            if endpoint.starts_with("npipe:") {
                println!(
                    r#"[{{"Id":"{cid}","Config":{{"Image":"{image}","Labels":{{"io.github.ikeniborn.outbound-proxy.bootstrap":"{token}"}}}},"State":{{"Status":"{status}"}}}}]"#
                );
            } else {
                println!("{cid} {status} {image} {token}");
            }
        }
        "rm" => {
            if env::var_os("FAIL_RM").is_some() {
                std::process::exit(1);
            }
            fs::remove_file("container").unwrap()
        }
        _ => panic!("Unexpected Docker operation"),
    }
}
