use inventory::{network_name, serve};
use serde_json::{json, Value};
use std::{fs::Permissions, os::unix::fs::PermissionsExt, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::{timeout, Instant},
};

const NETWORK: &str = "op-iv-clients";

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[test]
fn rejects_other_paths_and_non_ascii_names() {
    for name in [
        "",
        "-leading",
        ".hidden",
        "../other",
        "x/y",
        "x?full",
        "x\r\n",
        "élan",
        &"x".repeat(129),
    ] {
        assert_eq!(network_name(name), None);
    }
    for name in [NETWORK, "A.1_test", &"a".repeat(128)] {
        assert_eq!(network_name(name), Some(name));
    }
}

fn network() -> Value {
    json!({
        "Name": NETWORK, "Internal":true, "Driver":"bridge",
        "IPAM":{"Config":[{"Subnet":"192.168.170.0/28","Gateway":"192.168.170.1"}]},
        "Containers":{
            "private-id":{"Name":"worker","IPv4Address":"192.168.170.4/28","EndpointID":"private-id"},
            "other-id":{"Name":"api","IPv4Address":"192.168.170.3/28"}
        },
        "Labels":{"label":"private-value"}
    })
}

async fn read(channel: &mut BufReader<UnixStream>) -> Value {
    let mut line = String::new();
    let size = timeout(Duration::from_secs(3), channel.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!((1..=65536).contains(&size));
    serde_json::from_str(&line).unwrap()
}

async fn request(daemon: &UnixListener) -> UnixStream {
    let (stream, _) = timeout(Duration::from_secs(1), daemon.accept())
        .await
        .unwrap()
        .unwrap();
    let mut stream = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
    }
    assert_eq!(
        head.lines().next(),
        Some("GET /networks/op-iv-clients HTTP/1.1")
    );
    stream.into_inner()
}

#[tokio::test]
async fn channel_cannot_select_another_network_and_only_exports_sorted_members() {
    let dir = private_dir();
    let path = dir.path().join("daemon.sock");
    let daemon = UnixListener::bind(&path).unwrap();
    let (local, remote) = UnixStream::pair().unwrap();
    let worker = tokio::spawn(async move { serve(remote, NETWORK, &path).await });
    let mut channel = BufReader::new(local);
    channel
        .write_all(b"inventory other-network\n")
        .await
        .unwrap();
    assert_eq!(
        read(&mut channel).await,
        json!({"status":"unavailable","name":NETWORK})
    );
    assert!(timeout(Duration::from_millis(25), daemon.accept())
        .await
        .is_err());
    channel.write_all(b"inventory\n").await.unwrap();
    let mut socket = request(&daemon).await;
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    for chunk in network().to_string().as_bytes().chunks(35) {
        socket
            .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
            .await
            .unwrap();
        socket.write_all(chunk).await.unwrap();
        socket.write_all(b"\r\n").await.unwrap();
    }
    socket.write_all(b"0\r\n\r\n").await.unwrap();
    assert_eq!(
        read(&mut channel).await,
        json!({
            "name":NETWORK, "status":"present","link":"Unknown", "interface":NETWORK,
            "subnet":"192.168.170.0/28","gateway":"192.168.170.1",
            "members":[{"name":"api","ip":"192.168.170.3"},{"name":"worker","ip":"192.168.170.4"}]
        })
    );
    drop(channel);
    timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

async fn result(status: u16, body: &str) -> Value {
    let dir = private_dir();
    let path = dir.path().join("daemon.sock");
    let daemon = UnixListener::bind(&path).unwrap();
    let (mut local, remote) = UnixStream::pair().unwrap();
    let worker = tokio::spawn(async move { serve(remote, NETWORK, &path).await });
    local.write_all(b"inventory\n").await.unwrap();
    let mut socket = request(&daemon).await;
    socket
        .write_all(
            format!(
                "HTTP/1.1 {status} Response\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let _ = socket.write_all(body.as_bytes()).await;
    let value = read(&mut BufReader::new(local)).await;
    worker.await.unwrap().unwrap();
    value
}

#[tokio::test]
async fn reports_missing_empty_conflict_and_unavailable_without_leaks() {
    assert_eq!(
        result(404, "private").await,
        json!({"name":NETWORK,"status":"missing"})
    );
    let unavailable = json!({"name":NETWORK,"status":"unavailable"});
    assert_eq!(result(500, "private").await, unavailable);
    assert_eq!(result(200, "{").await, unavailable);
    let foreign = json!({"Name":NETWORK,"Driver":"overlay","Internal":true});
    assert_eq!(
        result(200, &foreign.to_string()).await,
        json!({"name":NETWORK,"status":"conflict"})
    );
    let mut incomplete = network();
    incomplete.as_object_mut().unwrap().remove("Containers");
    assert_eq!(result(200, &incomplete.to_string()).await, unavailable);
    for (field, invalid) in [
        ("Name", json!("other")),
        ("Internal", json!(false)),
        ("Driver", json!("overlay")),
    ] {
        let mut net = network();
        net[field] = invalid;
        assert_eq!(
            result(200, &net.to_string()).await,
            json!({"name":NETWORK,"status":"conflict"})
        );
    }
    let mut net = network();
    net["Containers"] = Value::Null;
    assert_eq!(result(200, &net.to_string()).await["members"], json!([]));
    net["IPAM"]["Config"][0]["Subnet"] = json!("invalid");
    assert_eq!(result(200, &net.to_string()).await, unavailable);
}

#[tokio::test]
async fn caps_decoded_daemon_body_and_ipc_output() {
    let mut body = network().to_string();
    body.push_str(&" ".repeat(1024 * 1024 - body.len()));
    assert_eq!(result(200, &body).await["status"], "present");
    body.push(' ');
    assert_eq!(result(200, &body).await["status"], "unavailable");
    let mut net = network();
    net["Containers"]["private-id"]["Name"] = json!("a".repeat(65536));
    assert_eq!(result(200, &net.to_string()).await["status"], "unavailable");
}

#[tokio::test]
async fn one_two_second_deadline_covers_headers_and_body() {
    let dir = private_dir();
    let path = dir.path().join("daemon.sock");
    let daemon = UnixListener::bind(&path).unwrap();
    let (mut local, remote) = UnixStream::pair().unwrap();
    let worker = tokio::spawn(async move { serve(remote, NETWORK, &path).await });
    let start = Instant::now();
    local.write_all(b"inventory\n").await.unwrap();
    let mut socket = request(&daemon).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{")
        .await
        .unwrap();
    assert_eq!(
        read(&mut BufReader::new(local)).await["status"],
        "unavailable"
    );
    assert!((1.9..2.7).contains(&start.elapsed().as_secs_f64()));
    worker.await.unwrap().unwrap();
}
