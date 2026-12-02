//! Drives `rte mcp` over stdio exactly like an MCP client (Claude Code, opencode, ...) does.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

struct Server {
    child: std::process::Child,
    out: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl Server {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rte"))
            .arg("mcp")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn rte mcp");
        let out = BufReader::new(child.stdout.take().unwrap());
        Server {
            child,
            out,
            next_id: 1,
        }
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).expect("response is JSON");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], id);
        resp
    }

    fn call(&mut self, tool: &str, args: Value) -> (String, bool) {
        let r = self.request("tools/call", json!({"name": tool, "arguments": args}));
        let res = &r["result"];
        let text = res["content"][0]["text"].as_str().unwrap().to_string();
        (text, res["isError"].as_bool().unwrap())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn handshake_and_tools() {
    let mut s = Server::start();
    let init = s.request(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "ratatui-everything");
    // Notifications get no response; the next request must still line up.
    s.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    assert_eq!(s.request("ping", json!({}))["result"], json!({}));

    let list = s.request("tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["detect", "inspect", "render", "hexdump", "strings", "query"]
    );
    for t in list["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["inputSchema"]["type"], "object");
        assert!(t["description"].as_str().unwrap().len() > 20);
    }

    // Unknown protocol versions fall back to the newest supported one.
    let old = s.request("initialize", json!({"protocolVersion": "1999-01-01"}));
    assert_eq!(old["result"]["protocolVersion"], "2025-06-18");
    let missing = s.request("nope/nope", json!({}));
    assert_eq!(missing["error"]["code"], -32601);
}

#[test]
fn tools_answer_like_the_tui() {
    let mut s = Server::start();
    s.request("initialize", json!({"protocolVersion": "2025-06-18"}));

    let (detect, err) = s.call("detect", json!({"path": "examples/data.json"}));
    assert!(!err);
    assert!(detect.contains("json"), "{detect}");

    let (inspect, err) = s.call("inspect", json!({"path": "examples/sample.exe"}));
    assert!(!err);
    let v: Value = serde_json::from_str(&inspect).unwrap();
    assert_eq!(v["format"], "PE");
    let findings = v["findings"].to_string();
    assert!(findings.contains("injection"), "{findings}");

    let (strings, err) = s.call(
        "strings",
        json!({"path": "examples/sample.exe", "tagged_only": true}),
    );
    assert!(!err);
    assert!(
        strings.contains("http://203.0.113.7/payload.bin"),
        "{strings}"
    );

    let (screen, err) = s.call(
        "render",
        json!({"path": "examples/app.log", "width": 100, "height": 20}),
    );
    assert!(!err);
    assert_eq!(screen.lines().count(), 20);
    assert!(screen.contains("ERROR"), "{screen}");

    let (hex, err) = s.call(
        "hexdump",
        json!({"path": "examples/sample.exe", "length": 16}),
    );
    assert!(!err);
    assert!(hex.starts_with("00000000  4d 5a"), "{hex}");

    let (q, err) = s.call(
        "query",
        json!({"path": "examples/data.json", "pointer": "/service"}),
    );
    assert!(!err);
    assert_eq!(q.trim(), "\"orbital-api\"");

    // Old prefixed names keep working.
    let (_, err) = s.call("rte_detect", json!({"path": "examples"}));
    assert!(!err);

    // Errors are tool results, not protocol errors, and the server survives them.
    let (msg, err) = s.call("inspect", json!({"path": "examples/does-not-exist"}));
    assert!(err);
    assert!(msg.starts_with("error:"), "{msg}");
    let (_, err) = s.call(
        "query",
        json!({"path": "examples/sample.exe", "pointer": "/x"}),
    );
    assert!(err);
    assert_eq!(s.request("ping", json!({}))["result"], json!({}));
}
