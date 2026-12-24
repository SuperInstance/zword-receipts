#![allow(dead_code)]
//! A tiny MCP client, so the tests drive the server the way a client does.
//!
//! The server is a child process: the client is a second process, and the
//! only thing between them is the protocol.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Client {
    /// Start the server and wait for it to be ready.
    pub fn start(args: &[String]) -> Client {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zword-receipts-mcp"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the server starts");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Client {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    /// Send a request and wait for its answer.
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.send(&message.to_string());
        let reply = self.read();
        assert_eq!(
            reply.get("id").and_then(|v| v.as_u64()),
            Some(id),
            "the answer carries the id of the request: {reply}"
        );
        reply
    }

    /// Send a raw line and read the one answer that comes back.
    pub fn raw(&mut self, line: &str) -> Value {
        self.send(line);
        self.read()
    }

    /// Call a tool. The answer is the payload, and whether the call failed.
    pub fn call(&mut self, name: &str, args: Value) -> (bool, Value) {
        let reply = self.request("tools/call", json!({"name": name, "arguments": args}));
        let result = reply.get("result").expect("a result");
        let is_error = result
            .get("isError")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let text = result
            .get("content")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("text"))
            .and_then(|t| t.as_str())
            .expect("a text payload");
        let payload: Value = serde_json::from_str(text).expect("the payload is json");
        (is_error, payload)
    }

    /// Send a notification: no id, so no answer ever comes.
    pub fn send_notification(&mut self) {
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string());
    }

    fn send(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").expect("the server is listening");
        self.stdin.flush().expect("the line is sent");
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        let read = self
            .stdout
            .read_line(&mut line)
            .expect("the server answers");
        assert!(read > 0, "the server answered");
        serde_json::from_str(line.trim()).expect("the answer is json")
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
