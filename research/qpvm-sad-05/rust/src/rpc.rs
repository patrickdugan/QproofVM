//! Minimal zero-dependency HTTP/1.1 JSON-RPC 1.0 client and RAII `bitcoind -regtest` harness
//! for driving real Bitcoin Core regtest blocks, OP_RETURN broadcasts, and `invalidateblock` reorgs.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tradelayer_core::zk_slot01::{parse_json, JsonValue};

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub fn pick_free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral localhost port");
    listener.local_addr().expect("local addr").port()
}

pub fn locate_bitcoind_bin() -> PathBuf {
    if let Some(p) = std::env::var_os("BITCOIND_BIN").filter(|v| !v.is_empty()) {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    for cand in ["/usr/bin/bitcoind", "/usr/local/bin/bitcoind", "bitcoind"] {
        if let Ok(out) = Command::new(cand).arg("-version").output() {
            if out.status.success() {
                return PathBuf::from(cand);
            }
        }
    }
    panic!("bitcoind not found (install Bitcoin Core or set BITCOIND_BIN)");
}

#[derive(Clone, Debug)]
pub struct RegtestRpcClient {
    pub port: u16,
    pub user: String,
    pub password: String,
}

impl RegtestRpcClient {
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub fn call(
        &self,
        wallet: Option<&str>,
        method: &str,
        params_json: &str,
    ) -> Result<JsonValue, String> {
        let path = match wallet {
            Some(w) if !w.is_empty() => format!("/wallet/{w}"),
            _ => "/".to_owned(),
        };
        let body = format!(
            "{{\"jsonrpc\":\"1.0\",\"id\":\"sad05\",\"method\":\"{method}\",\"params\":{params_json}}}"
        );
        let auth = base64_encode(format!("{}:{}", self.user, self.password).as_bytes());
        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Authorization: Basic {auth}\r\n\
             Content-Type: text/plain\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            self.port,
            body.len()
        );

        let mut stream = TcpStream::connect(("127.0.0.1", self.port))
            .map_err(|e| format!("rpc connect {method}: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("rpc write {method}: {e}"))?;

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| format!("rpc read {method}: {e}"))?;
        let resp_str = String::from_utf8_lossy(&resp);
        let Some((headers, payload)) = resp_str.split_once("\r\n\r\n") else {
            return Err(format!("malformed HTTP response for {method}"));
        };
        let status_line = headers.lines().next().unwrap_or("");
        let parsed = parse_json(payload.trim())
            .map_err(|e| format!("parse RPC JSON ({status_line}) for {method}: {e} body={payload}"))?;
        if let Some(err) = parsed.field("error") {
            if !matches!(err, JsonValue::Null) {
                return Err(format!("RPC {method} error: {}", err.to_json_string()));
            }
        }
        parsed
            .field("result")
            .cloned()
            .ok_or_else(|| format!("missing result in RPC {method}"))
    }

    pub fn getblockcount(&self) -> Result<u64, String> {
        self.call(None, "getblockcount", "[]")?
            .as_u64()
            .ok_or_else(|| "getblockcount non-u64".into())
    }

    pub fn getblockhash(&self, height: u64) -> Result<String, String> {
        self.call(None, "getblockhash", &format!("[{height}]"))?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "getblockhash non-string".into())
    }

    pub fn invalidateblock(&self, block_hash: &str) -> Result<(), String> {
        let _ = self.call(None, "invalidateblock", &format!("[\"{block_hash}\"]"))?;
        Ok(())
    }

    pub fn createwallet(&self, name: &str) -> Result<(), String> {
        let _ = self.call(None, "createwallet", &format!("[\"{name}\"]"))?;
        Ok(())
    }

    pub fn getnewaddress(&self, wallet: &str, label: &str) -> Result<String, String> {
        self.call(
            Some(wallet),
            "getnewaddress",
            &format!("[\"{label}\",\"bech32\"]"),
        )?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "getnewaddress non-string".into())
    }

    pub fn generatetoaddress(&self, wallet: &str, nblocks: u64, addr: &str) -> Result<Vec<String>, String> {
        let arr = self
            .call(
                Some(wallet),
                "generatetoaddress",
                &format!("[{nblocks},\"{addr}\"]"),
            )?
            .as_array()
            .ok_or("generatetoaddress non-array")?
            .to_vec();
        let mut hashes = Vec::with_capacity(arr.len());
        for v in arr {
            hashes.push(v.as_str().ok_or("hash non-string")?.to_owned());
        }
        Ok(hashes)
    }

    pub fn sendtoaddress(&self, wallet: &str, addr: &str, amount_btc: &str) -> Result<String, String> {
        self.call(
            Some(wallet),
            "sendtoaddress",
            &format!("[\"{addr}\",{amount_btc}]"),
        )?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "sendtoaddress non-string".into())
    }

    /// Broadcast a real regtest P2WPKH transaction carrying `payload_hex` in output 0 `OP_RETURN`
    /// and change back to `sender_addr` (matching `demo_whir_regtest.sh` & `tradelayer-slot01`).
    pub fn broadcast_opreturn_from(
        &self,
        wallet: &str,
        sender_addr: &str,
        payload_hex: &str,
    ) -> Result<String, String> {
        let utxos = self
            .call(
                Some(wallet),
                "listunspent",
                &format!("[1,9999999,[\"{sender_addr}\"]]"),
            )?
            .as_array()
            .ok_or("listunspent non-array")?
            .to_vec();

        // Pick largest spendable UTXO >= 0.0005 BTC (50,000 sats).
        let mut best: Option<(String, u64, u64)> = None;
        for u in utxos {
            let spendable = u
                .field("spendable")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            if !spendable {
                continue;
            }
            let txid = u.field("txid").and_then(JsonValue::as_str).ok_or("txid")?.to_owned();
            let vout = u.field("vout").and_then(JsonValue::as_u64).ok_or("vout")?;
            let amt_sats = match u.field("amount") {
                Some(JsonValue::Number(s)) => btc_str_to_sats(s)?,
                _ => return Err("utxo amount not numeric".into()),
            };
            if amt_sats >= 50_000 && best.as_ref().is_none_or(|b| amt_sats > b.2) {
                best = Some((txid, vout, amt_sats));
            }
        }
        let (in_txid, in_vout, in_sats) =
            best.ok_or_else(|| format!("no confirmed spendable UTXO >= 50,000 sats for {sender_addr}"))?;
        let fee_sats = 10_000u64;
        let change_sats = in_sats - fee_sats;
        let change_btc = sats_to_btc_str(change_sats);

        let params = format!(
            "[[{{\"txid\":\"{in_txid}\",\"vout\":{in_vout}}}],[{{\"data\":\"{payload_hex}\"}},{{\"{sender_addr}\":{change_btc}}}]]"
        );
        let raw_hex = self
            .call(Some(wallet), "createrawtransaction", &params)?
            .as_str()
            .ok_or("createrawtransaction non-string")?
            .to_owned();
        let signed = self.call(
            Some(wallet),
            "signrawtransactionwithwallet",
            &format!("[\"{raw_hex}\"]"),
        )?;
        if signed.field("complete").and_then(JsonValue::as_bool) != Some(true) {
            return Err(format!("incomplete wallet signature: {}", signed.to_json_string()));
        }
        let signed_hex = signed
            .field("hex")
            .and_then(JsonValue::as_str)
            .ok_or("signed hex missing")?;
        self.call(Some(wallet), "sendrawtransaction", &format!("[\"{signed_hex}\"]"))?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "sendrawtransaction non-string".into())
    }
}

fn btc_str_to_sats(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let (whole, frac) = t.split_once('.').unwrap_or((t, ""));
    let w: u64 = whole.parse().map_err(|_| format!("bad btc whole '{s}'"))?;
    let mut f_pad = frac.to_owned();
    while f_pad.len() < 8 {
        f_pad.push('0');
    }
    let f: u64 = f_pad[..8]
        .parse()
        .map_err(|_| format!("bad btc frac '{s}'"))?;
    w.checked_mul(100_000_000)
        .and_then(|v| v.checked_add(f))
        .ok_or_else(|| "btc overflow".into())
}

fn sats_to_btc_str(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

/// RAII isolated `bitcoind -regtest` instance with automatic clean shutdown & datadir cleanup.
pub struct RegtestBitcoind {
    pub rpc: RegtestRpcClient,
    pub version_line: String,
    datadir: PathBuf,
    child: Child,
}

impl RegtestBitcoind {
    pub fn start(base_dir: &Path) -> Result<Self, String> {
        let bin = locate_bitcoind_bin();
        let ver_out = Command::new(&bin)
            .arg("-version")
            .output()
            .map_err(|e| format!("bitcoind -version: {e}"))?;
        let version_line = String::from_utf8_lossy(&ver_out.stdout)
            .lines()
            .next()
            .unwrap_or("Bitcoin Core")
            .trim()
            .to_owned();

        let port = pick_free_tcp_port();
        let datadir = base_dir.join("btc_regtest_datadir");
        let _ = fs::remove_dir_all(&datadir);
        fs::create_dir_all(&datadir).map_err(|e| format!("mkdir datadir: {e}"))?;

        let user = "tlsad05".to_owned();
        let password = "tlsad05-regtest-pass".to_owned();
        let log_file = fs::File::create(datadir.join("bitcoind.log"))
            .map_err(|e| format!("create bitcoind.log: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("clone log file: {e}"))?;

        let child = Command::new(&bin)
            .args([
                "-regtest",
                "-nosettings",
                &format!("-datadir={}", datadir.display()),
                &format!("-rpcport={port}"),
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                &format!("-rpcuser={user}"),
                &format!("-rpcpassword={password}"),
                "-fallbackfee=0.0001",
                "-datacarriersize=256",
                "-txindex=1",
                "-server=1",
                "-listen=0",
                "-daemon=0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("spawn bitcoind: {e}"))?;

        let rpc = RegtestRpcClient {
            port,
            user,
            password,
        };
        let mut guard = Self {
            rpc,
            version_line,
            datadir,
            child,
        };

        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(st)) = guard.child.try_wait() {
                let log = fs::read_to_string(guard.datadir.join("bitcoind.log")).unwrap_or_default();
                return Err(format!("bitcoind exited early ({st}): {log}"));
            }
            if guard.rpc.getblockcount().is_ok() {
                return Ok(guard);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("timed out waiting for bitcoind regtest RPC".into())
    }
}

impl Drop for RegtestBitcoind {
    fn drop(&mut self) {
        let _ = self.rpc.call(None, "stop", "[]");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.datadir);
    }
}
