//! A loopback stand-in for the validator: it keeps ContinuID heads, one-time positions and
//! molecules, and answers the operations the client writes with, including faults on demand.
//! It does not verify signatures.

#![allow(dead_code)] // each test binary uses a part of it

use knishio_client::auth::AuthToken;
use knishio_client::wallet::OtsVersion;
use knishio_client::{generate_bundle_hash, generate_secret, KnishIOClient, MetaItem, Wallet};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

pub const DUPLICATE: &str = "Molecule with this hash already exists";

/// What happens to one proposal instead of the ordinary answer
#[derive(Clone, Debug)]
pub enum Fault {
    /// Record it, then close the connection
    CommitAndDrop,
    /// Store it undecided, then close the connection
    PendAndDrop,
    /// Close the connection without recording anything
    Drop,
    /// Neither record it nor answer
    Hang,
    /// Answer with this HTTP status; nothing is recorded
    Http(u16),
    /// Answer 200 with this body; nothing is recorded
    Body(String),
    /// Record it, then answer 200 with half of the reply
    CommitAndTruncate,
    /// Record it, then answer after this time
    CommitAndDelay(Duration),
    /// Refuse it; the head stays
    Reject(&'static str),
    /// Refuse it and move the head to its I atom, as a validator does with an admitted molecule
    RejectAndMove(&'static str),
    /// Answer 307 to this location
    Redirect(String),
}

/// How a ContinuId read is answered
#[derive(Clone, Debug, Default)]
pub enum HeadMode {
    #[default]
    Ledger,
    /// This status and body
    Reply(u16, String),
    /// Close the connection
    Drop,
    /// Never answer
    Hang,
    /// Answer 307 to this location
    Redirect(String),
    /// The ledger's answer after this time
    Delay(Duration),
    /// The ledger's answer once this many readers have it
    Meet(Arc<tokio::sync::Barrier>),
}

#[derive(Clone, Debug)]
pub struct Request {
    pub token: Option<String>,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

impl Request {
    pub fn is(&self, field: &str) -> bool {
        self.body["query"].as_str().unwrap_or("").contains(field)
    }

    pub fn molecule(&self) -> &Value {
        &self.body["variables"]["molecule"]
    }

    pub fn hash(&self) -> &str {
        self.molecule()["molecularHash"].as_str().unwrap_or("")
    }

    pub fn isotope(&self) -> &str {
        self.molecule()["atoms"][0]["isotope"]
            .as_str()
            .unwrap_or("")
    }

    pub fn position(&self) -> &str {
        self.molecule()["atoms"][0]["position"]
            .as_str()
            .unwrap_or("")
    }

    pub fn digest(&self) -> Option<&str> {
        self.body["extensions"]["knishioRecovery"].as_str()
    }
}

#[derive(Clone, Debug)]
struct Stored {
    status: &'static str,
    reason: Option<String>,
    digest: String,
    molecule: Value,
}

#[derive(Default)]
pub struct State {
    /// The USER head of each bundle: position and address
    pub heads: HashMap<String, (String, String)>,
    stored: HashMap<String, Stored>,
    /// Every request, in order of arrival
    pub requests: Vec<Request>,
    pub faults: VecDeque<Fault>,
    pub head_mode: HeadMode,
    /// The lifetime of issued tokens, in seconds from now
    pub token_lifetime: i64,
    tokens: usize,
    /// A validator that knows neither RecoverMolecule nor moleculeStatus
    pub old_validator: bool,
    /// Refuse a write without a token, as a validator does
    pub needs_session: bool,
    /// A token the validator has forgotten: refused with 401 on writes
    pub dead_token: Option<String>,
    /// Answer RecoverMolecule with null, as for an unknown receipt
    pub no_receipts: bool,
    /// An encrypted session: the validator's wallet and the client's transport key
    pub cipher: Option<(Wallet, String)>,
    /// Reply to sealed requests in the clear
    pub cipher_off: bool,
}

#[derive(Clone)]
pub struct Ledger {
    pub url: String,
    state: Arc<Mutex<State>>,
}

enum Answer {
    Json(Value),
    Http(u16, String, Option<String>),
    Truncated(String),
    Close,
}

impl Ledger {
    pub async fn start() -> std::io::Result<Ledger> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let ledger = Ledger {
            url: format!("http://{}/graphql", listener.local_addr()?),
            state: Arc::new(Mutex::new(State {
                token_lifetime: 3600,
                ..State::default()
            })),
        };
        let server = ledger.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let server = server.clone();
                tokio::spawn(async move { server.serve(socket).await });
            }
        });
        Ok(ledger)
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn fault(&self, fault: Fault) {
        self.state().faults.push_back(fault);
    }

    pub fn proposals(&self) -> Vec<Request> {
        self.all("ProposeMolecule")
    }

    pub fn all(&self, field: &str) -> Vec<Request> {
        let state = self.state();
        state
            .requests
            .iter()
            .filter(|r| r.is(field))
            .cloned()
            .collect()
    }

    pub fn status(&self, hash: &str) -> Option<&'static str> {
        self.state().stored.get(hash).map(|stored| stored.status)
    }

    pub fn accepted(&self) -> usize {
        let state = self.state();
        state
            .stored
            .values()
            .filter(|s| s.status == "accepted")
            .count()
    }

    pub fn head(&self, secret: &str) -> Option<String> {
        let state = self.state();
        state
            .heads
            .get(&generate_bundle_hash(secret))
            .map(|(position, _)| position.clone())
    }

    /// Whether two different molecules were ever sent with a signature of one position
    pub fn reused_position(&self) -> Option<String> {
        let mut signed: HashMap<String, String> = HashMap::new();
        for proposal in self.proposals() {
            let hash = proposal.hash().to_string();
            let earlier = signed.insert(proposal.position().to_string(), hash.clone());
            if earlier.is_some_and(|earlier| earlier != hash) {
                return Some(proposal.position().to_string());
            }
        }
        None
    }

    /// Register a USER head for `secret`, as after an earlier session
    pub fn register(&self, secret: &str) -> Result<Wallet, Box<dyn std::error::Error>> {
        let wallet = Wallet::create(Some(secret), None, "USER", None, None, None)?;
        let position = wallet.position.clone().ok_or("position")?;
        let address = wallet.address.clone().ok_or("address")?;
        self.state()
            .heads
            .insert(generate_bundle_hash(secret), (position, address));
        Ok(wallet)
    }

    pub fn client(&self, secret: &str) -> KnishIOClient {
        let mut client = KnishIOClient::new(
            self.url.as_str(),
            Some("cell".to_string()),
            None,
            None,
            None,
            Some(false),
        );
        // Quicker to sign with, and as good for these tests
        client.set_ots_version(OtsVersion::V1);
        client.set_secret(secret);
        client
    }

    async fn serve(&self, mut socket: TcpStream) {
        while let Some(request) = read_request(&mut socket).await {
            let written = match self.answer(request).await {
                Answer::Json(reply) => write(&mut socket, 200, &reply.to_string(), None, 0).await,
                Answer::Http(status, body, location) => {
                    write(&mut socket, status, &body, location, 0).await
                }
                Answer::Truncated(body) => {
                    let _ = write(&mut socket, 200, &body, None, 40).await;
                    return;
                }
                Answer::Close => return,
            };
            if written.is_err() {
                return;
            }
        }
    }

    async fn answer(&self, request: Request) -> Answer {
        if !request.is("CipherHash") {
            return self.execute(request).await;
        }
        let Some((server, client_key)) = self.state().cipher.clone() else {
            return Answer::Http(400, String::new(), None);
        };
        let envelope = request.body["variables"]["Hash"].as_str().unwrap_or("");
        let Ok(map) = serde_json::from_str(envelope) else {
            return Answer::Http(400, String::new(), None);
        };
        let Some(inner) = server.decrypt_my_message_ml(&map).await else {
            return Answer::Http(400, String::new(), None);
        };
        self.state().requests.push(request.clone());
        // The client seals the request text as a JSON string
        let inner: String = serde_json::from_str(&inner).unwrap_or(inner);
        let inner = Request {
            body: serde_json::from_str(&inner).unwrap_or_default(),
            ..request
        };
        let sealed = !self.state().cipher_off;
        match self.execute(inner).await {
            Answer::Json(reply) if sealed => {
                let Ok(envelope) = server.encrypt_message(&reply, &client_key).await else {
                    return Answer::Close;
                };
                let hash = json!({ Wallet::hash_share(&client_key): envelope }).to_string();
                Answer::Json(json!({ "data": { "CipherHash": { "hash": hash } } }))
            }
            other => other,
        }
    }

    async fn execute(&self, request: Request) -> Answer {
        self.state().requests.push(request.clone());
        let variables = &request.body["variables"];
        if request.is("ContinuId") {
            return self
                .continu_id(variables["bundle"].as_str().unwrap_or(""))
                .await;
        }
        if request.is("RecoverMolecule") || request.is("moleculeStatus") {
            return Answer::Json(self.outcome(&request));
        }
        if request.is("ProposeMolecule") {
            return self.propose(&request).await;
        }
        Answer::Json(json!({ "data": { "__typename": "QueryRoot" } }))
    }

    async fn continu_id(&self, bundle: &str) -> Answer {
        let mode = self.state().head_mode.clone();
        match &mode {
            HeadMode::Ledger | HeadMode::Meet(_) => {}
            HeadMode::Reply(status, body) => return Answer::Http(*status, body.clone(), None),
            HeadMode::Drop => return Answer::Close,
            HeadMode::Redirect(to) => {
                return Answer::Http(307, String::new(), Some(to.clone()));
            }
            HeadMode::Hang => tokio::time::sleep(Duration::from_secs(600)).await,
            HeadMode::Delay(delay) => tokio::time::sleep(*delay).await,
        }
        let head = self.state().heads.get(bundle).cloned();
        if let HeadMode::Meet(readers) = &mode {
            readers.wait().await;
        }
        Answer::Json(
            json!({ "data": { "ContinuId": head.map(|(position, address)| {
            head_json(bundle, &position, &address)
        }) } }),
        )
    }

    /// RecoverMolecule finishes a pending molecule; moleculeStatus only reads, for a session
    fn outcome(&self, request: &Request) -> Value {
        let mut state = self.state();
        let variables = &request.body["variables"];
        let recover = request.is("RecoverMolecule");
        let field = if recover {
            "RecoverMolecule"
        } else {
            "moleculeStatus"
        };
        if state.old_validator {
            let message = format!("Unknown field \"{field}\" on type \"MutationRoot\".");
            return json!({ "data": null, "errors": [{ "message": message }] });
        }

        let hash = variables[if recover { "molecularHash" } else { "hash" }]
            .as_str()
            .unwrap_or("")
            .to_string();
        let secret = variables["recoverySecret"].as_str().unwrap_or("");
        let visible = if recover {
            !state.no_receipts
                && state.stored.get(&hash).is_some_and(|stored| {
                    stored.digest
                        == knishio_client::shake256(
                            &format!("knishio-recovery:v1:{hash}:{secret}"),
                            256,
                        )
                })
        } else {
            request.token.is_some()
        };
        if !visible {
            return json!({ "data": { field: null } });
        }
        if recover && state.stored[&hash].status == "pending" {
            let stored = state.stored[&hash].clone();
            state.commit(&hash, stored.digest, stored.molecule);
        }
        let reply = state.stored.get(&hash).map(|stored| {
            json!({ "molecularHash": hash, "status": stored.status, "reason": stored.reason })
        });
        json!({ "data": { field: reply } })
    }

    async fn propose(&self, request: &Request) -> Answer {
        let molecule = request.molecule().clone();
        let digest = request.digest().unwrap_or("").to_string();
        let hash = request.hash().to_string();
        if self.state().needs_session && request.isotope() != "U" && request.token.is_none() {
            return Answer::Http(401, "{}".to_string(), None);
        }
        let dead = self.state().dead_token.clone();
        if dead.is_some() && request.isotope() != "U" && request.token == dead {
            return Answer::Http(401, "{}".to_string(), None);
        }
        let fault = self.state().faults.pop_front();
        match fault {
            None => Answer::Json(self.state().decide(&hash, digest, molecule)),
            Some(Fault::CommitAndDrop) => {
                self.state().decide(&hash, digest, molecule);
                Answer::Close
            }
            Some(Fault::PendAndDrop) => {
                let stored = Stored {
                    status: "pending",
                    reason: None,
                    digest,
                    molecule,
                };
                self.state().stored.insert(hash, stored);
                Answer::Close
            }
            Some(Fault::RejectAndMove(reason)) => {
                self.state().move_head(&molecule);
                Answer::Json(proposal_reply(
                    &hash,
                    "rejected",
                    Some(reason.to_string()),
                    None,
                ))
            }
            Some(Fault::Drop) => Answer::Close,
            Some(Fault::Hang) => {
                tokio::time::sleep(Duration::from_secs(600)).await;
                Answer::Close
            }
            Some(Fault::Http(status)) => Answer::Http(status, "{}".to_string(), None),
            Some(Fault::Body(body)) => {
                Answer::Http(200, body.replace("$HASH", request.hash()), None)
            }
            Some(Fault::CommitAndTruncate) => {
                Answer::Truncated(self.state().decide(&hash, digest, molecule).to_string())
            }
            Some(Fault::CommitAndDelay(delay)) => {
                let reply = self.state().decide(&hash, digest, molecule);
                tokio::time::sleep(delay).await;
                Answer::Json(reply)
            }
            Some(Fault::Reject(reason)) => Answer::Json(proposal_reply(
                &hash,
                "rejected",
                Some(reason.to_string()),
                None,
            )),
            Some(Fault::Redirect(location)) => Answer::Http(307, String::new(), Some(location)),
        }
    }
}

impl State {
    /// Accept or reject a proposal and build the reply
    fn decide(&mut self, hash: &str, digest: String, molecule: Value) -> Value {
        if self.stored.contains_key(hash) {
            return proposal_reply(hash, "rejected", Some(DUPLICATE.to_string()), None);
        }
        let signer = &molecule["atoms"][0];
        let bundle = molecule["bundle"].as_str().unwrap_or("");
        let head = self
            .heads
            .get(bundle)
            .map(|(position, _)| position.as_str());
        let reason =
            if signer["token"] == "USER" && head.is_some() && head != signer["position"].as_str() {
                Some("The signing position is not the current ContinuID head")
            } else if self
                .stored
                .values()
                .any(|s| s.molecule["atoms"][0]["position"] == signer["position"])
            {
                Some("The signing position was used before")
            } else {
                None
            };
        if let Some(reason) = reason {
            let stored = Stored {
                status: "rejected",
                reason: Some(reason.to_string()),
                digest,
                molecule,
            };
            self.stored.insert(hash.to_string(), stored);
            return proposal_reply(hash, "rejected", Some(reason.to_string()), None);
        }

        let login = signer["isotope"] == "U";
        self.commit(hash, digest, molecule);
        let payload = login.then(|| {
            self.tokens += 1;
            json!({
                "token": format!("jwt-{}", self.tokens),
                "expiresAt": chrono::Utc::now().timestamp() + self.token_lifetime,
                "pubkey": null,
            })
            .to_string()
        });
        proposal_reply(hash, "accepted", None, payload)
    }

    /// Move the head to the I atom of `molecule`
    fn move_head(&mut self, molecule: &Value) {
        let atoms = molecule["atoms"].as_array().cloned().unwrap_or_default();
        let bundle = molecule["bundle"].as_str().unwrap_or("");
        // A login by an AUTH wallet proves nothing about an identity that has a head
        let unproven = atoms
            .first()
            .is_some_and(|a| a["isotope"] == "U" && a["token"] == "AUTH")
            && self.heads.contains_key(bundle);
        let next = atoms.iter().find(|atom| atom["isotope"] == "I");
        if let Some(next) = next.filter(|_| !unproven) {
            let text = |key: &str| next[key].as_str().unwrap_or("").to_string();
            self.heads.insert(
                molecule["bundle"].as_str().unwrap_or("").to_string(),
                (text("position"), text("walletAddress")),
            );
        }
    }

    fn commit(&mut self, hash: &str, digest: String, molecule: Value) {
        self.move_head(&molecule);
        let stored = Stored {
            status: "accepted",
            reason: None,
            digest,
            molecule,
        };
        self.stored.insert(hash.to_string(), stored);
    }
}

pub fn head_json(bundle: &str, position: &str, address: &str) -> Value {
    json!({
        "address": address,
        "bundleHash": bundle,
        "tokenSlug": "USER",
        "position": position,
        "batchId": null,
        "characters": "BASE64",
        "pubkey": null,
        "amount": "0",
        "createdAt": "1700000000000",
    })
}

fn proposal_reply(
    hash: &str,
    status: &str,
    reason: Option<String>,
    payload: Option<String>,
) -> Value {
    json!({ "data": { "ProposeMolecule": {
        "molecularHash": hash, "status": status, "reason": reason, "payload": payload,
    } } })
}

async fn read_request(socket: &mut TcpStream) -> Option<Request> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers: HashMap<String, String> = String::from_utf8_lossy(&buffer[..end])
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
                .collect();
            let length: usize = headers.get("content-length")?.parse().ok()?;
            if buffer.len() >= end + 4 + length {
                return Some(Request {
                    token: headers.get("x-auth-token").cloned(),
                    headers,
                    body: serde_json::from_slice(&buffer[end + 4..end + 4 + length]).ok()?,
                });
            }
        }
        match socket.read(&mut chunk).await {
            Ok(n) if n > 0 => buffer.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
}

/// Write a reply, leaving out the last `missing` bytes of the body it announces
async fn write(
    socket: &mut TcpStream,
    status: u16,
    body: &str,
    location: Option<String>,
    missing: usize,
) -> std::io::Result<()> {
    let location = location.map_or(String::new(), |l| format!("Location: {l}\r\n"));
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n{location}Content-Length: {}\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await?;
    socket
        .write_all(&body.as_bytes()[..body.len() - missing.min(body.len())])
        .await?;
    socket.flush().await
}

pub fn secret(seed: &str) -> String {
    generate_secret(seed)
}

/// A session that expires `lifetime` seconds from now
pub fn session(secret: &str, token: &str, lifetime: i64) -> knishio_client::Result<AuthToken> {
    Ok(AuthToken::create(
        token.to_string(),
        Some(chrono::Utc::now().timestamp() + lifetime),
        Some(false),
        None,
        Wallet::create(Some(secret), None, "AUTH", None, None, None)?,
    ))
}

/// One metadata write. `Ok(true)` when the ledger accepted it.
pub async fn write_meta(client: &mut KnishIOClient, value: &str) -> knishio_client::Result<bool> {
    client
        .create_meta("test", "one", vec![MetaItem::new("value", value)], None)
        .await
        .map(|response| response.success())
}
