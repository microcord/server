//! End-to-end encrypted group DMs (docs/e2ee.md) with real MLS clients
//! (OpenMLS with its libcrux backend, X-Wing post-quantum ciphersuite) talking to the server.

use super::*;
use ml_dsa::{Keypair as _, Signer as _};
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider as OpenMlsRustCrypto;

const CS: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

/// OpenMLS only lists the post-quantum suites in its default capabilities
/// behind a feature, so name ours.
fn caps() -> Capabilities {
    Capabilities::builder().ciphersuites(vec![CS]).build()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(v.as_str().expect("base64 string")).unwrap()
}

/// One user's encryption identity and one device of theirs.
struct Dev {
    token: String,
    device_id: String,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cred: CredentialWithKey,
    group: Option<MlsGroup>,
    seen: String,
}

impl Dev {
    async fn new(s: &Server, token: &str, uid: &str, seed: u8) -> Dev {
        let user_id: u64 = uid.parse().unwrap();
        // Identity: Ed25519 + ML-DSA-65, both signing the same message.
        let ed = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pq = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::B32::from([seed; 32]));
        let ed_pub = ed.verifying_key().to_bytes();
        let pq_pub = pq.verifying_key().encode();
        let mut msg = b"microcord-e2ee-identity-v1".to_vec();
        msg.extend_from_slice(&user_id.to_be_bytes());
        msg.extend_from_slice(&ed_pub);
        msg.extend_from_slice(pq_pub.as_slice());
        let sign_both = |m: &[u8]| {
            use ed25519_dalek::Signer;
            (b64(&ed.sign(m).to_bytes()), b64(pq.sign(m).encode().as_slice()))
        };
        let (es, ps) = sign_both(&msg);
        let (st, v) = s
            .req(
                reqwest::Method::PUT,
                "/microcord/e2ee/users/@me/identity",
                Some(token),
                Some(json!({"ed25519_public_key": b64(&ed_pub), "mldsa65_public_key": b64(pq_pub.as_slice()), "ed25519_signature": es, "mldsa65_signature": ps})),
            )
            .await;
        assert_eq!(st, 200, "identity: {v}");

        // A device: its MLS signature key, certified by the identity.
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CS.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let created_ms: u64 = 1_765_000_000_000;
        let mut msg = b"microcord-e2ee-device-v1".to_vec();
        msg.extend_from_slice(&user_id.to_be_bytes());
        msg.extend_from_slice(signer.public());
        msg.extend_from_slice(&created_ms.to_be_bytes());
        let (es, ps) = sign_both(&msg);
        let (st, d) = s
            .post(
                "/microcord/e2ee/users/@me/devices",
                token,
                json!({"signature_key": b64(signer.public()), "created_ms": created_ms, "ed25519_signature": es, "mldsa65_signature": ps, "name": "test"}),
            )
            .await;
        assert_eq!(st, 201, "device: {d}");
        let device_id = d["id"].as_str().unwrap().to_string();
        let mut identity = user_id.to_be_bytes().to_vec();
        identity.extend_from_slice(&device_id.parse::<u64>().unwrap().to_be_bytes());
        assert_eq!(unb64(&d["credential_identity"]), identity);
        let credential = BasicCredential::new(identity);
        let cred = CredentialWithKey { credential: credential.into(), signature_key: signer.public().into() };
        let mut dev = Dev { token: token.into(), device_id, provider, signer, cred, group: None, seen: "0".into() };

        let kps: Vec<String> = (0..3).map(|_| dev.key_package()).collect();
        let last = dev.key_package();
        let (st, v) = s.post(&format!("/microcord/e2ee/users/@me/devices/{}/key-packages", dev.device_id), token, json!({"key_packages": kps, "last_resort": last})).await;
        assert_eq!(st, 200, "key packages: {v}");
        dev
    }

    fn key_package(&mut self) -> String {
        let kp = KeyPackage::builder().leaf_node_capabilities(caps()).build(CS, &self.provider, &self.signer, self.cred.clone()).unwrap();
        b64(&MlsMessageOut::from(kp.key_package().clone()).tls_serialize_detached().unwrap())
    }

    fn group(&mut self) -> &mut MlsGroup {
        self.group.as_mut().expect("in the group")
    }

    fn group_info(&mut self) -> String {
        let g = self.group.as_ref().unwrap();
        b64(&g.export_group_info(self.provider.crypto(), &self.signer, true).unwrap().tls_serialize_detached().unwrap())
    }

    async fn commit(&mut self, s: &Server, cid: &str, commit: MlsMessageOut, welcome: Option<MlsMessageOut>) -> (StatusCode, Value) {
        // The group info is for the epoch the commit makes: stage it, export, and
        // only keep the new epoch if the server takes the commit.
        let commit = b64(&commit.tls_serialize_detached().unwrap());
        let welcome = welcome.map(|w| b64(&w.tls_serialize_detached().unwrap()));
        let staged_epoch = self.group.as_ref().unwrap().epoch().as_u64();
        let p = &self.provider;
        self.group.as_mut().unwrap().merge_pending_commit(p).unwrap();
        let gi = self.group_info();
        let r = s.post(&format!("/microcord/e2ee/channels/{cid}/commits"), &self.token, json!({"device_id": self.device_id, "commit": commit, "welcome": welcome, "group_info": gi})).await;
        if r.0 == 200 {
            assert_eq!(r.1["epoch"], staged_epoch + 1);
        }
        r
    }

    async fn join(&mut self, s: &Server) {
        let (st, ws) = s.get(&format!("/microcord/e2ee/users/@me/welcomes?device_id={}", self.device_id), &self.token).await;
        assert_eq!(st, 200, "{ws}");
        let w = ws.as_array().unwrap().last().expect("a welcome").clone();
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(&w["data"])).unwrap();
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else { panic!("not a welcome") };
        let cfg = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY).build();
        let g = StagedWelcome::new_from_welcome(&self.provider, &cfg, welcome, None).unwrap().into_group(&self.provider).unwrap();
        self.group = Some(g);
        let (st, _) = s.req(reqwest::Method::DELETE, &format!("/microcord/e2ee/users/@me/welcomes/{}", w["id"].as_str().unwrap()), Some(&self.token), None).await;
        assert_eq!(st, 204);
    }

    /// Reads handshakes after the last one seen and applies them (proposals are stored).
    async fn catch_up(&mut self, s: &Server, cid: &str) -> usize {
        let (st, hs) = s.get(&format!("/microcord/e2ee/channels/{cid}/handshakes?after={}", self.seen), &self.token).await;
        assert_eq!(st, 200, "{hs}");
        let hs = hs.as_array().unwrap().clone();
        for h in &hs {
            self.seen = h["id"].as_str().unwrap().to_string();
            let g = self.group.as_mut().unwrap();
            if h["epoch"].as_u64().unwrap() != g.epoch().as_u64() || h["sender_device_id"].as_str() == Some(self.device_id.as_str()) {
                continue;
            }
            let pm = MlsMessageIn::tls_deserialize_exact(unb64(&h["data"])).unwrap().try_into_protocol_message().unwrap();
            let processed = g.process_message(&self.provider, pm).expect("handshake processes");
            match processed.into_content() {
                ProcessedMessageContent::ProposalMessage(p) => g.store_pending_proposal(self.provider.storage(), *p).unwrap(),
                ProcessedMessageContent::StagedCommitMessage(c) => g.merge_staged_commit(&self.provider, *c).unwrap(),
                _ => panic!("not a handshake"),
            }
        }
        hs.len()
    }

    fn encrypt(&mut self, text: &str) -> String {
        let p = &self.provider;
        let signer = &self.signer;
        let m = self.group.as_mut().unwrap().create_message(p, signer, text.as_bytes()).unwrap();
        b64(&m.tls_serialize_detached().unwrap())
    }

    fn decrypt(&mut self, ct: &Value) -> Option<String> {
        let pm = MlsMessageIn::tls_deserialize_exact(unb64(ct)).unwrap().try_into_protocol_message().unwrap();
        let p = &self.provider;
        match self.group.as_mut()?.process_message(p, pm).ok()?.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Some(String::from_utf8(m.into_bytes()).unwrap()),
            _ => None,
        }
    }
}

async fn claim(s: &Server, token: &str, cid: &str, users: &[&str], provider: &OpenMlsRustCrypto) -> Vec<KeyPackage> {
    let (st, v) = s.post("/microcord/e2ee/key-packages/claim", token, json!({"channel_id": cid, "user_ids": users})).await;
    assert_eq!(st, 200, "claim: {v}");
    v["key_packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            let msg = MlsMessageIn::tls_deserialize_exact(unb64(&k["key_package"])).unwrap();
            let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else { panic!("not a key package") };
            kp.validate(provider.crypto(), ProtocolVersion::Mls10).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn encrypted_group_dms_with_openmls() {
    use reqwest::Method as M;
    let Some(s) = server_with(|c| c.e2ee.enabled = true).await else { return };
    let (at, aid) = s.user("ea").await;
    let (bt, bid) = s.user("eb").await;
    let (ct, cid_user) = s.user("ec").await;

    // B listens with encryption events on; A's second session is an ordinary client.
    let mut gb = Gw::connect(&s, "v=9&encoding=json").await;
    let mut ga = Gw::connect(&s, "v=9&encoding=json").await;
    ga.identify(&at, MODERN_CAPS).await;

    // Nobody has devices yet: an encrypted chat can't be made.
    let (st, v) = s.post("/users/@me/channels", &at, json!({"recipients": [bid], "microcord_e2ee": {}})).await;
    assert_eq!(st, 400, "{v}");

    let mut a = Dev::new(&s, &at, &aid, 1).await;
    let mut b = Dev::new(&s, &bt, &bid, 2).await;
    gb.send(json!({"op": 2, "d": {"token": bt, "capabilities": MODERN_CAPS, "properties": {"os": "Linux"}, "microcord": {"e2ee": 1}}})).await;
    let ready = gb.wait("READY").await;
    assert_eq!(ready["microcord_e2ee"]["devices"][0]["id"], b.device_id.as_str(), "{}", ready["microcord_e2ee"]);

    let (st, info) = s.get("/microcord/e2ee/info", &at).await;
    assert_eq!(st, 200);
    assert_eq!(info["ciphersuites"][0]["id"], 0x004D);
    assert_eq!(info["ciphersuites"][0]["post_quantum"], true);
    let server_sender = ExternalSender::tls_deserialize_exact(unb64(&info["external_sender"]["tls"])).unwrap();

    // An encrypted 1:1 is its own group DM, apart from the plain DM.
    let (st, ch) = s.post("/users/@me/channels", &at, json!({"recipients": [bid], "microcord_e2ee": {"ciphersuite": 0x004D}})).await;
    assert_eq!(st, 200, "{ch}");
    assert_eq!(ch["type"], 3);
    assert_eq!(ch["microcord_e2ee"]["ciphersuite"], 0x004D);
    let cid = ch["id"].as_str().unwrap().to_string();
    let (_, dm) = s.post("/users/@me/channels", &at, json!({"recipient_id": bid})).await;
    assert_eq!(dm["type"], 1);
    assert_ne!(dm["id"], ch["id"]);
    let (_, dm2) = s.post("/users/@me/channels", &at, json!({"recipient_id": bid})).await;
    assert_eq!(dm2["id"], dm["id"], "plain DMs are still reused");
    let (st, v) = s.post(&format!("/channels/{}/messages", dm["id"].as_str().unwrap()), &at, json!({"microcord_e2ee": {"ciphertext": "AAAA"}})).await;
    assert_eq!(st, 400, "a plain channel takes no ciphertext: {v}");

    // A makes the group, with the server as external sender, and adds B.
    let gid = unb64(&ch["microcord_e2ee"]["group_id"]);
    let ext = Extensions::single(Extension::ExternalSenders(vec![server_sender])).unwrap();
    a.group = Some(
        MlsGroup::builder()
            .with_group_id(GroupId::from_slice(&gid))
            .ciphersuite(CS)
            .use_ratchet_tree_extension(true)
            .with_wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .with_group_context_extensions(ext)
            .with_capabilities(caps())
            .build(&a.provider, &a.signer, a.cred.clone())
            .unwrap(),
    );
    let kps = claim(&s, &at, &cid, &[&bid], &a.provider).await;
    assert_eq!(kps.len(), 1);
    let (p, signer) = (&a.provider, &a.signer);
    let (commit, welcome, _) = a.group.as_mut().unwrap().add_members(p, signer, &kps).unwrap();
    let (st, v) = a.commit(&s, &cid, commit, Some(welcome)).await;
    assert_eq!(st, 200, "first commit: {v}");
    assert_eq!(gb.wait("MICROCORD_E2EE_WELCOME_CREATE").await["device_id"], b.device_id.as_str());
    b.join(&s).await;
    assert_eq!(b.group().epoch().as_u64(), 1);
    assert_eq!(a.group().epoch_authenticator().as_slice(), b.group().epoch_authenticator().as_slice());
    a.seen = v["id"].as_str().unwrap().into();
    b.seen = a.seen.clone();

    // A message: the official app sees the placeholder, B reads the ciphertext.
    let ct_a = a.encrypt("hello, post-quantum world");
    let (st, m) = s.post(&format!("/channels/{cid}/messages"), &at, json!({"microcord_e2ee": {"ciphertext": ct_a, "mentions": [bid, cid_user]}})).await;
    assert_eq!(st, 200, "{m}");
    assert_eq!(m["content"], "[Encrypted message]");
    assert_eq!(m["microcord_e2ee"]["epoch"], 1);
    let mentions: Vec<&str> = m["mentions"].as_array().unwrap().iter().map(|u| u["id"].as_str().unwrap()).collect();
    assert_eq!(mentions, vec![bid.as_str()], "only recipients can be pinged");
    let seen = ga.wait("MESSAGE_CREATE").await;
    assert_eq!(seen["content"], "[Encrypted message]");
    let (_, msgs) = s.get(&format!("/channels/{cid}/messages"), &bt).await;
    assert_eq!(b.decrypt(&msgs[0]["microcord_e2ee"]["ciphertext"]).as_deref(), Some("hello, post-quantum world"));

    // Plain text into an encrypted chat is refused, as are plain edits.
    let (st, v) = s.post(&format!("/channels/{cid}/messages"), &bt, json!({"content": "plain"})).await;
    assert_eq!((st, v["code"].clone()), (StatusCode::FORBIDDEN, json!(900007)), "{v}");
    let mid = m["id"].as_str().unwrap();
    let (st, _) = s.req(M::PATCH, &format!("/channels/{cid}/messages/{mid}"), Some(&at), Some(json!({"content": "plain edit"}))).await;
    assert_eq!(st, 403);
    let ct_edit = a.encrypt("hello, edited");
    let (st, e) = s.req(M::PATCH, &format!("/channels/{cid}/messages/{mid}"), Some(&at), Some(json!({"microcord_e2ee": {"ciphertext": ct_edit}}))).await;
    assert_eq!(st, 200, "{e}");
    assert!(e["edited_timestamp"].is_string());
    assert_eq!(b.decrypt(&e["microcord_e2ee"]["ciphertext"]).as_deref(), Some("hello, edited"));
    // Reactions stay plain.
    let (st, _) = s.req(M::PUT, &format!("/channels/{cid}/messages/{mid}/reactions/%F0%9F%91%8D/@me"), Some(&bt), None).await;
    assert_eq!(st, 204);

    // Attachments are opaque blobs: the name and type say nothing.
    let form = reqwest::multipart::Form::new()
        .text("payload_json", json!({"microcord_e2ee": {"ciphertext": a.encrypt("a picture")}, "attachments": [{"id": 0, "filename": "cat.png"}]}).to_string())
        .part("files[0]", reqwest::multipart::Part::bytes(vec![7u8; 300]).file_name("cat.png"));
    let res = s.http.post(format!("{}/api/v9/channels/{cid}/messages", s.api)).header("authorization", &at).multipart(form).send().await.unwrap();
    let st = res.status();
    let m2: Value = res.json().await.unwrap();
    assert_eq!(st, 200, "{m2}");
    assert_eq!(m2["attachments"][0]["filename"], "encrypted.bin");
    assert_eq!(m2["attachments"][0]["content_type"], "application/octet-stream");
    assert!(m2["attachments"][0]["width"].is_null());
    assert_eq!(b.decrypt(&m2["microcord_e2ee"]["ciphertext"]).as_deref(), Some("a picture"));

    // Someone with no devices can't be added; with one, they're added and welcomed.
    let (st, v) = s.req(M::PUT, &format!("/channels/{cid}/recipients/{cid_user}"), Some(&at), Some(json!({}))).await;
    assert_eq!(st, 400, "{v}");
    let mut c = Dev::new(&s, &ct, &cid_user, 3).await;
    let (st, v) = s.req(M::PUT, &format!("/channels/{cid}/recipients/{cid_user}"), Some(&at), Some(json!({}))).await;
    assert_eq!(st, 204, "{v}");
    let kps = claim(&s, &at, &cid, &[&cid_user], &a.provider).await;
    let (p, signer) = (&a.provider, &a.signer);
    let (commit, welcome, _) = a.group.as_mut().unwrap().add_members(p, signer, &kps).unwrap();
    let (st, v) = a.commit(&s, &cid, commit, Some(welcome)).await;
    assert_eq!(st, 200, "add C: {v}");
    a.seen = v["id"].as_str().unwrap().into();
    assert_eq!(gb.wait("MICROCORD_E2EE_HANDSHAKE_CREATE").await["epoch"], 1);
    assert_eq!(b.catch_up(&s, &cid).await, 1);
    c.join(&s).await;
    c.seen = a.seen.clone();
    assert_eq!(c.group().epoch().as_u64(), 2);
    assert_eq!(b.group().epoch_authenticator().as_slice(), c.group().epoch_authenticator().as_slice());
    // The plain client never gets the encryption events.
    assert!(ga.none_within(300, "MICROCORD_E2EE_HANDSHAKE_CREATE").await);

    // A removes B: the server proposes dropping B's device; the first commit
    // that includes it wins, the other one gets the new epoch back.
    let (st, _) = s.req(M::DELETE, &format!("/channels/{cid}/recipients/{bid}"), Some(&at), None).await;
    assert_eq!(st, 204);
    assert_eq!(a.catch_up(&s, &cid).await, 1);
    assert_eq!(c.catch_up(&s, &cid).await, 1);
    let (p, signer) = (&a.provider, &a.signer);
    let (commit, _, _) = a.group.as_mut().unwrap().commit_to_pending_proposals(p, signer).unwrap();
    let (p, signer) = (&c.provider, &c.signer);
    let (late, _, _) = c.group.as_mut().unwrap().commit_to_pending_proposals(p, signer).unwrap();
    let (st, v) = a.commit(&s, &cid, commit, None).await;
    assert_eq!(st, 200, "removal commit: {v}");
    let late = b64(&late.tls_serialize_detached().unwrap());
    let (st, v) = s.post(&format!("/microcord/e2ee/channels/{cid}/commits"), &ct, json!({"device_id": c.device_id, "commit": late, "group_info": a.group_info()})).await;
    assert_eq!((st, v["code"].clone(), v["epoch"].clone()), (StatusCode::CONFLICT, json!(900001), json!(3)), "{v}");
    let p = &c.provider;
    c.group.as_mut().unwrap().clear_pending_commit(p.storage()).unwrap();
    assert_eq!(c.catch_up(&s, &cid).await, 1);
    assert_eq!(c.group().members().count(), 2);
    assert_eq!(a.group().epoch_authenticator().as_slice(), c.group().epoch_authenticator().as_slice());
    let (_, gi) = s.get(&format!("/microcord/e2ee/channels/{cid}/group-info"), &ct).await;
    assert_eq!(gi["epoch"], 3);

    // B is gone: can't read the channel; C reads what A says next.
    let (st, m3) = s.post(&format!("/channels/{cid}/messages"), &at, json!({"microcord_e2ee": {"ciphertext": a.encrypt("just us now")}})).await;
    assert_eq!(st, 200, "{m3}");
    assert_eq!(c.decrypt(&m3["microcord_e2ee"]["ciphertext"]).as_deref(), Some("just us now"));
    assert!(b.decrypt(&m3["microcord_e2ee"]["ciphertext"]).is_none());
    let (st, _) = s.get(&format!("/microcord/e2ee/channels/{cid}/handshakes"), &bt).await;
    assert_ne!(st, 200);
}
