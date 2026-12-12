//! DAVE against a real MLS implementation (OpenMLS): clients in a Go Live room
//! build one end-to-end encrypted group through the voice server, as the
//! official clients do with libdave.

use super::*;
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

const CS: Ciphersuite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

/// One DAVE client: its voice connection and its MLS state.
struct Member {
    uid: u64,
    vc: Vc,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cred: CredentialWithKey,
    group_id: Vec<u8>,
    external_sender: Option<ExternalSender>,
    /// The established group, or a local one we created to maybe commit.
    group: Option<MlsGroup>,
    joined: bool,
    executed: Vec<u64>,
    /// The commit this member last sent, to recognise it when it wins.
    last_commit: Option<Vec<u8>>,
}

impl Member {
    fn new(uid: &str, vc: Vc, channel_id: u64) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CS.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let uid: u64 = uid.parse().unwrap();
        let credential = BasicCredential::new(uid.to_be_bytes().to_vec());
        let cred = CredentialWithKey { credential: credential.into(), signature_key: signer.public().into() };
        Member { uid, vc, provider, signer, cred, group_id: channel_id.to_be_bytes().to_vec(), external_sender: None, group: None, joined: false, executed: vec![], last_commit: None }
    }

    async fn send_bin(&mut self, op: u8, body: &[u8]) {
        let mut m = vec![op];
        m.extend_from_slice(body);
        self.vc.ws.send(Message::Binary(m.into())).await.unwrap();
    }

    async fn send_key_package(&mut self) {
        let kp = KeyPackage::builder()
            .key_package_lifetime(Lifetime::init(0, u64::MAX))
            .build(CS, &self.provider, &self.signer, self.cred.clone())
            .unwrap();
        let msg = MlsMessageOut::from(kp.key_package().clone()).tls_serialize_detached().unwrap();
        self.send_bin(26, &msg).await;
    }

    fn drop_group(&mut self) {
        if let Some(mut g) = self.group.take() {
            g.delete(self.provider.storage()).unwrap();
        }
        self.joined = false;
    }

    fn local_group(&mut self) -> &mut MlsGroup {
        if self.group.is_none() {
            let ext = self.external_sender.clone().expect("external sender before proposals");
            let g = MlsGroup::builder()
                .with_group_id(GroupId::from_slice(&self.group_id))
                .ciphersuite(CS)
                .use_ratchet_tree_extension(true)
                .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .with_group_context_extensions(Extensions::single(Extension::ExternalSenders(vec![ext])).unwrap())
                .build(&self.provider, &self.signer, self.cred.clone())
                .unwrap();
            self.group = Some(g);
        }
        self.group.as_mut().unwrap()
    }

    fn secret(&self) -> Vec<u8> {
        let g = self.group.as_ref().unwrap();
        g.export_secret(self.provider.crypto(), "Discord Secure Frames v0", &self.uid.to_be_bytes(), 16).unwrap()
    }

    fn epoch(&self) -> u64 {
        if self.joined { self.group.as_ref().unwrap().epoch().as_u64() } else { 0 }
    }

    /// Handle one message from the voice gateway.
    async fn handle(&mut self, m: Message) {
        match m {
            Message::Binary(b) => {
                let (op, body) = (b[2], &b[3..]);
                match op {
                    25 => {
                        self.external_sender = Some(ExternalSender::tls_deserialize_exact(body).expect("external sender parses"));
                        self.drop_group();
                        self.send_key_package().await;
                    }
                    27 => self.proposals(body).await,
                    29 => {
                        let tid = u16::from_be_bytes([body[0], body[1]]);
                        let msg = MlsMessageIn::tls_deserialize_exact(&body[2..]).expect("commit parses");
                        let mine = self.last_commit.as_deref() == Some(&body[2..]);
                        let g = self.group.as_mut().expect("a group to commit to");
                        if mine && g.pending_commit().is_some() {
                            g.merge_pending_commit(&self.provider).unwrap();
                        } else {
                            g.clear_pending_commit(self.provider.storage()).unwrap();
                            let pm = msg.try_into_protocol_message().unwrap();
                            let processed = g.process_message(&self.provider, pm).expect("announced commit processes");
                            let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else { panic!("not a commit") };
                            g.merge_staged_commit(&self.provider, *staged).unwrap();
                        }
                        self.joined = true;
                        self.vc.send_op(23, json!({"transition_id": tid})).await;
                    }
                    30 => {
                        let tid = u16::from_be_bytes([body[0], body[1]]);
                        let msg = MlsMessageIn::tls_deserialize_exact(&body[2..]).expect("welcome parses");
                        let MlsMessageBodyIn::Welcome(w) = msg.extract() else { panic!("not a welcome") };
                        self.drop_group();
                        let cfg = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY).build();
                        let g = StagedWelcome::new_from_welcome(&self.provider, &cfg, w, None).expect("welcome stages").into_group(&self.provider).expect("welcome joins");
                        self.group = Some(g);
                        self.joined = true;
                        self.vc.send_op(23, json!({"transition_id": tid})).await;
                    }
                    _ => {}
                }
            }
            Message::Text(t) => {
                let v: Value = serde_json::from_str(&t).unwrap();
                match v["op"].as_u64() {
                    Some(21) => self.vc.send_op(23, json!({"transition_id": v["d"]["transition_id"]})).await,
                    Some(22) => self.executed.push(v["d"]["transition_id"].as_u64().unwrap()),
                    Some(24) if v["d"]["epoch"] == 1 => {
                        self.drop_group();
                        self.send_key_package().await;
                    }
                    _ => {}
                }
            }
            Message::Close(f) => panic!("voice closed: {f:?}"),
            _ => {}
        }
    }

    async fn proposals(&mut self, body: &[u8]) {
        let append = body[0] == 0;
        assert!(append, "revokes aren't expected here");
        let mut r = &body[1..];
        // The list's own length, then the messages back to back.
        let n = read_varint(&mut r);
        let mut list = &r[..n];
        self.local_group();
        let g = self.group.as_mut().unwrap();
        g.clear_pending_commit(self.provider.storage()).unwrap();
        while !list.is_empty() {
            let msg = MlsMessageIn::tls_deserialize(&mut list).expect("proposal parses");
            let pm = msg.try_into_protocol_message().unwrap();
            let g = self.group.as_mut().unwrap();
            let processed = g.process_message(&self.provider, pm).expect("external proposal processes");
            let ProcessedMessageContent::ProposalMessage(p) = processed.into_content() else { panic!("not a proposal") };
            g.store_pending_proposal(self.provider.storage(), *p).unwrap();
        }
        let g = self.group.as_mut().unwrap();
        let (commit, welcome, _) = g.commit_to_pending_proposals(&self.provider, &self.signer).unwrap();
        let commit = commit.tls_serialize_detached().unwrap();
        let mut out = commit.clone();
        if let Some(w) = welcome {
            out.extend_from_slice(&w.tls_serialize_detached().unwrap());
        }
        self.last_commit = Some(commit);
        self.send_bin(28, &out).await;
    }
}

fn read_varint(r: &mut &[u8]) -> usize {
    let first = r[0];
    let (len, mask) = match first >> 6 {
        0 => (1, 0x3f),
        1 => (2, 0x3f),
        _ => (4, 0x3f),
    };
    let mut n = (first & mask) as usize;
    for b in &r[1..len] {
        n = n << 8 | *b as usize;
    }
    *r = &r[len..];
    n
}

/// Read every member's socket until `done` holds.
async fn pump(members: &mut [Member], done: impl Fn(&[Member]) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !done(members) {
        assert!(tokio::time::Instant::now() < deadline, "DAVE handshake stalled: epochs {:?}", members.iter().map(|m| m.epoch()).collect::<Vec<_>>());
        for m in members.iter_mut() {
            if let Ok(Some(msg)) = tokio::time::timeout(Duration::from_millis(20), m.vc.ws.next()).await {
                m.handle(msg.unwrap()).await;
            }
        }
    }
}

fn agreed(members: &[Member], epoch: u64) -> bool {
    members.iter().all(|m| m.epoch() == epoch) && members.windows(2).all(|w| w[0].group.as_ref().unwrap().epoch_authenticator().as_slice() == w[1].group.as_ref().unwrap().epoch_authenticator().as_slice())
}

#[tokio::test]
async fn dave_go_live_with_openmls() {
    let Some(s) = server().await else { return };
    let (a, aid) = s.user("sa").await;
    let (b, bid) = s.user("sb").await;
    let (c, cid) = s.user("sc").await;
    let (gid, general) = s.guild(&a).await;
    s.join(&a, &general, &b).await;
    s.join(&a, &general, &c).await;
    let (_, vc) = s.post(&format!("/guilds/{gid}/channels"), &a, json!({"name": "Screens", "type": 2})).await;
    let vch = vc["id"].as_str().unwrap().to_string();
    let mut gws = vec![];
    let mut sessions = vec![];
    for (t, u) in [(&a, &aid), (&b, &bid), (&c, &cid)] {
        let mut g = Gw::connect(&s, "v=9&encoding=json").await;
        let r = g.identify(t, MODERN_CAPS).await;
        sessions.push(r["session_id"].as_str().unwrap().to_string());
        voice_join(&mut g, u, &gid, Some(&vch)).await;
        gws.push(g);
    }
    let key = format!("guild:{gid}:{vch}:{aid}");
    gws[0].send(json!({"op": 18, "d": {"type": "guild", "guild_id": gid, "channel_id": vch, "preferred_region": null}})).await;
    let created = gws[0].wait("STREAM_CREATE").await;
    let rtc = created["rtc_server_id"].as_str().unwrap().to_string();
    let srv_a = gws[0].wait("STREAM_SERVER_UPDATE").await;
    // The group id is the room's channel: the stream's own rtc channel.
    let room: i64 = sqlx::query_scalar("SELECT rtc_channel_id FROM streams WHERE stream_key = $1").bind(&key).fetch_one(&s.state.db).await.unwrap();
    let room = room as u64;

    // The streamer alone: a key package, nobody to add yet.
    let va = Vc::connect_dave(&s, &srv_a, &rtc, &aid, &sessions[0], dcb::voice::Mode::Aes256Gcm, 1).await;
    let mut members = vec![Member::new(&aid, va, room)];

    // A viewer arrives: one of them creates the group and welcomes the other.
    gws[1].send(json!({"op": 20, "d": {"stream_key": key}})).await;
    let srv_b = gws[1].wait("STREAM_SERVER_UPDATE").await;
    let vb = Vc::connect_dave(&s, &srv_b, &rtc, &bid, &sessions[1], dcb::voice::Mode::Aes256Gcm, 1).await;
    members.push(Member::new(&bid, vb, room));
    pump(&mut members, |m| agreed(m, 1) && m.iter().all(|x| !x.executed.is_empty())).await;
    assert_eq!(members[0].secret().len(), 16);
    assert_eq!(members[0].group.as_ref().unwrap().members().count(), 2);

    // A second viewer joins the established group by commit and welcome.
    gws[2].send(json!({"op": 20, "d": {"stream_key": key}})).await;
    let srv_c = gws[2].wait("STREAM_SERVER_UPDATE").await;
    let vc = Vc::connect_dave(&s, &srv_c, &rtc, &cid, &sessions[2], dcb::voice::Mode::Aes256Gcm, 1).await;
    members.push(Member::new(&cid, vc, room));
    pump(&mut members, |m| agreed(m, 2)).await;
    assert_eq!(members[2].group.as_ref().unwrap().members().count(), 3);

    // The first viewer stops watching: the server proposes the removal and the rest move on.
    gws[1].send(json!({"op": 19, "d": {"stream_key": key}})).await;
    assert_eq!(gws[1].wait("STREAM_DELETE").await["reason"], "user_requested");
    let mut gone = members.remove(1);
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match gone.vc.ws.next().await {
                Some(Ok(Message::Close(f))) => return f.map(|f| u16::from(f.code)),
                Some(Ok(_)) => continue,
                _ => return None,
            }
        }
    })
    .await
    .expect("the stream connection closes");
    assert_eq!(closed, Some(4014));
    pump(&mut members, |m| agreed(m, 3)).await;
    assert_eq!(members[0].group.as_ref().unwrap().members().count(), 2);
    let ids: Vec<Vec<u8>> = members[0].group.as_ref().unwrap().members().map(|m| m.credential.serialized_content().to_vec()).collect();
    assert!(!ids.contains(&bid.parse::<u64>().unwrap().to_be_bytes().to_vec()));
}
