//! Bounded Spring P2P range requests during genesis replay. The caller owns the verified cursor.

use std::{collections::HashSet, time::Duration};

use antelope_primitives::{BlockHeader, Checksum256, FcDecode};
use anyhow::{Context, Result, bail, ensure};
use tokio::time::timeout;

use crate::{
    node_runtime::NodeRuntimeConfig,
    p2p::{
        HandshakeMessage, NetMessage, P2pClient, P2pReadHalf, P2pWriteHalf, SignedBlock,
        canonical_signed_block_bytes,
    },
};

const MAX_UNRELATED_FRAMES: usize = 64;

pub(crate) struct PeerBlocks {
    peers: Vec<String>,
    chain: Checksum256,
    timeout: Duration,
    max_frame: usize,
    batch: u32,
    next_peer: usize,
    session: Option<Session>,
    cursor: Option<(u32, Checksum256)>,
    failures: Vec<Option<String>>,
}

struct Session {
    index: usize,
    reader: P2pReadHalf,
    writer: P2pWriteHalf,
    head: u32,
    next: Option<u32>,
    end: u32,
}

impl PeerBlocks {
    pub(crate) fn new(cfg: &NodeRuntimeConfig) -> Result<Self> {
        Self::configured(
            &cfg.p2p_peers,
            cfg.chain_id,
            cfg.io_timeout,
            cfg.max_frame_bytes,
            cfg.sync_batch_size,
        )
    }

    fn configured(
        peers: &[String],
        chain: Checksum256,
        timeout: Duration,
        max_frame: usize,
        batch: u32,
    ) -> Result<Self> {
        let mut seen = HashSet::new();
        let peers: Vec<_> = peers
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty() && !p.ends_with(":trx"))
            .map(|p| p.strip_suffix(":blk").unwrap_or(p))
            .filter(|p| seen.insert(*p))
            .map(str::to_owned)
            .collect();
        ensure!(
            !peers.is_empty(),
            "genesis P2P replay needs at least one configured block-capable peer"
        );
        ensure!(
            !timeout.is_zero() && max_frame > 0 && batch > 0,
            "genesis P2P timeout, frame limit and sync batch size must be positive"
        );
        Ok(Self {
            failures: vec![None; peers.len()],
            peers,
            chain,
            timeout,
            max_frame,
            batch,
            next_peer: 0,
            session: None,
            cursor: None,
        })
    }

    pub(crate) fn current_peer(&self) -> Option<&str> {
        self.session.as_ref().map(|s| self.peers[s.index].as_str())
    }

    /// Drop outstanding frames after consensus rejects a candidate. Another peer may supply the
    /// same header ID with a valid signed body or QC: rejection is scoped to this peer and cursor.
    pub(crate) fn reject_current(&mut self, reason: &anyhow::Error) {
        if let Some(s) = self.session.take() {
            self.record_failure(s.index, format!("block rejected by consensus: {reason:#}"));
        }
    }

    /// Return a candidate for the requested verified parent. At most one connection is open and
    /// each address gets one attempt per cursor. Peer claims never advance the caller's cursor.
    pub(crate) async fn next(&mut self, height: u32, parent: Checksum256) -> Result<Vec<u8>> {
        ensure!(
            height > 1 && BlockHeader::num_from_id(&parent) == height - 1,
            "genesis P2P request height {height} does not follow parent {parent}"
        );
        if self.cursor != Some((height, parent)) {
            self.failures.fill(None);
            self.cursor = Some((height, parent));
            // A caller may rewind to another branch. Discard a range belonging to a different height.
            if self
                .session
                .as_ref()
                .is_some_and(|s| s.next != Some(height))
            {
                self.session = None;
            }
        }
        loop {
            if self.session.is_none() {
                let Some(index) = (0..self.peers.len())
                    .map(|offset| (self.next_peer + offset) % self.peers.len())
                    .find(|&i| self.failures[i].is_none())
                else {
                    let reasons = self
                        .peers
                        .iter()
                        .zip(&self.failures)
                        .filter_map(|(peer, reason)| {
                            reason.as_ref().map(|e| format!("{peer}: {e}"))
                        })
                        .collect::<Vec<_>>()
                        .join("; ");
                    bail!(
                        "no configured P2P peer supplied block #{height} after {parent}: {reasons}"
                    );
                };
                self.next_peer = (index + 1) % self.peers.len();
                match timeout(self.timeout, self.connect(index, height, parent))
                    .await
                    .context("peer handshake timed out")
                    .and_then(|r| r)
                {
                    Ok(session) => self.session = Some(session),
                    Err(err) => {
                        self.record_failure(index, err.to_string());
                        continue;
                    }
                }
            }
            let session = self.session.as_mut().expect("connected peer");
            let index = session.index;
            match timeout(
                self.timeout,
                session.candidate(height, parent, self.chain, self.batch, self.timeout),
            )
            .await
            .context("block request timed out")
            .and_then(|r| r)
            {
                Ok(bytes) => return Ok(bytes),
                Err(err) => {
                    self.record_failure(index, err.to_string());
                    self.session = None;
                }
            }
        }
    }

    fn record_failure(&mut self, index: usize, reason: String) {
        tracing::warn!(peer=%self.peers[index], %reason, "genesis replay peer failed");
        self.failures[index] = Some(reason);
    }

    async fn connect(&self, index: usize, height: u32, parent: Checksum256) -> Result<Session> {
        let mut client =
            P2pClient::connect(&self.peers[index], self.chain, self.timeout, self.max_frame)
                .await?;
        // Advertise the proven head. The bootstrap reader does not independently track local LIB.
        let hs = client
            .handshake(
                self.chain,
                0,
                Checksum256::ZERO,
                height - 1,
                parent,
                self.timeout,
            )
            .await?;
        validate_peer(&hs, self.chain)?;
        ensure!(
            hs.fork_db_head_num >= height,
            "peer head {} is behind requested block {height}",
            hs.fork_db_head_num
        );
        let (reader, writer) = client.into_split();
        Ok(Session {
            index,
            reader,
            writer,
            head: hs.fork_db_head_num,
            next: Some(height),
            end: 0,
        })
    }
}

fn validate_peer(hs: &HandshakeMessage, chain: Checksum256) -> Result<()> {
    ensure!(
        hs.chain_id == chain,
        "peer handshake is for a different chain"
    );
    ensure!(!hs.p2p_address.contains(":trx"), "peer is transaction-only");
    Ok(())
}

impl Session {
    async fn candidate(
        &mut self,
        height: u32,
        parent: Checksum256,
        chain: Checksum256,
        batch: u32,
        wait: Duration,
    ) -> Result<Vec<u8>> {
        ensure!(
            self.next == Some(height),
            "previous P2P candidate was not accepted"
        );
        if height > self.end {
            self.end = height.saturating_add(batch - 1).min(self.head);
            ensure!(
                self.end >= height,
                "requested height {height} is above peer head {}",
                self.head
            );
            self.writer
                .request_sync_blocks(height, self.end, wait)
                .await?;
        }
        for _ in 0..MAX_UNRELATED_FRAMES {
            let frame = self.reader.recv_frame_payload(wait).await?;
            let (tag, offset) =
                NetMessage::peek_payload_tag(&frame).context("invalid P2P message tag")?;
            match tag {
                7 => {
                    let body = &frame[offset..];
                    let block =
                        SignedBlock::from_fc_bytes_exact(body, "genesis replay signed block")?;
                    if block.block_num() < height {
                        continue;
                    }
                    ensure!(
                        block.block_num() == height && block.header.header.previous == parent,
                        "peer block {} does not extend verified parent {parent} at height {height}",
                        block.block_num()
                    );
                    let (canonical, _) = canonical_signed_block_bytes(body, &block)?;
                    self.next = height.checked_add(1);
                    return Ok(canonical);
                }
                0 | 2 | 3 => match NetMessage::decode_payload(&frame)? {
                    NetMessage::Handshake(hs) => {
                        validate_peer(&hs, chain)?;
                        self.head = hs.fork_db_head_num;
                    }
                    NetMessage::GoAway(ga) => bail!("peer sent go_away: {}", ga.reason.as_str()),
                    NetMessage::Time(tm) if tm.org == 0 && tm.xmt != 0 => {
                        self.writer.send_time_reply(&tm, wait).await?
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        bail!("too many unrelated P2P messages awaiting block {height}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{FcEncode, FcReader, SignedBlock as Block};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };

    async fn receive(stream: &mut TcpStream) -> NetMessage {
        let len = stream.read_u32_le().await.unwrap();
        assert!(len <= 8192);
        let mut frame = vec![0; len as usize];
        stream.read_exact(&mut frame).await.unwrap();
        NetMessage::decode_payload(&frame).unwrap()
    }

    async fn send(stream: &mut TcpStream, msg: NetMessage) {
        let frame = msg.encode_payload().unwrap();
        stream.write_u32_le(frame.len() as u32).await.unwrap();
        stream.write_all(&frame).await.unwrap();
    }

    async fn peer(chain: Checksum256, blocks: Vec<Block>) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(matches!(
                receive(&mut stream).await,
                NetMessage::Handshake(_)
            ));
            let handshake = HandshakeMessage::new_light_client(
                chain,
                Checksum256([7; 32]),
                0,
                Checksum256::ZERO,
                3,
                Checksum256::ZERO,
                1,
            );
            send(&mut stream, NetMessage::Handshake(Box::new(handshake))).await;
            if blocks.is_empty() {
                return;
            }
            let NetMessage::SyncRequest(range) = receive(&mut stream).await else {
                panic!("expected sync_request")
            };
            assert_eq!((range.start_block, range.end_block), (2, 3));
            for block in blocks {
                let body = block.to_fc_bytes().unwrap();
                stream.write_u32_le((1 + body.len()) as u32).await.unwrap();
                stream.write_u8(7).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        (address, handle)
    }

    #[tokio::test]
    async fn retries_another_peer_from_the_last_verified_parent() {
        let fixture = include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        );
        let mut input = FcReader::new(fixture);
        let genesis = Block::fc_decode(&mut input).unwrap();
        let first = Block::fc_decode(&mut input).unwrap();
        let second = Block::fc_decode(&mut input).unwrap();
        let chain = genesis.signed_header.header.action_mroot;
        let parent = genesis.block_id().unwrap();

        let (other_chain, wrong_chain_task) = peer(Checksum256::ZERO, vec![]).await;
        let mut wrong_parent = first.clone();
        wrong_parent.signed_header.header.previous.0[31] ^= 1;
        let (foreign, foreign_task) = peer(chain, vec![wrong_parent]).await;
        let mut bad_signature = first.clone();
        bad_signature.signed_header.producer_signature = genesis.signed_header.producer_signature;
        let (bad, bad_task) = peer(chain, vec![bad_signature.clone()]).await;
        let (good, good_task) = peer(chain, vec![first.clone(), second.clone()]).await;

        let mut blocks = PeerBlocks::configured(
            &[
                format!("{good}:trx"),
                other_chain,
                foreign,
                bad.clone(),
                format!("{bad}:blk"),
                good.clone(),
            ],
            chain,
            Duration::from_secs(3),
            8192,
            2,
        )
        .unwrap();
        assert_eq!(
            blocks.next(2, parent).await.unwrap(),
            bad_signature.to_fc_bytes().unwrap()
        );
        assert_eq!(blocks.current_peer(), Some(bad.as_str()));
        blocks.reject_current(&anyhow::anyhow!("invalid producer signature"));
        assert_eq!(
            blocks.next(2, parent).await.unwrap(),
            first.to_fc_bytes().unwrap()
        );
        assert_eq!(blocks.current_peer(), Some(good.as_str()));
        assert_eq!(
            blocks.next(3, first.block_id().unwrap()).await.unwrap(),
            second.to_fc_bytes().unwrap()
        );
        for task in [wrong_chain_task, foreign_task, bad_task, good_task] {
            task.await.unwrap();
        }

        // A later handshake error must not hide why execution rejected the block.
        let (invalid, invalid_task) = peer(chain, vec![first]).await;
        let (foreign, foreign_task) = peer(Checksum256::ZERO, vec![]).await;
        let mut exhausted =
            PeerBlocks::configured(&[invalid, foreign], chain, Duration::from_secs(3), 8192, 2)
                .unwrap();
        exhausted.next(2, parent).await.unwrap();
        exhausted.reject_current(&anyhow::anyhow!("unsupported protocol feature"));
        let error = exhausted.next(2, parent).await.unwrap_err().to_string();
        for expected in [
            "block #2",
            "unsupported protocol feature",
            "chain_id mismatch",
        ] {
            assert!(error.contains(expected), "{error}");
        }
        invalid_task.await.unwrap();
        foreign_task.await.unwrap();
    }
}
