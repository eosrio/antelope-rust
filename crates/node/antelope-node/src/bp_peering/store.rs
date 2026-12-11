//! Durable monotonic counters. Peer endpoint plaintext and peering keys are never persisted here.
use antelope_primitives::{Checksum256, Name};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

#[derive(Clone, Default, Serialize, Deserialize)]
struct PeerMark {
    floor: u64,
    key_epoch: Option<(u32, [u8; 32])>,
    announcement: Option<(u64, Checksum256)>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Journal {
    chain: Checksum256,
    local_key_epoch: u32,
    local_seq: u64,
    marks: BTreeMap<Name, PeerMark>,
}

pub(super) struct Store {
    path: PathBuf,
    _lock: File,
    state: Journal,
}
impl Store {
    pub fn load(dir: &Path, chain: Checksum256) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join("bp-peering-state.json");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("bp-peering-state.lock"))?;
        lock.try_lock()
            .context("BP peering state is already in use")?;
        let state: Journal = match File::open(&path) {
            Ok(f) => {
                ensure!(f.metadata()?.len() <= 2_000_000, "BP journal exceeds limit");
                serde_json::from_reader(f).context("invalid BP peering journal")?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Journal {
                chain,
                local_key_epoch: 0,
                local_seq: 0,
                marks: BTreeMap::new(),
            },
            Err(e) => return Err(e.into()),
        };
        ensure!(
            state.chain == chain && state.marks.len() <= 4096,
            "BP peering journal does not match chain or capacity"
        );
        Ok(Self {
            path,
            _lock: lock,
            state,
        })
    }
    fn commit(&mut self, next: Journal) -> Result<()> {
        ensure!(next.marks.len() <= 4096, "BP peering journal is full");
        let dir = self.path.parent().unwrap();
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(tmp.as_file_mut(), &next)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path)?;
        self.state = next;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    pub fn floor(&self, producer: Name) -> u64 {
        self.state.marks.get(&producer).map_or(0, |p| p.floor)
    }
    pub fn floors(&self) -> BTreeMap<Name, u64> {
        self.state
            .marks
            .iter()
            .map(|(&n, p)| (n, p.floor))
            .collect()
    }
    pub fn advance_floor(&mut self, producer: Name, floor: u64) -> Result<()> {
        if floor > self.floor(producer) {
            let mut n = self.state.clone();
            // Only a verified issuer certificate advances this generation. Retire both
            // replay domains in the same journal replacement that records the new floor.
            n.marks.insert(
                producer,
                PeerMark {
                    floor,
                    ..Default::default()
                },
            );
            self.commit(n)?;
        }
        Ok(())
    }
    pub fn new_key(&mut self, now: u64) -> Result<u32> {
        let mut n = self.state.clone();
        n.local_key_epoch = n
            .local_key_epoch
            .checked_add(1)
            .context("BP key epoch exhausted")?
            .max((now / 1000).try_into()?);
        let epoch = n.local_key_epoch;
        self.commit(n)?;
        Ok(epoch)
    }
    pub fn has_published(&self) -> bool {
        self.state.local_seq != 0
    }
    pub fn next_seq(&mut self, now: u64) -> Result<u64> {
        let mut n = self.state.clone();
        n.local_seq = n
            .local_seq
            .checked_add(1)
            .context("BP sequence exhausted")?
            .max(now);
        let seq = n.local_seq;
        self.commit(n)?;
        Ok(seq)
    }
    pub fn key(&mut self, name: Name, generation: u64, epoch: u32, key: [u8; 32]) -> Result<()> {
        ensure!(
            generation == self.floor(name),
            "stale BP publishing credential generation"
        );
        if let Some((old, pk)) = self.state.marks.get(&name).and_then(|p| p.key_epoch) {
            ensure!(
                epoch > old || (epoch == old && key == pk),
                "stale or conflicting BP peering key"
            );
            if epoch == old {
                return Ok(());
            }
        }
        let mut n = self.state.clone();
        n.marks.entry(name).or_default().key_epoch = Some((epoch, key));
        self.commit(n)
    }
    pub fn envelope(
        &mut self,
        name: Name,
        generation: u64,
        seq: u64,
        digest: Checksum256,
    ) -> Result<()> {
        ensure!(
            generation == self.floor(name),
            "stale BP publishing credential generation"
        );
        if let Some((old, hash)) = self.state.marks.get(&name).and_then(|p| p.announcement) {
            ensure!(
                seq > old || (seq == old && hash == digest),
                "stale or conflicting BP envelope"
            );
            if seq == old {
                return Ok(());
            }
        }
        let mut n = self.state.clone();
        n.marks.entry(name).or_default().announcement = Some((seq, digest));
        self.commit(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_and_revocation_survive_restart_and_wall_clock_changes() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Checksum256([42; 32]);
        let bp = Name(7);
        let mut s = Store::load(dir.path(), chain).unwrap();
        assert!(Store::load(dir.path(), chain).is_err());
        let first = s.new_key(50_000).unwrap();
        let seq = s.next_seq(50_000).unwrap();
        s.advance_floor(bp, 8).unwrap();
        s.key(bp, 8, 6, [1; 32]).unwrap();
        s.envelope(bp, 8, 13, chain).unwrap();
        drop(s);
        let mut s = Store::load(dir.path(), chain).unwrap();
        assert_eq!(s.floor(bp), 8);
        assert!(s.new_key(1000).unwrap() > first);
        assert!(s.next_seq(1000).unwrap() > seq);
        assert!(s.key(bp, 8, 6, [2; 32]).is_err());
        assert!(s.envelope(bp, 8, 12, chain).is_err());
        s.envelope(bp, 8, 13, chain).unwrap();
        assert!(s.envelope(bp, 8, 13, Checksum256([1; 32])).is_err());
    }
    #[test]
    fn issuer_floor_retires_both_remote_watermarks_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Checksum256([42; 32]);
        let bp = Name(7);
        let mut s = Store::load(dir.path(), chain).unwrap();
        s.key(bp, 0, u32::MAX, [1; 32]).unwrap();
        s.envelope(bp, 0, u64::MAX, chain).unwrap();
        assert!(s.key(bp, 1, 1, [2; 32]).is_err());
        assert!(s.envelope(bp, 1, 1, chain).is_err());
        s.advance_floor(bp, 8).unwrap();
        drop(s);
        let mut s = Store::load(dir.path(), chain).unwrap();
        s.key(bp, 8, 2, [2; 32]).unwrap();
        s.envelope(bp, 8, 3, chain).unwrap();
        s.advance_floor(bp, 8).unwrap();
        s.advance_floor(bp, 7).unwrap();
        assert!(s.key(bp, 8, 1, [2; 32]).is_err());
        assert!(s.envelope(bp, 8, 2, chain).is_err());
        drop(s);
        let mut s = Store::load(dir.path(), chain).unwrap();
        assert!(s.key(bp, 0, u32::MAX, [1; 32]).is_err());
        assert!(s.envelope(bp, 0, u64::MAX, chain).is_err());
        s.key(bp, 8, 3, [3; 32]).unwrap();
        s.envelope(bp, 8, 4, chain).unwrap();
    }
}
