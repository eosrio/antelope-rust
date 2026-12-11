//! Read-only, indexed access to Spring block history for replay from genesis.

use std::ffi::OsStr;
use std::ops::RangeInclusive;
use std::path::Path;

use antelope_primitives::{FcEncode, WireSignature};
use anyhow::{Context, Result, ensure};

use crate::block_log_spring::{SpringBlockLog, SpringBlockLogConfig};
use crate::genesis::LegacySpringGenesisState;

fn source_directory(path: &Path) -> &Path {
    if path.file_name() == Some(OsStr::new("blocks.log")) && !path.is_dir() {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    } else {
        path
    }
}

/// Check the read-only source and its retained segments before opening writable storage.
/// The destination may be new and paths may be relative or pass through symlinks.
pub(crate) fn ensure_archive_separate(
    source: &Path,
    retained_dir: Option<&Path>,
    writable_dir: &Path,
) -> Result<()> {
    use crate::repack::normalize_path_for_comparison;

    let source = source_directory(source);
    let output = normalize_path_for_comparison(writable_dir)?;
    let retained = retained_dir.map(|p| source.join(p));
    for path in std::iter::once(source).chain(retained.as_deref()) {
        let input = normalize_path_for_comparison(path)?;
        ensure!(
            !output.starts_with(&input) && !input.starts_with(&output),
            "writable block storage {} overlaps read-only Spring archive {}",
            output.display(),
            input.display()
        );
    }
    Ok(())
}

/// A read-only view of the archive, with its tip fixed at open time.
pub struct GenesisReplayArchive {
    log: SpringBlockLog,
    last: u32,
}

impl GenesisReplayArchive {
    /// Open the active and optionally retained Spring segments and authenticate block one
    /// against the resolved genesis. A relative retained directory is resolved under `dir`.
    pub fn open(
        dir: &Path,
        retained_dir: Option<&Path>,
        genesis: &LegacySpringGenesisState,
    ) -> Result<Self> {
        // Discover the preamble from the files themselves: injecting the caller's genesis
        // into the config would mask an archive that omitted its own genesis bytes.
        let source = source_directory(dir);
        if source != dir {
            ensure!(
                dir.is_file(),
                "Spring archive file {} does not exist",
                dir.display()
            );
        }
        ensure!(
            source.is_dir(),
            "Spring archive directory {} does not exist",
            source.display()
        );
        let mut config = SpringBlockLogConfig::new(source);
        if let Some(retained_dir) = retained_dir {
            config.retained_dir = retained_dir.to_path_buf();
        }
        let log = SpringBlockLog::open_ro(config)
            .with_context(|| format!("opening read-only Spring archive at {}", dir.display()))?;
        let first = log
            .first_block_num()
            .context("empty Spring archive: replay requires block #1")?;
        ensure!(
            first == 1,
            "Spring archive starts at block #{first}: replay requires block #1"
        );
        let last = log
            .last_block_num()
            .context("Spring archive has no last block")?;
        // The Spring reader rejects overlaps within the retained catalog and between
        // the newest retained segment and the active log, so this count detects gaps.
        ensure!(
            log.block_count() == u64::from(last),
            "Spring archive coverage is discontinuous: {} blocks in range #1 through #{last}",
            log.block_count()
        );
        ensure!(
            log.chain_id() == Some(genesis.chain_id),
            "Spring archive chain ID does not match resolved genesis chain ID {}",
            genesis.chain_id
        );
        let expected_genesis = genesis.spring_genesis.to_fc_bytes()?;
        ensure!(
            log.genesis_bytes() == Some(expected_genesis.as_slice()),
            "Spring archive genesis preamble does not match resolved genesis"
        );
        let first = log
            .get_signed_block_by_num(1)
            .context("reading Spring archive block #1")?
            .context("Spring archive is missing block #1")?;
        ensure!(
            first.signed_header.header == genesis.header
                && first.block_id()? == genesis.genesis_block_id
                && first.signed_header.producer_signature == WireSignature::K1([0; 65])
                && first.transactions.is_empty()
                && first.block_extensions.is_empty(),
            "Spring archive block #1 does not match the synthetic genesis block {}",
            genesis.genesis_block_id
        );
        Ok(Self { log, last })
    }

    /// Inclusive range of heights available for replay.
    pub fn range(&self) -> RangeInclusive<u32> {
        1..=self.last
    }

    /// Highest block available when this archive was opened.
    pub fn last_block_num(&self) -> u32 {
        self.last
    }

    /// Read a single original FC-encoded signed block. The Spring reader checks the
    /// indexed record's height and trailing offset before the bytes reach the executor.
    pub fn read_raw(&self, block_num: u32) -> Result<Vec<u8>> {
        ensure!(
            self.range().contains(&block_num),
            "requested block #{block_num} outside Spring archive range #1 through #{}",
            self.last
        );
        self.log
            .get_raw_block_by_num(block_num)
            .with_context(|| format!("reading Spring archive block #{block_num}"))?
            .with_context(|| format!("Spring archive is missing block #{block_num}"))
    }
}

#[cfg(test)]
fn append_alcor_fixture(log: &mut SpringBlockLog, range: RangeInclusive<u32>) -> Result<()> {
    use antelope_primitives::{FcDecode, FcReader, SignedBlock};

    for data in [
        include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        )
        .as_slice(),
        include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
        )
        .as_slice(),
        include_bytes!("../../tests/fixtures/alcor_genesis_blocks_87_to_100.fc").as_slice(),
    ] {
        let mut reader = FcReader::new(data);
        while reader.remaining() > 0 {
            let start = reader.position();
            let block = SignedBlock::fc_decode(&mut reader)?;
            if range.contains(&block.block_num()) {
                log.append_raw_with_sync(
                    block.block_num(),
                    block.block_id()?,
                    &data[start..reader.position()],
                    false,
                )?;
            }
        }
    }
    log.sync_all()?;
    Ok(())
}

/// Populate a new Spring v3 archive with the published Alcor signed blocks from one
/// through `last`, including the first proper Savanna blocks at the end of the fixture.
#[cfg(test)]
pub(crate) fn write_alcor_fixture_archive(
    dir: &Path,
    genesis: &LegacySpringGenesisState,
    last: u32,
) -> Result<()> {
    ensure!(
        (1..=100).contains(&last),
        "Alcor fixture covers blocks #1 through #100"
    );
    let config = SpringBlockLogConfig::new(dir).with_genesis(&genesis.spring_genesis)?;
    append_alcor_fixture(&mut SpringBlockLog::open_rw(config)?, 1..=last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{ChainSpec, Checksum256, FcDecode, SignedBlock};
    use std::fs;

    use crate::genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis};

    fn alcor() -> LegacySpringGenesisState {
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))
                .unwrap();
        resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None).unwrap()
    }

    #[test]
    fn reads_real_signed_blocks_across_retained_segments_without_writes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let genesis = alcor();
        let mut config =
            SpringBlockLogConfig::new(dir.path()).with_genesis(&genesis.spring_genesis)?;
        config.retained_dir = "historical".into();
        config.stride = 33;
        append_alcor_fixture(&mut SpringBlockLog::open_rw(config)?, 1..=100)?;
        let original_log = fs::read(dir.path().join("blocks.log"))?;
        let original_index = fs::read(dir.path().join("blocks.index"))?;

        let archive =
            GenesisReplayArchive::open(dir.path(), Some(Path::new("historical")), &genesis)?;
        assert_eq!(archive.range(), 1..=100);
        assert_eq!(archive.last_block_num(), 100);
        let mut previous_id = Checksum256::ZERO;
        for height in archive.range() {
            let raw = archive.read_raw(height)?;
            let block = SignedBlock::from_fc_bytes_exact(&raw, "Alcor fixture")?;
            assert_eq!(block.block_num(), height);
            assert_eq!(block.signed_header.header.previous, previous_id);
            previous_id = block.block_id()?;
        }
        assert!(archive.read_raw(0).is_err());
        assert!(archive.read_raw(101).is_err());
        assert_eq!(fs::read(dir.path().join("blocks.log"))?, original_log);
        assert_eq!(fs::read(dir.path().join("blocks.index"))?, original_index);
        Ok(())
    }

    #[test]
    fn reads_both_older_spring_preambles_using_their_own_record_offsets() -> Result<()> {
        let genesis = alcor();
        let source = tempfile::tempdir()?;
        write_alcor_fixture_archive(source.path(), &genesis, 2)?;
        let source = GenesisReplayArchive::open(source.path(), None, &genesis)?;
        for version in [1u32, 2] {
            let dir = tempfile::tempdir()?;
            let mut log = version.to_le_bytes().to_vec();
            if version == 2 {
                log.extend(1u32.to_le_bytes());
            }
            log.extend(genesis.spring_genesis.to_fc_bytes()?);
            if version == 2 {
                log.extend(u64::MAX.to_le_bytes());
            }
            let mut index = Vec::new();
            for height in 1..=2 {
                let offset = (log.len() as u64).to_le_bytes();
                index.extend(offset);
                log.extend(source.read_raw(height)?);
                log.extend(offset);
            }
            fs::write(dir.path().join("blocks.log"), &log)?;
            fs::write(dir.path().join("blocks.index"), &index)?;
            let archive = GenesisReplayArchive::open(dir.path(), None, &genesis)?;
            assert_eq!(archive.range(), 1..=2);
            assert_eq!(archive.read_raw(2)?, source.read_raw(2)?);
            assert_eq!(fs::read(dir.path().join("blocks.log"))?, log);
            assert_eq!(fs::read(dir.path().join("blocks.index"))?, index);
            assert!(!dir.path().join(".antelope.lock").exists());
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_prefix_and_a_gap_between_separate_segment_directories() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let early = tempfile::tempdir()?;
        let genesis = alcor();
        let config = SpringBlockLogConfig::new(dir.path()).with_genesis(&genesis.spring_genesis)?;
        append_alcor_fixture(&mut SpringBlockLog::open_rw(config)?, 35..=40)?;
        let err = GenesisReplayArchive::open(dir.path(), None, &genesis)
            .err()
            .unwrap();
        assert!(err.to_string().contains("starts at block #35"));

        let mut config =
            SpringBlockLogConfig::new(early.path()).with_genesis(&genesis.spring_genesis)?;
        config.stride = 33;
        append_alcor_fixture(&mut SpringBlockLog::open_rw(config)?, 1..=33)?;
        let err = GenesisReplayArchive::open(dir.path(), Some(early.path()), &genesis)
            .err()
            .unwrap();
        assert!(err.to_string().contains("discontinuous"));
        Ok(())
    }

    #[test]
    fn rejects_an_archive_where_an_active_overlap_masks_a_missing_early_block() -> Result<()> {
        let source = tempfile::tempdir()?;
        let retained = tempfile::tempdir()?;
        let genesis = alcor();
        let config =
            |path: &Path| SpringBlockLogConfig::new(path).with_genesis(&genesis.spring_genesis);
        // Two sealed files cover #1 and #3. The active file also covers #3, then #4.
        // Counting four records through height four would silently miss #2 on resume.
        let mut first = config(retained.path())?;
        first.stride = 1;
        append_alcor_fixture(&mut SpringBlockLog::open_rw(first)?, 1..=1)?;
        let later = tempfile::tempdir()?;
        let mut third = config(later.path())?;
        third.stride = 3;
        append_alcor_fixture(&mut SpringBlockLog::open_rw(third)?, 3..=3)?;
        for name in ["blocks-3-3.log", "blocks-3-3.index"] {
            fs::rename(later.path().join(name), retained.path().join(name))?;
        }
        append_alcor_fixture(&mut SpringBlockLog::open_rw(config(source.path())?)?, 3..=4)?;
        let err = GenesisReplayArchive::open(source.path(), Some(retained.path()), &genesis)
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("overlaps retained segment"));
        Ok(())
    }

    #[test]
    fn rejects_writable_aliases_and_supports_a_direct_blocks_log_path() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let input = tmp.path().join("original");
        let writable = tmp.path().join("new-node");
        let retained = tmp.path().join("retained");
        let genesis = alcor();
        write_alcor_fixture_archive(&input, &genesis, 1)?;
        let source = input.join("blocks.log");
        assert_eq!(
            GenesisReplayArchive::open(&source, None, &genesis)?.last_block_num(),
            1
        );
        assert!(ensure_archive_separate(&source, None, &input.join(".")).is_err());
        assert!(ensure_archive_separate(&source, None, &input.join("child")).is_err());
        assert!(ensure_archive_separate(&source, Some(&retained), &retained).is_err());
        ensure_archive_separate(&source, Some(&retained), &writable)?;
        #[cfg(unix)]
        {
            let alias = tmp.path().join("alias");
            std::os::unix::fs::symlink(&input, &alias)?;
            assert!(ensure_archive_separate(&source, None, &alias.join("child")).is_err());
            let nested = input.join("history");
            fs::create_dir(&nested)?;
            let shortcut = tmp.path().join("archive-history");
            std::os::unix::fs::symlink(&nested, &shortcut)?;
            assert!(
                ensure_archive_separate(&source, None, &shortcut.join("../new-output")).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_chain_genesis_and_unsigned_block_one_body() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let genesis = alcor();
        write_alcor_fixture_archive(dir.path(), &genesis, 1)?;
        let mut wrong = genesis.clone();
        wrong.chain_id = Checksum256::ZERO;
        let err = GenesisReplayArchive::open(dir.path(), None, &wrong)
            .err()
            .unwrap();
        assert!(err.to_string().contains("chain ID"));
        let mut wrong = genesis.clone();
        wrong.spring_genesis.initial_timestamp_us += 1;
        let err = GenesisReplayArchive::open(dir.path(), None, &wrong)
            .err()
            .unwrap();
        assert!(err.to_string().contains("genesis preamble"));

        // A nonempty producer signature changes the body without changing the genesis block ID.
        let good = GenesisReplayArchive::open(dir.path(), None, &genesis)?;
        let mut first = SignedBlock::from_fc_bytes_exact(&good.read_raw(1)?, "block one")?;
        first.signed_header.producer_signature = WireSignature::K1([1; 65]);
        let altered = tempfile::tempdir()?;
        let config =
            SpringBlockLogConfig::new(altered.path()).with_genesis(&genesis.spring_genesis)?;
        SpringBlockLog::open_rw(config)?.append_signed_block(&first.to_fc_bytes()?)?;
        let err = GenesisReplayArchive::open(altered.path(), None, &genesis)
            .err()
            .unwrap();
        assert!(err.to_string().contains("block #1 does not match"));
        Ok(())
    }
}
