//! STAR archive bridge over [`petrel_spaces::star`].
//!
//! Uses `petrel_spaces::write_star_repo` and `petrel_spaces::read_star_repo_authenticated`
//! on the primary path. For hostile-writer recovery classification, falls back to raw
//! DAG-CBOR framing verified with `petrel_spaces::read_star_metadata` and
//! `petrel_spaces::SpaceSetHash` when a record contains an out-of-range integer (`> i64::MAX`)
//! so `labyrinth` can still classify `QuarantineReason::TimestampOutOfRange`.

use petrel_spaces::{
    Cid, Did, Nsid, RecordKey, STAR_MAGIC, STAR_VERSION, SpaceError, SpaceSetHash, Tid, Value,
    parse_space_ref, read_star_metadata, read_star_repo_authenticated as petrel_read_star_auth,
    write_star_repo as petrel_write_star,
};
use serde::Serialize;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const TAG_END: u8 = 0x00;
const TAG_RECORD: u8 = 0x01;
const HEADER_TYPE_TAG: &str = "atproto-space-repo";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StarRecordEntry {
    pub(crate) path: String,
    pub(crate) record_dagcbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStarRecord {
    pub path: String,
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub record_dagcbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStarRepo {
    pub space: String,
    pub repo: String,
    pub rev: String,
    pub data: [u8; 32],
    pub records: Vec<VerifiedStarRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StarReadError {
    MacMismatch,
    Malformed,
}

/// Write a canonical STAR v1 archive using `petrel_spaces::write_star_repo` when all
/// records fit in `petrel_core::Value` and match `data`, falling back to raw DAG-CBOR
/// framing only for tampered test records (e.g., `u64 > i64::MAX` timestamps).
pub(crate) fn write_star_repo(
    space: &str,
    repo: &str,
    rev: &str,
    data: &[u8; 32],
    entries: &[StarRecordEntry],
) -> Result<Vec<u8>, String> {
    if let (Ok(space_ref), Ok(repo_did), Ok(rev_tid)) =
        (parse_space_ref(space), Did::parse(repo), Tid::parse(rev))
    {
        let mut decoded_values: Option<Vec<(String, Value)>> =
            Some(Vec::with_capacity(entries.len()));
        let mut set_hash = SpaceSetHash::new();
        for entry in entries {
            let cid = Cid::for_dag_cbor(&entry.record_dagcbor);
            set_hash.add(&entry.path, &cid.to_string());
            if let Some(ref mut vals) = decoded_values {
                match serde_ipld_dagcbor::from_slice::<serde_json::Value>(&entry.record_dagcbor)
                    .ok()
                    .and_then(|json| {
                        let bytes = serde_json::to_vec(&json).ok()?;
                        Value::from_json_data_model(&bytes).ok()
                    }) {
                    Some(v) if matches!(v, Value::Object(_)) => {
                        vals.push((entry.path.clone(), v));
                    }
                    _ => decoded_values = None,
                }
            }
        }
        if set_hash.digest() == *data
            && let Some(vals) = decoded_values
        {
            let refs: Vec<(&str, &Value)> = vals.iter().map(|(p, v)| (p.as_str(), v)).collect();
            if let Ok(bytes) = petrel_write_star(&space_ref, &repo_did, &rev_tid, &refs) {
                return Ok(bytes);
            }
        }
    }

    write_star_repo_raw(space, repo, rev, data, entries)
}

#[derive(Serialize)]
struct RawStarHeader<'a> {
    rev: &'a str,
    ver: u64,
    #[serde(with = "serde_bytes")]
    data: &'a [u8],
    repo: &'a str,
    #[serde(rename = "$type")]
    kind: &'static str,
    space: &'a str,
}

fn write_star_repo_raw(
    space: &str,
    repo: &str,
    rev: &str,
    data: &[u8; 32],
    entries: &[StarRecordEntry],
) -> Result<Vec<u8>, String> {
    let header = RawStarHeader {
        kind: HEADER_TYPE_TAG,
        ver: 1,
        space,
        repo,
        rev,
        data: data.as_slice(),
    };
    let header_cbor =
        serde_ipld_dagcbor::to_vec(&header).map_err(|e| format!("encode STAR header: {e}"))?;
    let mut out = Vec::with_capacity(4 + 8 + header_cbor.len() + entries.len() * 64 + 1);
    out.extend_from_slice(&STAR_MAGIC);
    out.extend_from_slice(&STAR_VERSION.to_le_bytes());
    write_uvarint(header_cbor.len() as u64, &mut out);
    out.extend_from_slice(&header_cbor);
    for entry in entries {
        out.push(TAG_RECORD);
        write_uvarint(entry.path.len() as u64, &mut out);
        out.extend_from_slice(entry.path.as_bytes());
        write_uvarint(entry.record_dagcbor.len() as u64, &mut out);
        out.extend_from_slice(&entry.record_dagcbor);
    }
    out.push(TAG_END);
    Ok(out)
}

/// Decode and authenticate a STAR v1 archive against commit MAC expectations via
/// `petrel_spaces::read_star_repo_authenticated`, falling back to raw CBOR framing
/// only when a record contains an out-of-range integer (`SpaceError::InvalidCbor`) so
/// recovery can still classify `TimestampOutOfRange`.
pub(crate) fn read_star_repo_authenticated(
    bytes: &[u8],
    expected_space: &str,
    expected_repo: &str,
    expected_rev: &Tid,
    expected_data: &[u8; 32],
    max_archive_bytes: usize,
) -> Result<ParsedStarRepo, StarReadError> {
    let space_ref = parse_space_ref(expected_space).map_err(|_| StarReadError::Malformed)?;
    let repo_did = Did::parse(expected_repo).map_err(|_| StarReadError::Malformed)?;

    match petrel_read_star_auth(
        bytes,
        &space_ref,
        Some(&repo_did),
        Some(expected_rev),
        Some(expected_data),
        max_archive_bytes,
    ) {
        Ok(repo) => Ok(ParsedStarRepo {
            space: repo.metadata.space.as_str().to_owned(),
            repo: repo.metadata.repo.as_str().to_owned(),
            rev: repo.metadata.rev.as_str().to_owned(),
            data: repo.metadata.data,
            records: repo
                .records
                .into_iter()
                .map(|rec| VerifiedStarRecord {
                    path: rec.path,
                    collection: rec.collection.as_str().to_owned(),
                    rkey: rec.rkey.as_str().to_owned(),
                    cid: rec.cid.to_string(),
                    record_dagcbor: rec.cbor,
                })
                .collect(),
        }),
        Err(SpaceError::DataHashMismatch { .. }) => Err(StarReadError::MacMismatch),
        Err(SpaceError::InvalidArchive(msg))
            if msg.contains("rev mismatch")
                || msg.contains("space mismatch")
                || msg.contains("repo mismatch") =>
        {
            Err(StarReadError::MacMismatch)
        }
        Err(SpaceError::InvalidCbor(_)) => read_star_repo_raw_fallback(
            bytes,
            &space_ref,
            &repo_did,
            expected_rev,
            expected_data,
            max_archive_bytes,
        ),
        Err(_) => Err(StarReadError::Malformed),
    }
}

fn read_star_repo_raw_fallback(
    bytes: &[u8],
    expected_space: &petrel_spaces::SpaceRef,
    expected_repo: &Did,
    expected_rev: &Tid,
    expected_data: &[u8; 32],
    max_archive_bytes: usize,
) -> Result<ParsedStarRepo, StarReadError> {
    if bytes.len() > max_archive_bytes {
        return Err(StarReadError::Malformed);
    }
    let metadata = read_star_metadata(bytes).map_err(|_| StarReadError::Malformed)?;
    if &metadata.space != expected_space
        || &metadata.repo != expected_repo
        || &metadata.rev != expected_rev
        || &metadata.data != expected_data
    {
        return Err(StarReadError::MacMismatch);
    }

    let mut cursor = 4usize;
    let header_len = read_uvarint_usize(bytes, &mut cursor)?;
    if header_len > MAX_HEADER_BYTES {
        return Err(StarReadError::Malformed);
    }
    let _ = take_slice(bytes, &mut cursor, header_len)?;

    let mut records = Vec::new();
    let mut set_hash = SpaceSetHash::new();

    loop {
        let tag = *bytes.get(cursor).ok_or(StarReadError::Malformed)?;
        cursor += 1;
        match tag {
            TAG_END => {
                if cursor != bytes.len() {
                    return Err(StarReadError::Malformed);
                }
                break;
            }
            TAG_RECORD => {
                let path_len = read_uvarint_usize(bytes, &mut cursor)?;
                if path_len > MAX_PATH_BYTES {
                    return Err(StarReadError::Malformed);
                }
                let path_bytes = take_slice(bytes, &mut cursor, path_len)?;
                let path = std::str::from_utf8(path_bytes)
                    .map_err(|_| StarReadError::Malformed)?
                    .to_owned();
                let (collection, rkey) = parse_record_path(&path)?;
                if records
                    .last()
                    .is_some_and(|prev: &VerifiedStarRecord| prev.path >= path)
                {
                    return Err(StarReadError::Malformed);
                }
                let cbor_len = read_uvarint_usize(bytes, &mut cursor)?;
                if cbor_len > MAX_RECORD_BYTES {
                    return Err(StarReadError::Malformed);
                }
                let cbor_bytes = take_slice(bytes, &mut cursor, cbor_len)?.to_vec();
                // Verify the record is valid CBOR (allowing u64 > i64::MAX for timestamp
                // quarantine classification).
                let _: serde::de::IgnoredAny = serde_ipld_dagcbor::from_slice(&cbor_bytes)
                    .map_err(|_| StarReadError::Malformed)?;
                let cid = Cid::for_dag_cbor(&cbor_bytes);
                set_hash.add(&path, &cid.to_string());
                records.push(VerifiedStarRecord {
                    path,
                    collection,
                    rkey,
                    cid: cid.to_string(),
                    record_dagcbor: cbor_bytes,
                });
            }
            _ => return Err(StarReadError::Malformed),
        }
    }

    if set_hash.digest() != metadata.data {
        return Err(StarReadError::MacMismatch);
    }

    Ok(ParsedStarRepo {
        space: metadata.space.as_str().to_owned(),
        repo: metadata.repo.as_str().to_owned(),
        rev: metadata.rev.as_str().to_owned(),
        data: metadata.data,
        records,
    })
}

fn parse_record_path(path: &str) -> Result<(String, String), StarReadError> {
    let mut parts = path.split('/');
    let col = parts.next().ok_or(StarReadError::Malformed)?;
    let rkey = parts.next().ok_or(StarReadError::Malformed)?;
    if parts.next().is_some() {
        return Err(StarReadError::Malformed);
    }
    let _ = Nsid::parse(col).map_err(|_| StarReadError::Malformed)?;
    let _ = RecordKey::parse(rkey).map_err(|_| StarReadError::Malformed)?;
    Ok((col.to_owned(), rkey.to_owned()))
}

fn write_uvarint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        let low = u8::try_from(n & 0x7f).unwrap_or(0);
        out.push(low | 0x80);
        n >>= 7;
    }
    out.push(u8::try_from(n & 0x7f).unwrap_or(0));
}

fn read_uvarint_usize(bytes: &[u8], cursor: &mut usize) -> Result<usize, StarReadError> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    for idx in 0..10 {
        let byte = *bytes.get(*cursor).ok_or(StarReadError::Malformed)?;
        *cursor += 1;
        if idx == 9 && byte > 1 {
            return Err(StarReadError::Malformed);
        }
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            if idx > 0 && byte == 0 {
                return Err(StarReadError::Malformed);
            }
            return usize::try_from(value).map_err(|_| StarReadError::Malformed);
        }
        shift += 7;
    }
    Err(StarReadError::Malformed)
}

fn take_slice<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], StarReadError> {
    let end = cursor.checked_add(len).ok_or(StarReadError::Malformed)?;
    let slice = bytes.get(*cursor..end).ok_or(StarReadError::Malformed)?;
    *cursor = end;
    Ok(slice)
}
