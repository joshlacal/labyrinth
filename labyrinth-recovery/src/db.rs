use crate::{RecoveryError, Result};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

fn default_reader_pool_size() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(4, 16)
}

#[derive(Clone)]
struct ReaderPool {
    conns: Arc<Mutex<Vec<Connection>>>,
    sem: Arc<Semaphore>,
}

struct PooledReader {
    conn: Option<Connection>,
    conns: Arc<Mutex<Vec<Connection>>>,
    _permit: OwnedSemaphorePermit,
}

impl PooledReader {
    fn as_ref(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("pooled reader connection missing")
    }
}

impl Drop for PooledReader {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.conns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(conn);
        }
    }
}

/// Split SQLite pool: one serialized writer connection (`synchronous = FULL`) plus a bounded pool
/// of read-only WAL connections for file-backed databases, falling back to a single connection for
/// `:memory:`.
#[derive(Clone)]
pub(crate) struct DbPool {
    writer: Arc<Mutex<Connection>>,
    write_sem: Arc<Semaphore>,
    readers: Option<ReaderPool>,
}

impl DbPool {
    pub(crate) fn open(
        db_path: Option<&Path>,
        init_writer: impl FnOnce(&mut Connection) -> Result<()>,
    ) -> Result<Self> {
        let file_path = match db_path {
            Some(path) if path != Path::new(":memory:") => Some(path),
            _ => None,
        };

        let mut writer = match file_path {
            Some(path) => {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                let conn = Connection::open_with_flags(path, flags)?;
                conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
                conn.pragma_update(None, "journal_mode", "WAL")?;
                conn.pragma_update(None, "synchronous", "FULL")?;
                conn
            }
            None => {
                let conn = Connection::open_in_memory()?;
                conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
                conn.pragma_update(None, "journal_mode", "WAL")?;
                conn.pragma_update(None, "synchronous", "FULL")?;
                conn
            }
        };

        init_writer(&mut writer)?;

        let readers = match file_path {
            Some(path) => {
                let pool_size = default_reader_pool_size();
                let mut conns = Vec::with_capacity(pool_size);
                for _ in 0..pool_size {
                    conns.push(open_reader_connection(path)?);
                }
                Some(ReaderPool {
                    conns: Arc::new(Mutex::new(conns)),
                    sem: Arc::new(Semaphore::new(pool_size)),
                })
            }
            None => None,
        };

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            write_sem: Arc::new(Semaphore::new(1)),
            readers,
        })
    }

    pub(crate) async fn read<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        if let Some(readers) = &self.readers {
            let permit = readers
                .sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| RecoveryError::internal())?;
            let conns = Arc::clone(&readers.conns);
            tokio::task::spawn_blocking(move || {
                let conn = conns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pop()
                    .ok_or_else(RecoveryError::internal)?;
                let guard = PooledReader {
                    conn: Some(conn),
                    conns,
                    _permit: permit,
                };
                f(guard.as_ref())
            })
            .await
            .map_err(|_| RecoveryError::internal())?
        } else {
            let permit = self
                .write_sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| RecoveryError::internal())?;
            let writer = Arc::clone(&self.writer);
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let conn = writer.lock().map_err(|_| RecoveryError::internal())?;
                f(&conn)
            })
            .await
            .map_err(|_| RecoveryError::internal())?
        }
    }

    pub(crate) async fn write<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let permit = self
            .write_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RecoveryError::internal())?;
        let writer = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut conn = writer.lock().map_err(|_| RecoveryError::internal())?;
            f(&mut conn)
        })
        .await
        .map_err(|_| RecoveryError::internal())?
    }

    #[cfg(test)]
    pub(crate) fn writer_lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.writer.lock().expect("recovery writer mutex poisoned")
    }

    #[cfg(test)]
    pub(crate) fn reader_count(&self) -> usize {
        self.readers.as_ref().map_or(0, |r| {
            r.conns.lock().unwrap_or_else(|e| e.into_inner()).len()
        })
    }
}

fn open_reader_connection(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "query_only", "ON")?;
    Ok(conn)
}
