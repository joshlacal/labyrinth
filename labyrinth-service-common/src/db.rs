use std::marker::PhantomData;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ServiceCommonError;

pub const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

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
pub struct DbPool<E = ServiceCommonError> {
    writer: Arc<Mutex<Connection>>,
    write_sem: Arc<Semaphore>,
    readers: Option<ReaderPool>,
    _error: PhantomData<fn() -> E>,
}

impl<E> Clone for DbPool<E> {
    fn clone(&self) -> Self {
        Self {
            writer: Arc::clone(&self.writer),
            write_sem: Arc::clone(&self.write_sem),
            readers: self.readers.clone(),
            _error: PhantomData,
        }
    }
}

impl<E> DbPool<E>
where
    E: From<ServiceCommonError>,
{
    pub fn open(
        db_path: Option<&Path>,
        init_writer: impl FnOnce(&mut Connection) -> Result<(), E>,
    ) -> Result<Self, E> {
        let file_path = match db_path {
            Some(path) if path != Path::new(":memory:") => Some(path),
            _ => None,
        };

        let mut writer = match file_path {
            Some(path) => {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(ServiceCommonError::from)?;
                }
                let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                let conn =
                    Connection::open_with_flags(path, flags).map_err(ServiceCommonError::from)?;
                conn.busy_timeout(SQLITE_BUSY_TIMEOUT)
                    .map_err(ServiceCommonError::from)?;
                conn.pragma_update(None, "journal_mode", "WAL")
                    .map_err(ServiceCommonError::from)?;
                conn.pragma_update(None, "synchronous", "FULL")
                    .map_err(ServiceCommonError::from)?;
                conn
            }
            None => {
                let conn = Connection::open_in_memory().map_err(ServiceCommonError::from)?;
                conn.busy_timeout(SQLITE_BUSY_TIMEOUT)
                    .map_err(ServiceCommonError::from)?;
                conn.pragma_update(None, "journal_mode", "WAL")
                    .map_err(ServiceCommonError::from)?;
                conn.pragma_update(None, "synchronous", "FULL")
                    .map_err(ServiceCommonError::from)?;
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
            _error: PhantomData,
        })
    }

    pub async fn read<T, F>(&self, f: F) -> Result<T, E>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, E> + Send + 'static,
    {
        if let Some(readers) = &self.readers {
            let permit = readers
                .sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| E::from(ServiceCommonError::Internal))?;
            let conns = Arc::clone(&readers.conns);
            tokio::task::spawn_blocking(move || {
                let conn = conns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pop()
                    .ok_or_else(|| E::from(ServiceCommonError::Internal))?;
                let guard = PooledReader {
                    conn: Some(conn),
                    conns,
                    _permit: permit,
                };
                f(guard.as_ref())
            })
            .await
            .map_err(|_| E::from(ServiceCommonError::Internal))?
        } else {
            let permit = self
                .write_sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| E::from(ServiceCommonError::Internal))?;
            let writer = Arc::clone(&self.writer);
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let conn = writer
                    .lock()
                    .map_err(|_| E::from(ServiceCommonError::Internal))?;
                f(&conn)
            })
            .await
            .map_err(|_| E::from(ServiceCommonError::Internal))?
        }
    }

    pub async fn write<T, F>(&self, f: F) -> Result<T, E>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, E> + Send + 'static,
    {
        let permit = self
            .write_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| E::from(ServiceCommonError::Internal))?;
        let writer = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut conn = writer
                .lock()
                .map_err(|_| E::from(ServiceCommonError::Internal))?;
            f(&mut conn)
        })
        .await
        .map_err(|_| E::from(ServiceCommonError::Internal))?
    }
}

impl<E> DbPool<E> {
    #[cfg(any(test, feature = "test-support"))]
    pub fn writer_lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.writer.lock().expect("db writer mutex poisoned")
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reader_count(&self) -> usize {
        self.readers.as_ref().map_or(0, |r| {
            r.conns.lock().unwrap_or_else(|e| e.into_inner()).len()
        })
    }
}

pub fn open_reader_connection(path: &Path) -> Result<Connection, ServiceCommonError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "query_only", "ON")?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::DbPool;
    use crate::ServiceCommonError;

    #[tokio::test]
    async fn file_backed_pool_uses_wal_full_sync_and_read_only_readers() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let pool = DbPool::<ServiceCommonError>::open(Some(&db_path), |conn| {
            conn.execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);")?;
            Ok(())
        })
        .unwrap();

        assert!(pool.reader_count() >= 4);
        {
            let conn = pool.writer_lock();
            let sync: i64 = conn
                .pragma_query_value(None, "synchronous", |r| r.get(0))
                .unwrap();
            assert_eq!(sync, 2, "writer must preserve PRAGMA synchronous = FULL");
        }

        pool.write(|conn| {
            conn.execute("INSERT INTO items (id, val) VALUES (1, 'ok')", [])?;
            Ok(())
        })
        .await
        .unwrap();

        let val: String = pool
            .read(
                |conn| Ok(conn.query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))?),
            )
            .await
            .unwrap();
        assert_eq!(val, "ok");

        // Readers must reject writes (query_only = ON).
        let write_via_reader = pool
            .read(|conn| {
                conn.execute("INSERT INTO items (id, val) VALUES (2, 'bad')", [])?;
                Ok(())
            })
            .await;
        assert!(write_via_reader.is_err());
    }

    #[tokio::test]
    async fn memory_pool_has_zero_readers() {
        let pool = DbPool::<ServiceCommonError>::open(None, |conn| {
            conn.execute_batch("CREATE TABLE t (x INTEGER);")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(pool.reader_count(), 0);
    }
}
