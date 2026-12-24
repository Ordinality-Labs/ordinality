use postgres::Row;
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;

use crate::{
    check_record, decode_u64, JournalEntry, JournalSnapshot, PgHostedStore, StateSnapshot, CORRUPT,
};

pub(crate) const LOAD_JOURNAL_FROM_SQL: &str = "SELECT sequence,payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 AND sequence >= $3 ORDER BY sequence ASC";

fn decode_journal_snapshot(
    head_row: Option<Row>,
    entry_rows: Vec<Row>,
) -> Result<Option<JournalSnapshot>, StorageFailure> {
    let Some(head_row) = head_row else {
        return if entry_rows.is_empty() {
            Ok(None)
        } else {
            Err(CORRUPT)
        };
    };
    let head = StateSnapshot {
        revision: decode_u64(&head_row.get::<_, Vec<u8>>(0))?,
        fence: FenceToken::new(decode_u64(&head_row.get::<_, Vec<u8>>(1))?),
        bytes: head_row.get(2),
    };
    let mut entries = Vec::with_capacity(entry_rows.len());
    for row in entry_rows {
        entries.push(JournalEntry {
            sequence: decode_u64(&row.get::<_, Vec<u8>>(0))?,
            payload: row.get(1),
        });
    }
    Ok(Some(JournalSnapshot { head, entries }))
}

impl PgHostedStore {
    pub(crate) fn load_journal_impl(
        &mut self,
        subject: &[u8],
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        check_record(subject)?;
        let mut fresh = self.checkout()?;
        let head_row = fresh.query_opt(
            "SELECT revision,fence,state FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2",
            &[&&self.scope_key[..], &subject],
        )?;
        let entry_rows = fresh.query(
            "SELECT sequence,payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 ORDER BY sequence ASC",
            &[&&self.scope_key[..], &subject],
        )?;
        decode_journal_snapshot(head_row, entry_rows)
    }

    pub(crate) fn load_journal_from_impl(
        &mut self,
        subject: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        check_record(subject)?;
        let min_seq_bytes = min_sequence.to_be_bytes();
        let mut fresh = self.checkout()?;
        let mut tx = fresh.begin_repeatable_read_only(self.config.statement_timeout)?;
        let head_row = tx.query_opt(
            "SELECT revision,fence,state FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2",
            &[&&self.scope_key[..], &subject],
        )?;
        let entry_rows = tx.query(
            LOAD_JOURNAL_FROM_SQL,
            &[&&self.scope_key[..], &subject, &&min_seq_bytes[..]],
        )?;
        tx.commit()?;
        decode_journal_snapshot(head_row, entry_rows)
    }
}
