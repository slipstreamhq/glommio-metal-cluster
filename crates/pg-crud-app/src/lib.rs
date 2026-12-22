//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` PostgreSQL CRUD REST
//! service written exclusively against [`pg_client_core::portable::SqlExecutor`].
//!
//! Notice what this crate does **not** import:
//! - No `actor-core`
//! - No `raft-fsm`, `swim-gossip`, or `tablet-topology`
//! - No `tokio`, `glommio`, or `glommio-metal-*`
//!
//! The exact same async CRUD handlers run unchanged on:
//! - Tokio (`pg_client_tokio::Client` via `SqlExecutor`)
//! - Linux `io_uring` Glommio (`glommio_postgres::Client` via `SqlExecutor`)
//! - Bare-metal zero-Linux UEFI (`glommio_metal_node::pg::MetalPgClient` via `SqlExecutor`)

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write as _;

use pg_client_core::portable::{PgParam, PgRow, PgWireError, SqlExecutor};

/// HTTP response produced by [`handle_http_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgCrudResponse {
    /// HTTP status line suffix (for example `"200 OK"`, `"201 Created"`, `"404 Not Found"`).
    pub status: &'static str,
    /// MIME content type.
    pub content_type: &'static str,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl PgCrudResponse {
    fn json(status: &'static str, body: String) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.into_bytes(),
        }
    }

    fn err(status: &'static str, msg: &str) -> Self {
        let mut out = String::from("{\"error\":\"");
        push_json_escaped(&mut out, msg);
        out.push_str("\"}");
        Self::json(status, out)
    }
}

/// Ensures the `metal_items` table exists in PostgreSQL.
pub async fn ensure_schema(exec: &mut impl SqlExecutor) -> Result<(), PgWireError> {
    exec.batch_execute(
        "CREATE TABLE IF NOT EXISTS metal_items (\
            id BIGSERIAL PRIMARY KEY, \
            name TEXT NOT NULL, \
            qty BIGINT NOT NULL DEFAULT 1\
        )",
    )
    .await
}

/// Dispatches an HTTP CRUD request against PostgreSQL via any [`SqlExecutor`].
///
/// Supported routes:
/// - `GET /` — service descriptor
/// - `GET /health` — live PostgreSQL health probe (`SELECT 1`)
/// - `GET /items` — list all items ordered by `id`
/// - `POST /items` — create item (`{"name":"...","qty":1}` or plain text name)
/// - `GET /items/<id>` — fetch a single item
/// - `PUT /items/<id>` — update item name and qty
/// - `DELETE /items/<id>` — delete item
pub async fn handle_http_request(
    exec: &mut impl SqlExecutor,
    method: &str,
    path: &str,
    body: &[u8],
) -> PgCrudResponse {
    let clean_path = path.split('?').next().unwrap_or(path);
    match (method, clean_path) {
        ("GET", "/") => PgCrudResponse::json(
            "200 OK",
            String::from(
                "{\"service\":\"glommio-metal-pg-crud\",\"framework\":\"none\",\
                 \"endpoints\":[\"GET /health\",\"GET /items\",\"POST /items\",\
                 \"GET /items/<id>\",\"PUT /items/<id>\",\"DELETE /items/<id>\"]}",
            ),
        ),
        ("GET", "/health") => match exec.query_one("SELECT 1", &[]).await {
            Ok(_) => PgCrudResponse::json("200 OK", String::from("{\"ok\":true,\"db\":\"connected\"}")),
            Err(err) => PgCrudResponse::err("503 Service Unavailable", &format!("{err}")),
        },
        ("GET", "/items") => match exec
            .query("SELECT id, name, qty FROM metal_items ORDER BY id ASC", &[])
            .await
        {
            Ok(rows) => {
                let mut out = String::from("[");
                for (i, row) in rows.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    match format_item_json(row) {
                        Ok(obj) => out.push_str(&obj),
                        Err(err) => {
                            return PgCrudResponse::err("500 Internal Server Error", &format!("{err}"));
                        }
                    }
                }
                out.push(']');
                PgCrudResponse::json("200 OK", out)
            }
            Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
        },
        ("POST", "/items") => {
            let Ok(text) = core::str::from_utf8(body) else {
                return PgCrudResponse::err("400 Bad Request", "request body must be UTF-8");
            };
            let (name, qty) = parse_item_payload(text);
            if name.is_empty() {
                return PgCrudResponse::err("400 Bad Request", "item name is required");
            }
            match exec
                .query_one(
                    "INSERT INTO metal_items (name, qty) VALUES ($1, $2) RETURNING id, name, qty",
                    &[PgParam::Text(&name), PgParam::Int8(qty)],
                )
                .await
            {
                Ok(row) => match format_item_json(&row) {
                    Ok(obj) => PgCrudResponse::json("201 Created", obj),
                    Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
                },
                Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
            }
        }
        _ => {
            if let Some(id_str) = clean_path.strip_prefix("/items/") {
                let Ok(id) = id_str.parse::<i64>() else {
                    return PgCrudResponse::err("400 Bad Request", "invalid numeric item id");
                };
                return handle_item_by_id(exec, method, id, body).await;
            }
            PgCrudResponse::err("404 Not Found", "route not found")
        }
    }
}

async fn handle_item_by_id(
    exec: &mut impl SqlExecutor,
    method: &str,
    id: i64,
    body: &[u8],
) -> PgCrudResponse {
    match method {
        "GET" => match exec
            .query_opt(
                "SELECT id, name, qty FROM metal_items WHERE id = $1",
                &[PgParam::Int8(id)],
            )
            .await
        {
            Ok(Some(row)) => match format_item_json(&row) {
                Ok(obj) => PgCrudResponse::json("200 OK", obj),
                Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
            },
            Ok(None) => PgCrudResponse::err("404 Not Found", "item not found"),
            Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
        },
        "PUT" => {
            let Ok(text) = core::str::from_utf8(body) else {
                return PgCrudResponse::err("400 Bad Request", "request body must be UTF-8");
            };
            let (name, qty) = parse_item_payload(text);
            if name.is_empty() {
                return PgCrudResponse::err("400 Bad Request", "item name is required");
            }
            match exec
                .query_opt(
                    "UPDATE metal_items SET name = $1, qty = $2 WHERE id = $3 RETURNING id, name, qty",
                    &[PgParam::Text(&name), PgParam::Int8(qty), PgParam::Int8(id)],
                )
                .await
            {
                Ok(Some(row)) => match format_item_json(&row) {
                    Ok(obj) => PgCrudResponse::json("200 OK", obj),
                    Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
                },
                Ok(None) => PgCrudResponse::err("404 Not Found", "item not found"),
                Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
            }
        }
        "DELETE" => match exec
            .execute("DELETE FROM metal_items WHERE id = $1", &[PgParam::Int8(id)])
            .await
        {
            Ok(0) => PgCrudResponse::err("404 Not Found", "item not found"),
            Ok(_) => PgCrudResponse::json("200 OK", format!("{{\"deleted\":true,\"id\":{id}}}")),
            Err(err) => PgCrudResponse::err("500 Internal Server Error", &format!("{err}")),
        },
        _ => PgCrudResponse::err("405 Method Not Allowed", "method not allowed"),
    }
}

fn format_item_json(row: &PgRow) -> Result<String, PgWireError> {
    let id = row.get_i64(0)?;
    let name = row.get_str(1)?;
    let qty = row.get_i64(2)?;
    let mut out = String::with_capacity(name.len() + 48);
    let _ = write!(out, "{{\"id\":{id},\"name\":\"");
    push_json_escaped(&mut out, name);
    let _ = write!(out, "\",\"qty\":{qty}}}");
    Ok(out)
}

fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn parse_item_payload(raw: &str) -> (String, i64) {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let name = extract_json_string(trimmed, "name").unwrap_or_default();
        let qty = extract_json_i64(trimmed, "qty").unwrap_or(1);
        (name, qty)
    } else {
        (String::from(trimmed), 1)
    }
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let body = after.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Some(out);
        }
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    None
}

fn extract_json_i64(json: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let end = after
        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
        .unwrap_or(after.len());
    after[..end].parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::BTreeMap, string::ToString, vec};
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use pg_client_core::portable::{PgColumn, oid};

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("mock future yielded Pending"),
        }
    }

    #[derive(Default)]
    struct MockItemDb {
        schema_created: bool,
        next_id: i64,
        rows: BTreeMap<i64, (String, i64)>,
    }

    impl MockItemDb {
        fn make_row(id: i64, name: &str, qty: i64) -> PgRow {
            PgRow::new(
                vec![
                    PgColumn { name: String::from("id"), type_oid: oid::INT8, format_code: 0 },
                    PgColumn { name: String::from("name"), type_oid: oid::TEXT, format_code: 0 },
                    PgColumn { name: String::from("qty"), type_oid: oid::INT8, format_code: 0 },
                ],
                vec![
                    Some(id.to_string().into_bytes()),
                    Some(name.as_bytes().to_vec()),
                    Some(qty.to_string().into_bytes()),
                ],
            )
            .unwrap()
        }
    }

    impl SqlExecutor for MockItemDb {
        async fn batch_execute(&mut self, sql: &str) -> Result<(), PgWireError> {
            assert!(sql.contains("CREATE TABLE IF NOT EXISTS metal_items"));
            self.schema_created = true;
            Ok(())
        }

        async fn query(
            &mut self,
            sql: &str,
            params: &[PgParam<'_>],
        ) -> Result<Vec<PgRow>, PgWireError> {
            if sql == "SELECT 1" {
                return Ok(vec![
                    PgRow::new(
                        vec![PgColumn {
                            name: String::from("?column?"),
                            type_oid: oid::INT4,
                            format_code: 0,
                        }],
                        vec![Some(b"1".to_vec())],
                    )
                    .unwrap(),
                ]);
            }
            if sql.starts_with("INSERT INTO metal_items") {
                let PgParam::Text(name) = params[0] else {
                    panic!("expected text");
                };
                let PgParam::Int8(qty) = params[1] else {
                    panic!("expected int8");
                };
                self.next_id += 1;
                let id = self.next_id;
                self.rows.insert(id, (String::from(name), qty));
                return Ok(vec![Self::make_row(id, name, qty)]);
            }
            if sql.starts_with("SELECT id, name, qty FROM metal_items ORDER") {
                return Ok(self
                    .rows
                    .iter()
                    .map(|(&id, (name, qty))| Self::make_row(id, name, *qty))
                    .collect());
            }
            if sql.starts_with("SELECT id, name, qty FROM metal_items WHERE") {
                let PgParam::Int8(id) = params[0] else {
                    panic!("expected id");
                };
                return Ok(self
                    .rows
                    .get(&id)
                    .map(|(n, q)| Self::make_row(id, n, *q))
                    .into_iter()
                    .collect());
            }
            if sql.starts_with("UPDATE metal_items") {
                let PgParam::Text(name) = params[0] else {
                    panic!("expected name");
                };
                let PgParam::Int8(qty) = params[1] else {
                    panic!("expected qty");
                };
                let PgParam::Int8(id) = params[2] else {
                    panic!("expected id");
                };
                if let Some(entry) = self.rows.get_mut(&id) {
                    *entry = (String::from(name), qty);
                    return Ok(vec![Self::make_row(id, name, qty)]);
                }
                return Ok(Vec::new());
            }
            panic!("unexpected SQL: {sql}");
        }

        async fn execute(
            &mut self,
            sql: &str,
            params: &[PgParam<'_>],
        ) -> Result<u64, PgWireError> {
            assert!(sql.starts_with("DELETE FROM metal_items"));
            let PgParam::Int8(id) = params[0] else {
                panic!("expected id");
            };
            Ok(u64::from(self.rows.remove(&id).is_some()))
        }
    }

    #[test]
    fn full_crud_lifecycle_over_no_std_sql_executor() {
        let mut db = MockItemDb::default();
        block_on_ready(async {
            ensure_schema(&mut db).await.unwrap();
            assert!(db.schema_created);

            let h = handle_http_request(&mut db, "GET", "/health", &[]).await;
            assert_eq!(h.status, "200 OK");

            let created = handle_http_request(
                &mut db,
                "POST",
                "/items",
                br#"{"name":"nitro-nic","qty":4}"#,
            )
            .await;
            assert_eq!(created.status, "201 Created");
            assert_eq!(
                core::str::from_utf8(&created.body).unwrap(),
                r#"{"id":1,"name":"nitro-nic","qty":4}"#
            );

            let list = handle_http_request(&mut db, "GET", "/items", &[]).await;
            assert_eq!(list.status, "200 OK");
            assert!(core::str::from_utf8(&list.body).unwrap().contains("nitro-nic"));

            let updated = handle_http_request(
                &mut db,
                "PUT",
                "/items/1",
                br#"{"name":"nitro-ena-v2","qty":8}"#,
            )
            .await;
            assert_eq!(updated.status, "200 OK");
            assert_eq!(
                core::str::from_utf8(&updated.body).unwrap(),
                r#"{"id":1,"name":"nitro-ena-v2","qty":8}"#
            );

            let del = handle_http_request(&mut db, "DELETE", "/items/1", &[]).await;
            assert_eq!(del.status, "200 OK");
            let missing = handle_http_request(&mut db, "GET", "/items/1", &[]).await;
            assert_eq!(missing.status, "404 Not Found");
        });
    }
}
