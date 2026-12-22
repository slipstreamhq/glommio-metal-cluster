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

pub use http1_core::HttpResponse as PgCrudResponse;
use pg_client_core::portable::{PgParam, PgRow, PgWireError, SqlExecutor};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct ItemJson {
    id: i64,
    name: String,
    qty: i64,
}

#[derive(Deserialize)]
struct ItemPayload {
    #[serde(default)]
    name: String,
    #[serde(default = "default_qty")]
    qty: i64,
}

const fn default_qty() -> i64 {
    1
}

#[derive(Serialize)]
struct DeletedJson {
    deleted: bool,
    id: i64,
}

fn json_ok<T: Serialize>(status: &'static str, value: &T) -> PgCrudResponse {
    match serde_json::to_vec(value) {
        Ok(body) => PgCrudResponse::json(status, body),
        Err(err) => PgCrudResponse::internal_error(&format!("json serialize error: {err}")),
    }
}

fn row_to_item(row: &PgRow) -> Result<ItemJson, PgWireError> {
    Ok(ItemJson {
        id: row.get_i64(0)?,
        name: String::from(row.get_str(1)?),
        qty: row.get_i64(2)?,
    })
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
            Err(err) => PgCrudResponse::service_unavailable(&format!("{err}")),
        },
        ("GET", "/items") => match exec
            .query("SELECT id, name, qty FROM metal_items ORDER BY id ASC", &[])
            .await
        {
            Ok(rows) => {
                let mut items = Vec::with_capacity(rows.len());
                for row in &rows {
                    match row_to_item(row) {
                        Ok(item) => items.push(item),
                        Err(err) => return PgCrudResponse::internal_error(&format!("{err}")),
                    }
                }
                json_ok("200 OK", &items)
            }
            Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
        },
        ("POST", "/items") => {
            let Ok(text) = core::str::from_utf8(body) else {
                return PgCrudResponse::bad_request("request body must be UTF-8");
            };
            let (name, qty) = parse_item_payload(text);
            if name.is_empty() {
                return PgCrudResponse::bad_request("item name is required");
            }
            match exec
                .query_one(
                    "INSERT INTO metal_items (name, qty) VALUES ($1, $2) RETURNING id, name, qty",
                    &[PgParam::Text(&name), PgParam::Int8(qty)],
                )
                .await
            {
                Ok(row) => match row_to_item(&row) {
                    Ok(item) => json_ok("201 Created", &item),
                    Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
                },
                Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
            }
        }
        _ => {
            if let Some(id_str) = clean_path.strip_prefix("/items/") {
                let Ok(id) = id_str.parse::<i64>() else {
                    return PgCrudResponse::bad_request("invalid numeric item id");
                };
                return handle_item_by_id(exec, method, id, body).await;
            }
            PgCrudResponse::not_found("route not found")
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
            Ok(Some(row)) => match row_to_item(&row) {
                Ok(item) => json_ok("200 OK", &item),
                Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
            },
            Ok(None) => PgCrudResponse::not_found("item not found"),
            Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
        },
        "PUT" => {
            let Ok(text) = core::str::from_utf8(body) else {
                return PgCrudResponse::bad_request("request body must be UTF-8");
            };
            let (name, qty) = parse_item_payload(text);
            if name.is_empty() {
                return PgCrudResponse::bad_request("item name is required");
            }
            match exec
                .query_opt(
                    "UPDATE metal_items SET name = $1, qty = $2 WHERE id = $3 RETURNING id, name, qty",
                    &[PgParam::Text(&name), PgParam::Int8(qty), PgParam::Int8(id)],
                )
                .await
            {
                Ok(Some(row)) => match row_to_item(&row) {
                    Ok(item) => json_ok("200 OK", &item),
                    Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
                },
                Ok(None) => PgCrudResponse::not_found("item not found"),
                Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
            }
        }
        "DELETE" => match exec
            .execute("DELETE FROM metal_items WHERE id = $1", &[PgParam::Int8(id)])
            .await
        {
            Ok(0) => PgCrudResponse::not_found("item not found"),
            Ok(_) => json_ok("200 OK", &DeletedJson { deleted: true, id }),
            Err(err) => PgCrudResponse::internal_error(&format!("{err}")),
        },
        _ => PgCrudResponse::method_not_allowed(),
    }
}

fn parse_item_payload(raw: &str) -> (String, i64) {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        match serde_json::from_str::<ItemPayload>(trimmed) {
            Ok(p) => (p.name, p.qty),
            Err(_) => (String::new(), 1),
        }
    } else {
        (String::from(trimmed), 1)
    }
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
