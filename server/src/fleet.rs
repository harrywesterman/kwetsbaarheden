use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use chrono::{Days, Timelike, Utc};
use chrono_tz::Europe::Amsterdam;
use kwetsbaarhedenserver::protocol::{
    DailyCounts, DeviceList, FLEET_TREND_DAYS, Finding, FindingDetails, HostSummary, ImportStatus,
    Operation, Overview, Request, Responsibility, Solution, Version,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::jamf::{self, Jamf};
use crate::qualys::{Details, Detection, Host, Qualys};
use crate::settings::RemediationHours;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Device,
    Admin,
}

#[derive(Clone)]
struct Store {
    db: PathBuf,
    solutions: PathBuf,
    remediation_hours: RemediationHours,
}

pub struct Fleet {
    store: Store,
    qualys: Qualys,
    jamf: Option<Jamf>,
    running: AtomicBool,
}

struct Import {
    hosts: Vec<Host>,
    detections: BTreeMap<u64, Vec<Detection>>,
    knowledge: BTreeMap<u64, Details>,
}

fn day() -> String {
    Utc::now()
        .with_timezone(&Amsterdam)
        .date_naive()
        .to_string()
}
fn now() -> i64 {
    Utc::now().timestamp()
}

impl Fleet {
    pub fn open(
        dir: &Path,
        scope: &str,
        qualys: Qualys,
        jamf: Option<Jamf>,
        remediation_hours: RemediationHours,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            store: Store::open(dir, scope, remediation_hours)?,
            qualys,
            jamf,
            running: AtomicBool::new(false),
        }))
    }

    pub async fn schedule(self: Arc<Self>, mut stop: tokio::sync::watch::Receiver<bool>) {
        let mut ticks = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                _ = ticks.tick() => if Utc::now().with_timezone(&Amsterdam).hour() >= 2 {
                    let _ = self.start(true).await;
                }
            }
        }
    }

    pub fn importing(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    async fn start(self: &Arc<Self>, nightly: bool) -> Result<Value> {
        if self.running.swap(true, Ordering::AcqRel) {
            bail!("busy");
        }
        let saved = self
            .store
            .access(move |store, db| store.begin(db, nightly))
            .await;
        match saved {
            Ok(true) => {
                let fleet = Arc::clone(self);
                tokio::spawn(async move {
                    let result = fleet.import().await;
                    if let Err(error) = result {
                        tracing::warn!(%error, "Fleet import failed");
                        let _ = fleet
                            .store
                            .access(|_, db| {
                                db.execute("UPDATE state SET status='failed'", [])?;
                                Ok(())
                            })
                            .await;
                    }
                    fleet.running.store(false, Ordering::Release);
                });
                Ok(json!({"started":true}))
            }
            result => {
                self.running.store(false, Ordering::Release);
                Ok(json!({"started":result?}))
            }
        }
    }

    async fn import(&self) -> Result<()> {
        let (mut hosts, _) = self.qualys.hosts().await?;
        let mut detections = BTreeMap::new();
        let mut qids = BTreeSet::new();
        for batch in hosts.chunks(25) {
            let ids = batch.iter().map(|host| host.host_id).collect();
            let rows = self.qualys.detection_batch(&ids).await?;
            for (host, rows) in rows {
                qids.extend(rows.iter().map(|row| row.qid));
                detections.insert(host, rows);
            }
        }
        let qids: Vec<_> = qids.into_iter().collect();
        let mut knowledge = BTreeMap::new();
        for batch in qids.chunks(40) {
            match self
                .qualys
                .knowledge(&batch.iter().copied().collect())
                .await
            {
                Ok((details, _)) => knowledge.extend(details),
                Err(error) => {
                    tracing::warn!(qids = batch.len(), %error, "KnowledgeBase batch unavailable")
                }
            }
        }
        match tokio::time::timeout(
            Duration::from_secs(300),
            self.qualys.enrich_inventory(&mut hosts),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "Qualys inventory unavailable"),
            Err(_) => tracing::warn!("Qualys inventory timed out"),
        }
        if let Some(jamf) = &self.jamf {
            enrich_hosts(jamf, &mut hosts).await;
        }
        let import = Import {
            hosts,
            detections,
            knowledge,
        };
        self.store
            .access(move |store, db| store.ingest(db, import))
            .await
    }

    pub async fn handle(self: &Arc<Self>, role: Role, request: Request) -> Value {
        let id = request.id;
        let operation = request.operation;
        let result = if id.is_empty() || id.len() > 128 {
            Err(anyhow::anyhow!("invalid_request"))
        } else if (role == Role::Device) != operation.is_device() {
            Err(anyhow::anyhow!("forbidden"))
        } else if matches!(operation, Operation::StartImport) {
            self.start(false).await
        } else if matches!(operation, Operation::ConfirmImport { .. }) && self.importing() {
            Err(anyhow::anyhow!("busy"))
        } else {
            self.store
                .access(move |store, db| store.route(db, operation))
                .await
        };
        match result {
            Ok(result) => json!({"id":id,"result":result}),
            Err(error) => {
                let reason = error.to_string();
                let code = match reason.as_str() {
                    "invalid_request" | "forbidden" | "busy" | "not_found" | "ambiguous_device"
                    | "conflict" | "no_snapshot" => reason.as_str(),
                    _ => {
                        tracing::warn!(%error, "Fleet operation failed");
                        "storage_error"
                    }
                };
                json!({"id":id,"error":{"code":code}})
            }
        }
    }
}

async fn enrich_hosts(jamf: &Jamf, hosts: &mut [Host]) {
    let serials: BTreeSet<_> = hosts
        .iter()
        .filter_map(|host| jamf::serial_key(host.serial.as_deref()?))
        .collect();
    let requested = serials.len();
    match tokio::time::timeout(Duration::from_secs(300), jamf.inventory(serials)).await {
        Ok(Ok(inventory)) => {
            for host in hosts {
                host.activity.jamf = host
                    .serial
                    .as_deref()
                    .and_then(jamf::serial_key)
                    .and_then(|serial| inventory.get(&serial).cloned());
            }
            tracing::info!(
                requested,
                matched = inventory.len(),
                "Jamf Pro enrichment complete"
            );
        }
        Ok(Err(error)) => {
            tracing::warn!(error = %format_args!("{error:#}"), "Jamf Pro enrichment unavailable")
        }
        Err(_) => tracing::warn!("Jamf Pro enrichment timed out"),
    }
}

impl Store {
    fn open(dir: &Path, scope: &str, remediation_hours: RemediationHours) -> Result<Self> {
        let store = Self {
            db: dir.join("fleet.sqlite3"),
            solutions: dir.join("solutions"),
            remediation_hours,
        };
        std::fs::create_dir_all(&store.solutions)?;
        let mut db = store.connect()?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL,
            active INTEGER, candidate INTEGER, editorial INTEGER NOT NULL DEFAULT 0,
            nightly TEXT, attempted INTEGER, status TEXT NOT NULL DEFAULT 'idle');
          CREATE TABLE IF NOT EXISTS generation (id INTEGER PRIMARY KEY AUTOINCREMENT, published INTEGER NOT NULL,
            day TEXT NOT NULL, hosts INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS mac (gen INTEGER REFERENCES generation ON DELETE CASCADE, host INTEGER,
            serial TEXT, name TEXT NOT NULL, last_scan TEXT, data TEXT NOT NULL, PRIMARY KEY(gen,host));
          CREATE INDEX IF NOT EXISTS mac_serial ON mac(gen,serial);
          CREATE TABLE IF NOT EXISTS detection (gen INTEGER REFERENCES generation ON DELETE CASCADE, host INTEGER,
            qid INTEGER, id TEXT, severity INTEGER, data TEXT NOT NULL, PRIMARY KEY(gen,host,id));
          CREATE INDEX IF NOT EXISTS detection_qid ON detection(gen,qid,host);
          CREATE INDEX IF NOT EXISTS detection_host_qid ON detection(gen,host,qid);
          CREATE TABLE IF NOT EXISTS finding (gen INTEGER REFERENCES generation ON DELETE CASCADE, qid INTEGER,
            severity INTEGER, affected INTEGER NOT NULL, PRIMARY KEY(gen,qid));
          CREATE INDEX IF NOT EXISTS finding_rank ON finding(gen,affected DESC,qid);
          CREATE TABLE IF NOT EXISTS fleet_daily (day TEXT PRIMARY KEY,
            total INTEGER NOT NULL, critical INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS knowledge (gen INTEGER REFERENCES generation ON DELETE CASCADE, qid INTEGER,
            data TEXT NOT NULL, stale INTEGER NOT NULL, PRIMARY KEY(gen,qid));
          CREATE TABLE IF NOT EXISTS solution (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
            file TEXT NOT NULL, revision INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS routing (qid INTEGER PRIMARY KEY, owner TEXT NOT NULL,
            solution INTEGER REFERENCES solution);
          CREATE TABLE IF NOT EXISTS hidden_finding (qid INTEGER PRIMARY KEY);
          CREATE TABLE IF NOT EXISTS remediation_policy (id INTEGER PRIMARY KEY CHECK(id=1),
            settings TEXT NOT NULL);")?;
        let tx = db.transaction()?;
        tx.execute("INSERT OR IGNORE INTO state(id,scope) VALUES(1,?)", [scope])?;
        let occurrence_columns: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('fleet_daily') WHERE name='occurrences')",
            [],
            |row| row.get(0),
        )?;
        if !occurrence_columns {
            tx.execute_batch(
                "ALTER TABLE fleet_daily ADD COLUMN occurrences INTEGER;
                 ALTER TABLE fleet_daily ADD COLUMN critical_occurrences INTEGER;",
            )?;
        }
        let previous: String = tx.query_row("SELECT scope FROM state", [], |row| row.get(0))?;
        if previous != scope {
            tx.execute("UPDATE state SET scope=?, active=NULL, candidate=NULL, nightly=NULL, attempted=NULL, status='idle'", [scope])?;
            tx.execute("DELETE FROM generation", [])?;
            tx.execute("DELETE FROM fleet_daily", [])?;
        } else {
            tx.execute("UPDATE state SET status=CASE WHEN candidate IS NOT NULL THEN 'pending' ELSE 'failed' END WHERE status='running'", [])?;
            let generations = tx
                .prepare("SELECT gen FROM mac WHERE serial IS NOT NULL GROUP BY gen HAVING COUNT(serial) > COUNT(DISTINCT serial)")?
                .query_map([], |row| row.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for generation in generations {
                record_findings(&tx, generation)?;
            }
            if let Some((generation, published)) = tx
                .query_row(
                    "SELECT g.id, g.published FROM state s JOIN generation g ON g.id=s.active",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
            {
                record_daily_counts(&tx, generation, published)?;
            }
        }
        let policy = serde_json::to_string(&remediation_hours)?;
        let changed = tx.execute(
            "INSERT INTO remediation_policy VALUES(1,?) ON CONFLICT(id) DO UPDATE SET
              settings=excluded.settings WHERE settings<>excluded.settings",
            [policy],
        )?;
        if changed != 0 {
            tx.execute(
                "UPDATE state SET editorial=editorial+1 WHERE active IS NOT NULL",
                [],
            )?;
        }
        tx.commit()?;
        Ok(store)
    }

    fn connect(&self) -> Result<Connection> {
        let db = Connection::open(&self.db)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA foreign_keys=ON;")?;
        Ok(db)
    }

    async fn access<T: Send + 'static>(
        &self,
        action: impl FnOnce(&Store, &mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || action(&store, &mut store.connect()?)).await?
    }

    fn begin(&self, db: &Connection, nightly: bool) -> Result<bool> {
        let today = day();
        let count = db.execute(
            "UPDATE state SET status='running', attempted=?1, nightly=?2
            WHERE id=1 AND (?3=0 OR nightly IS NULL OR nightly<>?2)",
            params![now(), today, nightly],
        )?;
        Ok(count == 1)
    }

    fn ingest(&self, db: &mut Connection, import: Import) -> Result<()> {
        let tx = db.transaction()?;
        let (old, previous, attempted): (Option<i64>, Option<i64>, i64) = tx.query_row(
            "SELECT active,(SELECT hosts FROM generation WHERE id=active),COALESCE(attempted,?) FROM state",
            [now()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        let count = import.hosts.len() as i64;
        let import_day = chrono::DateTime::from_timestamp(attempted, 0)
            .map(|time| time.with_timezone(&Amsterdam).date_naive().to_string())
            .unwrap_or_else(day);
        tx.execute(
            "INSERT INTO generation(published,day,hosts) VALUES(?,?,?)",
            params![now(), import_day, count],
        )?;
        let generation = tx.last_insert_rowid();
        {
            let mut mac = tx.prepare("INSERT INTO mac VALUES(?,?,?,?,?,?)")?;
            for host in &import.hosts {
                let label = [&host.name, &host.fqdn, &host.netbios, &host.ip]
                    .into_iter()
                    .find(|value| !value.is_empty())
                    .cloned()
                    .unwrap_or_else(|| format!("MacBook {}", host.host_id));
                let serial = host
                    .serial
                    .as_deref()
                    .map(normalize_serial)
                    .filter(|serial| !serial.is_empty());
                mac.execute(params![
                    generation,
                    host.host_id as i64,
                    serial,
                    label,
                    host.last_vuln_scan,
                    serde_json::to_string(host)?
                ])?;
            }
            let mut detection = tx.prepare("INSERT INTO detection VALUES(?,?,?,?,?,?)")?;
            for (host, rows) in import.detections {
                for row in rows {
                    detection.execute(params![
                        generation,
                        host as i64,
                        row.qid as i64,
                        row.id,
                        row.severity,
                        serde_json::to_string(&row)?
                    ])?;
                }
            }
            record_findings(&tx, generation)?;
            if let Some(old) = old {
                tx.execute("INSERT INTO knowledge SELECT ?1,k.qid,k.data,1 FROM knowledge k JOIN finding f ON f.gen=?1
                    AND f.qid=k.qid WHERE k.gen=?2", params![generation,old])?;
            }
            let mut insert = tx.prepare("INSERT OR REPLACE INTO knowledge VALUES(?,?,?,0)")?;
            for (qid, details) in import.knowledge {
                insert.execute(params![
                    generation,
                    qid as i64,
                    serde_json::to_string(&details)?
                ])?;
            }
        }
        if count == 0 || previous.is_some_and(|previous| count * 4 < previous * 3) {
            tx.execute(
                "UPDATE state SET candidate=?,status='pending'",
                [generation],
            )?;
            remove_unused(&tx)?;
        } else {
            publish(&tx, generation)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn route(&self, db: &mut Connection, operation: Operation) -> Result<Value> {
        let behavior = match operation {
            Operation::ConfirmImport { .. }
            | Operation::SaveSolution { .. }
            | Operation::Assign { .. }
            | Operation::SetHidden { .. } => TransactionBehavior::Immediate,
            _ => TransactionBehavior::Deferred,
        };
        let tx = db.transaction_with_behavior(behavior)?;
        let value = match operation {
            Operation::ImportStatus => json!(self.status(&tx)?),
            Operation::ConfirmImport { generation } => {
                let candidate: Option<i64> = tx
                    .query_row(
                        "SELECT candidate FROM state WHERE status <> 'running'",
                        [],
                        |row| row.get(0),
                    )
                    .optional()?
                    .flatten();
                ensure!(candidate == Some(generation), "conflict");
                publish(&tx, generation)?;
                json!({"published":true})
            }
            Operation::Solutions => json!(self.solutions(&tx)?),
            Operation::SaveSolution {
                id,
                revision,
                title,
                markdown,
            } => {
                json!(self.save_solution(&tx, id, revision, title, markdown)?)
            }
            Operation::Assign {
                qid,
                responsibility,
                solution_id,
            } => {
                let active = version(&tx)?.generation;
                ensure!(
                    tx.query_row(
                        "SELECT 1 FROM finding WHERE gen=? AND qid=?",
                        params![active, sql_id(qid)?],
                        |_| Ok(())
                    )
                    .optional()?
                    .is_some(),
                    "not_found"
                );
                if let Some(id) = solution_id {
                    ensure!(
                        tx.query_row("SELECT 1 FROM solution WHERE id=?", [id], |_| Ok(()))
                            .optional()?
                            .is_some(),
                        "not_found"
                    );
                }
                tx.execute(
                    "INSERT OR REPLACE INTO routing VALUES(?,?,?)",
                    params![
                        sql_id(qid)?,
                        serde_json::to_string(&responsibility)?,
                        solution_id
                    ],
                )?;
                tx.execute("UPDATE state SET editorial=editorial+1", [])?;
                json!({"saved":true})
            }
            Operation::SetHidden { qid, hidden } => {
                let active = version(&tx)?.generation;
                let qid = sql_id(qid)?;
                ensure!(
                    tx.query_row(
                        "SELECT 1 FROM finding WHERE gen=? AND qid=?",
                        params![active, qid],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some(),
                    "not_found"
                );
                let statement = if hidden {
                    "INSERT OR IGNORE INTO hidden_finding(qid) VALUES(?)"
                } else {
                    "DELETE FROM hidden_finding WHERE qid=?"
                };
                if tx.execute(statement, [qid])? != 0 {
                    tx.execute("UPDATE state SET editorial=editorial+1", [])?;
                }
                json!({"saved":true})
            }
            Operation::Overview => {
                let status = self.status(&tx)?;
                let (host_rows, findings) = if let Some(active) = &status.published {
                    (
                        hosts(&tx, active.generation, None)?,
                        self.findings(&tx, active.generation, None, None, false)?,
                    )
                } else {
                    (Vec::new(), Vec::new())
                };
                json!(Overview {
                    status,
                    hosts: host_rows,
                    findings,
                    solutions: self.solutions(&tx)?,
                    daily_counts: recent_daily_counts(&tx)?,
                })
            }
            Operation::Hosts => json!(hosts(&tx, version(&tx)?.generation, None)?),
            Operation::Findings => {
                json!(self.findings(&tx, version(&tx)?.generation, None, None, false)?)
            }
            Operation::Host { id } => {
                let generation = version(&tx)?.generation;
                let id = sql_id(id)?;
                ensure!(
                    tx.query_row(
                        "SELECT 1 FROM mac WHERE gen=? AND host=?",
                        params![generation, id],
                        |_| Ok(())
                    )
                    .optional()?
                    .is_some(),
                    "not_found"
                );
                json!(self.findings(&tx, generation, Some(id), None, false)?)
            }
            Operation::Finding { qid } => {
                let generation = version(&tx)?.generation;
                let qid = sql_id(qid)?;
                let finding = self
                    .findings(&tx, generation, None, Some(qid), false)?
                    .pop()
                    .ok_or_else(|| anyhow::anyhow!("not_found"))?;
                json!(FindingDetails {
                    finding,
                    hosts: hosts(&tx, generation, Some(qid))?
                })
            }
            Operation::DeviceVersion { serial } => {
                let version = version(&tx)?;
                device(&tx, version.generation, &serial)?;
                json!(version)
            }
            Operation::DeviceGet { serial } => {
                let version = version(&tx)?;
                let host = device(&tx, version.generation, &serial)?;
                let findings =
                    self.findings(&tx, version.generation, Some(sql_id(host.id)?), None, true)?;
                let fleet_average = tx.query_row(
                    "SELECT CAST((SELECT COALESCE(SUM(f.affected),0) FROM finding f
                        WHERE f.gen=?1 AND NOT EXISTS (SELECT 1 FROM hidden_finding h WHERE h.qid=f.qid)) AS REAL)
                        / NULLIF(COUNT(DISTINCT COALESCE(serial,host)),0) FROM mac WHERE gen=?1",
                    [version.generation],
                    |row| row.get(0),
                )?;
                json!(DeviceList {
                    version,
                    host,
                    findings,
                    help: self.device_help(&tx)?,
                    fleet_average,
                })
            }
            Operation::StartImport => bail!("invalid_request"),
        };
        tx.commit()?;
        Ok(value)
    }

    fn status(&self, db: &Connection) -> Result<ImportStatus> {
        Ok(db.query_row("SELECT status,attempted,candidate,(SELECT hosts FROM generation WHERE id=candidate) FROM state",
            [], |row| Ok(ImportStatus {state: row.get(0)?, attempted_at: row.get(1)?,
                candidate_generation: row.get(2)?, candidate_count: row.get::<_,Option<i64>>(3)?.map(|count| count as u64), published: None }))
            .map(|mut status| { status.published = version(db).ok(); status })?)
    }

    fn solutions(&self, db: &Connection) -> Result<Vec<Solution>> {
        let mut query = db.prepare(
            "SELECT id,title,file,revision FROM solution ORDER BY title COLLATE NOCASE,id",
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get::<_, String>(2)?,
                row.get(3)?,
            ))
        })?;
        rows.map(|row| {
            let (id, title, file, revision) = row?;
            Ok(Solution {
                id,
                title,
                revision,
                markdown: std::fs::read_to_string(self.solutions.join(file))?,
            })
        })
        .collect()
    }

    fn device_help(&self, db: &Connection) -> Result<Option<String>> {
        let file: Option<String> = db
            .query_row(
                "SELECT file FROM solution WHERE title='help' COLLATE NOCASE ORDER BY id LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(file.and_then(
            |file| match std::fs::read_to_string(self.solutions.join(file)) {
                Ok(markdown) => Some(markdown),
                Err(error) => {
                    tracing::warn!(kind = ?error.kind(), "Help solution unavailable");
                    None
                }
            },
        ))
    }

    fn save_solution(
        &self,
        db: &Connection,
        id: Option<i64>,
        previous: Option<i64>,
        title: String,
        markdown: String,
    ) -> Result<Solution> {
        let title = title.trim().to_owned();
        ensure!(
            !title.is_empty()
                && title.len() <= 160
                && !markdown.trim().is_empty()
                && markdown.len() <= kwetsbaarhedenserver::protocol::SOLUTION_LIMIT,
            "invalid_request"
        );
        let (id, revision) = match id {
            Some(id) => {
                let revision: i64 = db
                    .query_row("SELECT revision FROM solution WHERE id=?", [id], |row| {
                        row.get(0)
                    })
                    .optional()?
                    .ok_or_else(|| anyhow::anyhow!("not_found"))?;
                ensure!(previous == Some(revision), "conflict");
                (id, revision + 1)
            }
            None => {
                db.execute(
                    "INSERT INTO solution(title,file,revision) VALUES(?,'',0)",
                    [&title],
                )?;
                (db.last_insert_rowid(), 1)
            }
        };
        // Reference an immutable file from the transaction. A failed commit leaves only an unreferenced file.
        let file = format!("{id}-{revision}-{:016x}.md", rand::random::<u64>());
        let mut temporary = tempfile::NamedTempFile::new_in(&self.solutions)?;
        temporary.write_all(markdown.as_bytes())?;
        temporary.as_file().sync_all()?;
        temporary.persist_noclobber(self.solutions.join(&file))?;
        db.execute(
            "UPDATE solution SET title=?,file=?,revision=? WHERE id=?",
            params![title, file, revision, id],
        )?;
        db.execute("UPDATE state SET editorial=editorial+1", [])?;
        Ok(Solution {
            id,
            title,
            markdown,
            revision,
        })
    }

    fn findings(
        &self,
        db: &Connection,
        generation: i64,
        host: Option<i64>,
        qid: Option<i64>,
        for_device: bool,
    ) -> Result<Vec<Finding>> {
        const SELECTED_HOSTS: &str = "WITH selected_hosts(host) AS (
            SELECT ?2 WHERE ?2 IS NOT NULL
            UNION ALL
            SELECT sibling.host FROM mac selected JOIN mac sibling
                ON sibling.gen=selected.gen AND sibling.serial=selected.serial
            WHERE selected.gen=?1 AND selected.host=?2 AND sibling.host<>?2 AND NOT ?3
        )";
        let mut query = db.prepare(&format!("{SELECTED_HOSTS}
            SELECT f.qid,
            CASE WHEN ?2 IS NULL THEN f.severity ELSE (
                SELECT MAX(d.severity) FROM detection d WHERE d.gen=f.gen AND d.host IN selected_hosts AND d.qid=f.qid
            ) END,
            f.affected,k.data,k.stale,r.owner,s.id,s.file,
            (SELECT MIN(unixepoch(json_extract(d.data,'$.firstDetected'))) FROM detection d
                WHERE d.gen=f.gen AND d.qid=f.qid AND (?2 IS NULL OR d.host IN selected_hosts)),
            (SELECT MIN(unixepoch(json_extract(d.data,'$.firstDetected')) +
                CASE d.severity WHEN 5 THEN ?5 WHEN 4 THEN ?6 WHEN 3 THEN ?7
                    WHEN 2 THEN ?8 WHEN 1 THEN ?8 END) FROM detection d
                WHERE d.gen=f.gen AND d.qid=f.qid AND (?2 IS NULL OR d.host IN selected_hosts)),
            h.qid IS NOT NULL
            FROM finding f LEFT JOIN knowledge k ON k.gen=f.gen AND k.qid=f.qid
            LEFT JOIN routing r ON r.qid=f.qid LEFT JOIN solution s ON s.id=r.solution
            LEFT JOIN hidden_finding h ON h.qid=f.qid
            WHERE f.gen=?1 AND (?4 IS NULL OR f.qid=?4) AND (?2 IS NULL OR EXISTS(
                SELECT 1 FROM detection d WHERE d.gen=f.gen AND d.host IN selected_hosts AND d.qid=f.qid))
                AND (NOT ?3 OR h.qid IS NULL)
            ORDER BY f.affected DESC, f.qid"))?;
        let seconds = |level| {
            self.remediation_hours
                .for_severity(Some(level))
                .map(|hours| i64::from(hours) * 3600)
        };
        let rows = query.query_map(
            params![
                generation,
                host,
                for_device,
                qid,
                seconds(5),
                seconds(4),
                seconds(3),
                seconds(2),
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get(1)?,
                    row.get::<_, i64>(2)? as u64,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<bool>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, Option<i64>>(9)?,
                    row.get::<_, bool>(10)?,
                ))
            },
        )?;
        let show_description = for_device || qid.is_some() || host.is_some();
        let mut results = BTreeMap::<u64, Vec<String>>::new();
        if let Some(host) = host {
            let mut query = db.prepare(&format!(
                "{SELECTED_HOSTS}
                 SELECT d.data FROM detection d WHERE d.gen=?1 AND d.host IN selected_hosts
                 AND (NOT ?3 OR NOT EXISTS (SELECT 1 FROM hidden_finding h WHERE h.qid=d.qid))
                 ORDER BY d.qid,d.host,d.id"
            ))?;
            for data in query.query_map(params![generation, host, for_device], |row| {
                row.get::<_, String>(0)
            })? {
                let detection: Detection = serde_json::from_str(&data?)?;
                if let Some(text) = detection.results {
                    let entries = results.entry(detection.qid).or_default();
                    if !entries.contains(&text) {
                        entries.push(text);
                    }
                }
            }
        }
        let mut markdown_cache = BTreeMap::new();
        rows.map(|row| {
            let (
                qid,
                severity,
                affected,
                details,
                stale,
                owner,
                solution_id,
                file,
                first_detected_at,
                due_at,
                hidden,
            ) = row?;
            let details: Option<Details> = details
                .map(|data| serde_json::from_str(&data))
                .transpose()?;
            let responsibility: Responsibility = owner
                .map(|owner| serde_json::from_str(&owner))
                .transpose()?
                .unwrap_or_default();
            let solution = if for_device && let Some(file) = file {
                if !markdown_cache.contains_key(&file) {
                    let body = std::fs::read_to_string(self.solutions.join(&file))?;
                    markdown_cache.insert(file.clone(), body);
                }
                markdown_cache.get(&file).cloned()
            } else {
                None
            };
            let (title, description) = if let Some(details) = details {
                let description = [details.diagnosis, details.consequence, details.solution]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("\n\n");
                (
                    details.title.unwrap_or_else(|| format!("QID {qid}")),
                    (show_description && !description.is_empty()).then_some(description),
                )
            } else {
                (format!("QID {qid}"), None)
            };
            Ok(Finding {
                qid,
                title,
                severity,
                affected: if for_device { 0 } else { affected },
                responsibility,
                hidden,
                description,
                knowledge_stale: stale.unwrap_or(true),
                solution_id,
                solution,
                detection_results: results.remove(&qid).unwrap_or_default(),
                first_detected_at,
                due_at,
            })
        })
        .collect()
    }
}

fn sql_id(id: u64) -> Result<i64> {
    ensure!(id > 0, "invalid_request");
    i64::try_from(id).map_err(|_| anyhow::anyhow!("invalid_request"))
}

fn normalize_serial(serial: &str) -> String {
    serial.trim().to_ascii_uppercase()
}

fn record_findings(db: &Connection, generation: i64) -> Result<()> {
    db.execute(
        "INSERT INTO finding
         SELECT d.gen,d.qid,MAX(d.severity),COUNT(DISTINCT COALESCE(m.serial,d.host))
         FROM detection d LEFT JOIN mac m ON m.gen=d.gen AND m.host=d.host
         WHERE d.gen=? GROUP BY d.qid
         ON CONFLICT(gen,qid) DO UPDATE SET affected=excluded.affected
         WHERE finding.affected<>excluded.affected",
        [generation],
    )?;
    Ok(())
}

fn publish(db: &Connection, generation: i64) -> Result<()> {
    let published = now();
    db.execute(
        "UPDATE generation SET published=? WHERE id=?",
        params![published, generation],
    )?;
    db.execute(
        "UPDATE state SET active=?,candidate=NULL,status='published'",
        [generation],
    )?;
    record_daily_counts(db, generation, published)?;
    remove_unused(db)
}

fn record_daily_counts(db: &Connection, generation: i64, published: i64) -> Result<()> {
    let date = chrono::DateTime::from_timestamp(published, 0)
        .context("Invalid snapshot publication time")?
        .with_timezone(&Amsterdam)
        .date_naive()
        .to_string();
    db.execute(
        "INSERT INTO fleet_daily(day,total,critical,occurrences,critical_occurrences)
           SELECT ?1,COUNT(*),COUNT(*) FILTER (WHERE severity=5),
                  COALESCE(SUM(affected),0),COALESCE(SUM(affected) FILTER (WHERE severity=5),0)
             FROM finding WHERE gen=?2
           ON CONFLICT(day) DO UPDATE SET total=excluded.total,critical=excluded.critical,
             occurrences=excluded.occurrences,critical_occurrences=excluded.critical_occurrences",
        params![date, generation],
    )?;
    Ok(())
}

fn recent_daily_counts(db: &Connection) -> Result<Vec<DailyCounts>> {
    let today = Utc::now().with_timezone(&Amsterdam).date_naive();
    let start = today - Days::new(FLEET_TREND_DAYS - 1);
    let mut statement = db.prepare(
        "SELECT day,total,critical,occurrences,critical_occurrences FROM fleet_daily
         WHERE day BETWEEN ? AND ? ORDER BY day",
    )?;
    Ok(statement
        .query_map(params![start.to_string(), today.to_string()], |row| {
            Ok(DailyCounts {
                day: row.get(0)?,
                total: row.get::<_, i64>(1)? as u64,
                critical: row.get::<_, i64>(2)? as u64,
                occurrences: row.get::<_, Option<i64>>(3)?.map(|count| count as u64),
                critical_occurrences: row.get::<_, Option<i64>>(4)?.map(|count| count as u64),
            })
        })?
        .collect::<rusqlite::Result<_>>()?)
}

fn remove_unused(db: &Connection) -> Result<()> {
    db.execute("DELETE FROM generation WHERE NOT EXISTS (SELECT 1 FROM state WHERE active=generation.id OR candidate=generation.id)", [])?;
    Ok(())
}

fn version(db: &Connection) -> Result<Version> {
    db.query_row(
        "SELECT g.id,s.editorial,g.published,g.day FROM state s JOIN generation g ON g.id=s.active",
        [],
        |row| {
            Ok(Version {
                generation: row.get(0)?,
                editorial: row.get(1)?,
                published_at: row.get(2)?,
                day: row.get(3)?,
                today: day(),
            })
        },
    )
    .optional()?
    .ok_or_else(|| anyhow::anyhow!("no_snapshot"))
}

fn host_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostSummary> {
    Ok(HostSummary {
        id: row.get::<_, i64>(0)? as u64,
        name: row.get(1)?,
        serial: row.get(2)?,
        last_scan: row.get(3)?,
        count: row.get::<_, i64>(4)? as u64,
        group_last_online: None,
        activity: None,
    })
}

fn hosts(db: &Connection, generation: i64, qid: Option<i64>) -> Result<Vec<HostSummary>> {
    let mut stmt = db.prepare(
        "WITH ranked AS (
            SELECT *, COALESCE(serial,host) AS device,
                   ROW_NUMBER() OVER (PARTITION BY COALESCE(serial,host)
                       ORDER BY unixepoch(last_scan) DESC,host DESC) AS rank,
                   CASE WHEN COUNT(*) OVER (PARTITION BY COALESCE(serial,host)) > 1
                        THEN MAX(unixepoch(COALESCE(json_extract(data,'$.activity.jamf.lastOnline'),
                                                   json_extract(data,'$.activity.lastOnline'))))
                             OVER (PARTITION BY COALESCE(serial,host))
                   END AS group_last_online
            FROM mac WHERE gen=?1
        ), counts AS (
            SELECT m.device,COUNT(DISTINCT d.qid) AS count,MAX(d.qid=?2) AS affected
            FROM ranked m LEFT JOIN detection d ON d.gen=m.gen AND d.host=m.host
            GROUP BY m.device
        )
        SELECT m.host,m.name,m.serial,m.last_scan,c.count,m.data,m.group_last_online
        FROM ranked m JOIN counts c USING(device)
        WHERE m.rank=1 AND (?2 IS NULL OR c.affected)
        ORDER BY m.name COLLATE NOCASE,m.host",
    )?;
    let rows = stmt.query_map(params![generation, qid], |row| {
        let mut summary = host_row(row)?;
        summary.group_last_online = row.get(6)?;
        Ok((summary, row.get::<_, String>(5)?))
    })?;
    rows.map(|row| {
        let (mut summary, data) = row?;
        summary.activity = Some(serde_json::from_str::<Host>(&data)?.activity);
        Ok(summary)
    })
    .collect()
}

fn device(db: &Connection, generation: i64, serial: &str) -> Result<HostSummary> {
    // Match op serienummer of exact computernamen (Windows).
    let identity = normalize_serial(serial);
    ensure!(
        !identity.is_empty() && identity.len() <= 128 && identity.is_ascii(),
        "invalid_request"
    );
    let mut stmt = db.prepare(
        "SELECT host,name,serial,last_scan,
        (SELECT COUNT(*) FROM detection d WHERE d.gen=m.gen AND d.host=m.host
         AND NOT EXISTS (SELECT 1 FROM hidden_finding h WHERE h.qid=d.qid))
        FROM mac m WHERE gen=? AND (serial=? OR name=?) COLLATE NOCASE LIMIT 2",
    )?;
    let mut rows = stmt.query_map(params![generation, identity, identity], host_row)?;
    let host = rows
        .next()
        .transpose()?
        .ok_or_else(|| anyhow::anyhow!("not_found"))?;
    ensure!(rows.next().is_none(), "ambiguous_device");
    Ok(host)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use kwetsbaarhedenserver::protocol::{ADMIN_USER, DEVICE_USER, SUBSYSTEM};
    use russh::{ChannelMsg, client, keys::PublicKeyOrCertificate};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zeroize::Zeroizing;

    fn fixture(size: u64, include_details: bool) -> Import {
        let hosts = (1..=size)
            .map(|host_id| Host {
                host_id,
                name: format!("Mac {host_id:04}"),
                fqdn: String::new(),
                netbios: String::new(),
                ip: String::new(),
                serial: Some(format!("TEST{host_id}")),
                os_name: None,
                os_version: None,
                agent_status: None,
                last_scan: None,
                last_vuln_scan: (host_id != 2).then(|| "2026-01-02".into()),
                activity: Default::default(),
            })
            .collect();
        let detections = (1..=size)
            .map(|host| {
                (
                    host,
                    (0..10)
                        .map(|row| Detection {
                            id: format!("row-{row}"),
                            qid: if row < 2 { 3001 } else { 3000 + row },
                            severity: Some(4),
                            detection_score: None,
                            kind: None,
                            status: Some("Active".into()),
                            port: None,
                            first_detected: None,
                            last_detected: None,
                            results: None,
                        })
                        .collect(),
                )
            })
            .collect();
        let mut knowledge = BTreeMap::new();
        if include_details && size > 0 {
            knowledge.insert(
                3001,
                Details {
                    title: Some("Test-update".into()),
                    cves: Vec::new(),
                    cvss_scores: Vec::new(),
                    diagnosis: Some("Fictieve omschrijving".into()),
                    consequence: None,
                    solution: None,
                    software: Vec::new(),
                    references: Vec::new(),
                },
            );
        }
        Import {
            hosts,
            detections,
            knowledge,
        }
    }

    #[test]
    fn device_help_uses_the_named_solution_without_exposing_other_solutions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let mut db = store.connect()?;
        store.ingest(&mut db, fixture(1, false))?;
        let get = |db: &mut Connection| {
            store.route(
                db,
                Operation::DeviceGet {
                    serial: "TEST1".into(),
                },
            )
        };
        store.save_solution(
            &db,
            None,
            None,
            "Intern".into(),
            "Interne werkinstructie".into(),
        )?;
        assert!(get(&mut db)?.get("help").is_none());
        let help = store.save_solution(
            &db,
            None,
            None,
            "Help".into(),
            "# Dagelijkse controle".into(),
        )?;
        let first = get(&mut db)?;
        assert_eq!(first["help"], "# Dagelijkse controle");
        assert!(first.get("solutions").is_none());
        assert!(
            first["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|finding| finding["solution"].is_null())
        );
        store.save_solution(
            &db,
            Some(help.id),
            Some(help.revision),
            "help".into(),
            "Open elke dag **Zelf oplossen**.".into(),
        )?;
        assert_eq!(get(&mut db)?["help"], "Open elke dag **Zelf oplossen**.");
        Ok(())
    }

    #[test]
    fn hidden_findings_stay_in_admin_views_and_are_excluded_from_device_snapshots() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let mut db = store.connect()?;
        store.ingest(&mut db, fixture(2, false))?;
        let read_device = |db: &mut Connection| -> Result<DeviceList> {
            Ok(serde_json::from_value(store.route(
                db,
                Operation::DeviceGet {
                    serial: "TEST1".into(),
                },
            )?)?)
        };
        let original = read_device(&mut db)?;
        assert_eq!(original.findings.len(), 9);
        let set_hidden = |hidden| Operation::SetHidden { qid: 3001, hidden };
        store.route(&mut db, set_hidden(true))?;
        let hidden = read_device(&mut db)?;
        assert_eq!(hidden.version.editorial, original.version.editorial + 1);
        assert_eq!(hidden.version.generation, original.version.generation);
        assert_eq!(hidden.host.count, 8);
        assert_eq!(hidden.fleet_average, Some(8.0));
        assert_eq!(hidden.findings.len(), 8);
        assert!(hidden.findings.iter().all(|finding| finding.qid != 3001));
        store.route(&mut db, set_hidden(true))?;
        assert_eq!(version(&db)?.editorial, hidden.version.editorial);

        store.route(
            &mut db,
            Operation::Assign {
                qid: 3001,
                responsibility: Responsibility::User,
                solution_id: None,
            },
        )?;
        store.ingest(&mut db, fixture(2, false))?;
        let admin: Overview = serde_json::from_value(store.route(&mut db, Operation::Overview)?)?;
        let finding = admin.findings.iter().find(|item| item.qid == 3001).unwrap();
        assert!(finding.hidden);
        assert_eq!(finding.affected, 2);
        assert_eq!(finding.responsibility, Responsibility::User);
        assert_eq!(read_device(&mut db)?.findings.len(), 8);

        store.route(&mut db, set_hidden(false))?;
        let restored = read_device(&mut db)?;
        assert_eq!(restored.host.count, original.host.count);
        assert_eq!(restored.fleet_average, original.fleet_average);
        let finding = restored
            .findings
            .iter()
            .find(|item| item.qid == 3001)
            .unwrap();
        assert!(!finding.hidden);
        assert_eq!(finding.responsibility, Responsibility::User);
        Ok(())
    }

    #[test]
    fn daily_counts_follow_publication_and_device_average_counts_unique_qids() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let mut db = store.connect()?;
        let mut import = fixture(4, false);
        import.detections.get_mut(&1).unwrap().truncate(3);
        import.detections.get_mut(&1).unwrap()[0].severity = Some(5);
        import.detections.get_mut(&2).unwrap().truncate(1);
        import.detections.retain(|host, _| *host <= 2);
        store.ingest(&mut db, import)?;

        let overview: Overview =
            serde_json::from_value(store.route(&mut db, Operation::Overview)?)?;
        assert_eq!(overview.daily_counts.len(), 1);
        let first = &overview.daily_counts[0];
        assert_eq!((first.total, first.critical), (2, 1));
        assert_eq!(
            (first.occurrences, first.critical_occurrences),
            (Some(3), Some(2))
        );
        let payload = store.route(
            &mut db,
            Operation::DeviceGet {
                serial: "TEST4".into(),
            },
        )?;
        assert!(payload.get("daily_counts").is_none());
        assert!(payload.get("dailyCounts").is_none());
        let device: DeviceList = serde_json::from_value(payload)?;
        assert!(device.findings.is_empty());
        assert_eq!(device.fleet_average, Some(0.75));

        // Upgrade preserves older unique counts and backfills occurrences from the active stand.
        let active = version(&db)?;
        let previous_timestamp = active.published_at - 3 * 86_400;
        let previous_day = chrono::DateTime::from_timestamp(previous_timestamp, 0)
            .unwrap()
            .with_timezone(&Amsterdam)
            .date_naive()
            .to_string();
        db.execute(
            "UPDATE generation SET published=? WHERE id=?",
            params![previous_timestamp, active.generation],
        )?;
        db.execute_batch(
            "DROP TABLE fleet_daily;
             CREATE TABLE fleet_daily(day TEXT PRIMARY KEY,total INTEGER NOT NULL,critical INTEGER NOT NULL);",
        )?;
        let legacy = DailyCounts {
            day: (chrono::DateTime::from_timestamp(previous_timestamp, 0)
                .unwrap()
                .with_timezone(&Amsterdam)
                .date_naive()
                - Days::new(1))
            .to_string(),
            total: 4,
            critical: 2,
            occurrences: None,
            critical_occurrences: None,
        };
        db.execute(
            "INSERT INTO fleet_daily VALUES(?,?,?)",
            params![legacy.day, legacy.total as i64, legacy.critical as i64],
        )?;
        Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let previous = DailyCounts {
            day: previous_day,
            total: 2,
            critical: 1,
            occurrences: Some(3),
            critical_occurrences: Some(2),
        };
        assert_eq!(
            recent_daily_counts(&db)?,
            [legacy.clone(), previous.clone()]
        );

        store.ingest(&mut db, fixture(0, false))?;
        assert_eq!(
            recent_daily_counts(&db)?,
            [legacy.clone(), previous.clone()]
        );
        let generation = store.status(&db)?.candidate_generation.unwrap();
        store.route(&mut db, Operation::ConfirmImport { generation })?;
        let daily = recent_daily_counts(&db)?;
        assert_eq!(daily.len(), 3);
        assert_eq!(daily[..2], [legacy, previous]);
        let empty = &daily[2];
        assert_eq!((empty.total, empty.critical), (0, 0));
        assert_eq!(
            (empty.occurrences, empty.critical_occurrences),
            (Some(0), Some(0))
        );

        let empty_published = version(&db)?.published_at;
        store.ingest(&mut db, fixture(1, false))?;
        let new_active = version(&db)?;
        record_daily_counts(&db, new_active.generation, empty_published)?;
        let latest = recent_daily_counts(&db)?;
        let updated = latest.iter().find(|row| row.day == empty.day).unwrap();
        assert_eq!((updated.total, updated.critical), (9, 0));
        assert_eq!(
            (updated.occurrences, updated.critical_occurrences),
            (Some(9), Some(0))
        );

        Store::open(dir.path(), "another-tag", RemediationHours::default())?;
        assert!(recent_daily_counts(&db)?.is_empty());
        assert!(version(&db).is_err());
        Ok(())
    }

    #[test]
    fn new_and_legacy_findings_default_to_management() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let mut db = store.connect()?;
        store.ingest(&mut db, fixture(1, true))?;
        let solution = store.save_solution(
            &db,
            None,
            None,
            "Voorbeeld oplossen".into(),
            "Werk het voorbeeldpakket bij.".into(),
        )?;
        db.execute(
            "INSERT INTO routing VALUES(3001, ?1, ?2), (3002, ?3, NULL)",
            params![r#""unreviewed""#, solution.id, r#""user""#],
        )?;

        let list = store.route(&mut db, Operation::Findings)?;
        let findings: Vec<Finding> = serde_json::from_value(list.clone())?;
        let finding = |qid| findings.iter().find(|item| item.qid == qid).unwrap();
        assert_eq!(finding(3001).responsibility, Responsibility::Management);
        assert_eq!(finding(3001).solution_id, Some(solution.id));
        assert_eq!(finding(3002).responsibility, Responsibility::User);
        assert_eq!(finding(3003).responsibility, Responsibility::Management);
        assert!(
            list.as_array()
                .unwrap()
                .iter()
                .all(|item| item["responsibility"] != "unreviewed")
        );
        Ok(())
    }

    #[test]
    fn admin_groups_duplicate_serials_and_keeps_findings_from_each_host() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let mut db = store.connect()?;
        let mut import = fixture(4, true);
        import.hosts[0].activity.last_online = Some("2026-01-04T00:00:00Z".into());
        import.hosts[1].serial = Some(" test1 ".into());
        import.hosts[1].last_vuln_scan = Some("2026-01-03T00:00:00Z".into());
        import.hosts[2].serial = None;
        import.hosts[3].serial = None;
        import.hosts[3].name = import.hosts[2].name.clone();
        let first = &mut import.detections.get_mut(&1).unwrap()[0];
        first.results = Some("Detectie van het eerste record".into());
        let second = &mut import.detections.get_mut(&2).unwrap()[0];
        second.results = Some("Detectie van het tweede record".into());
        import.detections.get_mut(&1).unwrap()[2].qid = 3999;
        store.ingest(&mut db, import)?;

        let generation = version(&db)?.generation;
        let rows = hosts(&db, generation, None)?;
        assert_eq!(
            rows.iter().map(|host| host.id).collect::<Vec<_>>(),
            [2, 3, 4]
        );
        assert_eq!(rows[0].count, 10);
        assert_eq!(
            rows[0].group_last_online,
            Some(
                "2026-01-04T00:00:00Z"
                    .parse::<chrono::DateTime<Utc>>()?
                    .timestamp()
            )
        );
        let detail: Vec<Finding> =
            serde_json::from_value(store.route(&mut db, Operation::Host { id: 2 })?)?;
        assert_eq!(detail.len(), 10);
        assert_eq!(
            detail
                .iter()
                .find(|f| f.qid == 3001)
                .unwrap()
                .detection_results,
            [
                "Detectie van het eerste record",
                "Detectie van het tweede record"
            ]
        );
        assert_eq!(hosts(&db, generation, Some(3999))?[0].id, 2);

        // An existing snapshot can still contain totals counted by raw host ID.
        db.execute(
            "UPDATE finding SET affected=4 WHERE gen=? AND qid=3001",
            [generation],
        )?;
        let store = Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let details: FindingDetails =
            serde_json::from_value(store.route(&mut db, Operation::Finding { qid: 3001 })?)?;
        assert_eq!(details.finding.affected, 3);
        assert_eq!(details.hosts.len(), 3);
        Ok(())
    }

    #[test]
    fn host_findings_keep_detection_results_and_deadlines_scoped() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let hours: RemediationHours = toml::from_str("high = 24\ncritical = 4")?;
        let store = Store::open(dir.path(), "fixture", hours)?;
        let mut db = store.connect()?;
        let mut import = fixture(2, true);
        import.hosts[0].activity.username = Some("voorbeeldgebruiker".into());
        import.hosts[0].activity.last_online = Some("2026-01-03T00:00:00Z".into());
        let first = &mut import.detections.get_mut(&1).unwrap()[0];
        first.first_detected = Some("2026-01-02T00:00:00Z".into());
        first.severity = Some(5);
        first.results = Some("/Applications/Voorbeeld.app".into());
        import.detections.get_mut(&2).unwrap()[0].first_detected =
            Some("2026-01-01T00:00:00Z".into());
        store.ingest(&mut db, import)?;
        let candidate = store.status(&db)?.candidate_generation;
        if let Some(generation) = candidate {
            store.route(&mut db, Operation::ConfirmImport { generation })?;
        }
        let generation = version(&db)?.generation;
        let summary = hosts(&db, generation, None)?.remove(0);
        assert_eq!(summary.count, 9);
        assert_eq!(
            summary.activity.unwrap().username.as_deref(),
            Some("voorbeeldgebruiker")
        );
        let host: Vec<Finding> =
            serde_json::from_value(store.route(&mut db, Operation::Host { id: 1 })?)?;
        let finding = host.iter().find(|f| f.qid == 3001).unwrap();
        assert_eq!(finding.detection_results, ["/Applications/Voorbeeld.app"]);
        let first = chrono::DateTime::parse_from_rfc3339("2026-01-02T00:00:00Z")?.timestamp();
        assert_eq!(
            (finding.first_detected_at, finding.due_at),
            (Some(first), Some(first + 4 * 3600))
        );
        let device: DeviceList = serde_json::from_value(store.route(
            &mut db,
            Operation::DeviceGet {
                serial: "TEST2".into(),
            },
        )?)?;
        let finding = device.findings.iter().find(|f| f.qid == 3001).unwrap();
        assert!(finding.detection_results.is_empty());
        assert!(device.host.activity.is_none());
        assert_eq!(finding.severity, Some(4));
        assert_eq!(finding.due_at, Some(first));
        let global = store.findings(&db, generation, None, Some(3001), false)?;
        assert!(global[0].detection_results.is_empty());
        assert_eq!(global[0].first_detected_at, Some(first - 86_400));
        assert_eq!(global[0].due_at, Some(first));
        let before = version(&db)?;
        Store::open(dir.path(), "fixture", toml::from_str("high = 48")?)?;
        assert_eq!(version(&db)?.editorial, before.editorial + 1);
        Ok(())
    }

    #[test]
    fn fleet_snapshot_is_atomic_and_keeps_editorial_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path(), "fixture", RemediationHours::default())?;
        let mut db = store.connect()?;
        assert!(version(&db).is_err());
        assert!(store.begin(&db, true)?);
        assert!(!store.begin(&db, true)?);
        store.ingest(&mut db, fixture(1000, true))?;
        let original = version(&db)?;
        let all = store.findings(&db, original.generation, None, None, false)?;
        assert_eq!(all[0].affected, 1000);
        assert_eq!(all[0].qid, 3001);
        assert_eq!(device(&db, original.generation, " test2 ")?.last_scan, None);

        let published: Solution = serde_json::from_value(store.route(
            &mut db,
            Operation::SaveSolution {
                id: None,
                revision: None,
                title: "Mac bijwerken".into(),
                markdown: "## Werk je Mac bij".into(),
            },
        )?)?;
        assert!(
            std::fs::read_dir(&store.solutions)?.any(|entry| entry
                .unwrap()
                .path()
                .extension()
                .unwrap()
                == "md")
        );
        store.route(
            &mut db,
            Operation::Assign {
                qid: 3001,
                responsibility: Responsibility::User,
                solution_id: Some(published.id),
            },
        )?;

        let mut bad = fixture(1000, false);
        let host = bad.hosts[0].clone();
        bad.hosts.push(host);
        assert!(store.ingest(&mut db, bad).is_err());
        assert_eq!(version(&db)?.generation, original.generation);

        let mut other = store.connect()?;
        let reader = other.transaction()?;
        let before = version(&reader)?;
        store.ingest(&mut db, fixture(740, false))?;
        let review = store.status(&db)?;
        assert_eq!(review.state, "pending");
        assert_eq!(review.candidate_count, Some(740));
        assert_eq!(version(&db)?.generation, original.generation);
        let candidate = review.candidate_generation.unwrap();
        assert!(
            store
                .route(
                    &mut db,
                    Operation::ConfirmImport {
                        generation: candidate + 1
                    }
                )
                .is_err()
        );
        store.route(
            &mut db,
            Operation::ConfirmImport {
                generation: candidate,
            },
        )?;
        assert_eq!(version(&reader)?.generation, before.generation);
        assert_eq!(hosts(&reader, original.generation, None)?.len(), 1000);
        reader.commit()?;

        let updated = version(&db)?;
        assert_eq!(updated.generation, candidate);
        let list = store.findings(&db, candidate, Some(1), None, true)?;
        assert_eq!(list[0].responsibility, Responsibility::User);
        assert_eq!(list[0].solution.as_deref(), Some("## Werk je Mac bij"));
        assert!(list[0].knowledge_stale);
        assert_eq!(
            list[0].description.as_deref(),
            Some("Fictieve omschrijving")
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM generation", [], |r| r
                .get::<_, i64>(0))?,
            1
        );

        store.ingest(&mut db, fixture(0, false))?;
        assert_eq!(store.status(&db)?.candidate_count, Some(0));
        assert_eq!(version(&db)?.generation, candidate);
        Ok(())
    }

    #[tokio::test]
    async fn nightly_import_follows_pages_and_keeps_the_last_complete_snapshot() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let counter = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&counter);
        let jamf_requests = Arc::new(AtomicUsize::new(0));
        let observed_jamf = Arc::clone(&jamf_requests);
        let mock = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let observed = Arc::clone(&observed);
                let observed_jamf = Arc::clone(&observed_jamf);
                tokio::spawn(async move {
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") {
                        if headers.len() > 8192 {
                            return;
                        }
                        let Ok(byte) = stream.read_u8().await else {
                            return;
                        };
                        headers.push(byte);
                    }
                    let headers = String::from_utf8(headers).unwrap();
                    let length = headers
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .map_or(0, |length| length.parse::<usize>().unwrap());
                    let mut request_body = vec![0; length];
                    stream.read_exact(&mut request_body).await.unwrap();
                    let path = headers.split_whitespace().nth(1).unwrap();
                    let url =
                        reqwest::Url::parse(&format!("http://fixture.invalid{path}")).unwrap();
                    let query: BTreeMap<_, _> = url.query_pairs().collect();
                    let first_hosts = r#"<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>1</ID><DNS>mac-one</DNS><SERIAL>SER1</SERIAL><LAST_VULN_SCAN_DATETIME>2026-01-01</LAST_VULN_SCAN_DATETIME><LOCAL_USERNAME>qualys-fixture</LOCAL_USERNAME></HOST></HOST_LIST><WARNING><URL><![CDATA[https://ignored.invalid/?id_min=2&tag_set_include=other]]></URL></WARNING></RESPONSE></HOST_LIST_OUTPUT>"#;
                    let last_hosts = r#"<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>2</ID><DNS>mac-two</DNS><SERIAL>SER2</SERIAL></HOST></HOST_LIST></RESPONSE></HOST_LIST_OUTPUT>"#;
                    let pattern = |id, warning| {
                        format!(
                            "<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>{id}</ID><DETECTION_LIST><DETECTION><QID>3001</QID><STATUS>Active</STATUS><RESULTS><![CDATA[Application Name\tVersion\tLocation\nVoorbeeldruntime\t1.2.3\t/Applications/Voorbeeld-{id}.app]]></RESULTS></DETECTION></DETECTION_LIST></HOST></HOST_LIST>{warning}</RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"
                        )
                    };
                    let (status, body) = match url.path() {
                        crate::qualys::HOSTS => {
                            assert_eq!(query["tag_set_include"], "Fleet tag");
                            let hosts = match query.get("id_min").map(|value| value.as_ref()) {
                                None => first_hosts,
                                Some("2") => last_hosts,
                                cursor => panic!("Unexpected host cursor {cursor:?}"),
                            };
                            ("200 OK", hosts.into())
                        }
                        crate::qualys::DETECTIONS => {
                            assert_eq!(query["ids"], "1,2");
                            assert_eq!(query["tag_set_include"], "Fleet tag");
                            assert_eq!(query["status"], "New,Active,Re-Opened");
                            assert_eq!(query["show_results"], "1");
                            let page = observed.fetch_add(1, Ordering::Relaxed);
                            if page == 0 || page == 2 {
                                (
                                    "200 OK",
                                    pattern(
                                        1,
                                        r#"<WARNING><URL><![CDATA[https://ignored.invalid/?id_min=2&tag_set_include=other]]></URL></WARNING>"#,
                                    ),
                                )
                            } else if page == 1 || page == 3 {
                                assert_eq!(query["id_min"], "2");
                                ("200 OK", pattern(2, ""))
                            } else {
                                ("200 OK", "<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><WARNING><CODE>1980</CODE></WARNING></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>".into())
                            }
                        }
                        crate::qualys::KNOWLEDGE => {
                            assert_eq!(query["ids"], "3001");
                            assert_eq!(query["details"], "All");
                            assert!(!query.contains_key("tag_set_include"));
                            ("200 OK", crate::tests::KNOWLEDGE_WITH_PROLOGUE.into())
                        }
                        "/auth" => {
                            assert!(headers.starts_with("POST "));
                            let form: BTreeMap<_, _> =
                                url::form_urlencoded::parse(&request_body).collect();
                            assert_eq!(form["username"], "fixture");
                            assert_eq!(form["password"], "fixture-password");
                            assert_eq!(form["token"], "true");
                            ("200 OK", "fixture-qualys-token".into())
                        }
                        "/rest/2.0/search/am/asset" => {
                            assert!(headers.starts_with("POST "));
                            assert!(
                                headers
                                    .to_ascii_lowercase()
                                    .contains("authorization: bearer fixture-qualys-token\r\n")
                            );
                            assert_eq!(query["includeFields"], "hostId,agent");
                            let filter: Value = serde_json::from_slice(&request_body).unwrap();
                            assert_eq!(
                                filter,
                                json!({"filters": [
                                    {"field": "tags.name", "operator": "EQUALS", "value": "Fleet tag"}
                                ]})
                            );
                            let data = match query
                                .get("lastSeenAssetId")
                                .map(|cursor| cursor.as_ref())
                            {
                                None => json!({
                                    "responseCode": "SUCCESS", "count": 1, "hasMore": 1, "lastSeenAssetId": 10,
                                    "assetListData": {"asset": [{"hostId": 1, "agent": {"lastInventory": 1767225600000_i64}}]}
                                }),
                                Some("10") => json!({
                                    "responseCode": "SUCCESS", "count": 1, "hasMore": 0,
                                    "assetListData": {"asset": [{"hostId": 2, "agent": {"lastInventory": 0}}]}
                                }),
                                cursor => panic!("Unexpected inventory cursor {cursor:?}"),
                            };
                            ("200 OK", data.to_string())
                        }
                        "/api/v1/oauth/token" => {
                            assert!(headers.starts_with("POST "));
                            let header = headers.to_ascii_lowercase();
                            assert!(
                                header.contains(
                                    "content-type: application/x-www-form-urlencoded\r\n"
                                )
                            );
                            let form: BTreeMap<_, _> =
                                url::form_urlencoded::parse(&request_body).collect();
                            assert_eq!(form["grant_type"], "client_credentials");
                            assert_eq!(form["client_id"], "fixture-client");
                            assert_eq!(form["client_secret"], "fixture&secret");
                            (
                                "200 OK",
                                json!({"access_token": "fixture-token", "expires_in": 120})
                                    .to_string(),
                            )
                        }
                        "/api/v4/computers-inventory" => {
                            assert!(
                                headers
                                    .to_ascii_lowercase()
                                    .contains("authorization: bearer fixture-token\r\n")
                            );
                            assert_eq!(query["filter"], "hardware.serialNumber=in=(SER1,SER2)");
                            assert_eq!(query["sort"], "id:asc");
                            let sections: Vec<_> = url
                                .query_pairs()
                                .filter_map(|(key, value)| (key == "section").then_some(value))
                                .collect();
                            assert_eq!(
                                sections,
                                [
                                    "GENERAL",
                                    "HARDWARE",
                                    "USER_AND_LOCATION",
                                    "EXTENSION_ATTRIBUTES"
                                ]
                            );
                            let request = observed_jamf.fetch_add(1, Ordering::Relaxed);
                            if request == 0 {
                                assert_eq!(query["page"], "0");
                                let mut results =
                                    vec![json!({"hardware": {"serialNumber": "OUTSIDE"}}); 24];
                                results.push(json!({
                                    "hardware": {
                                        "serialNumber": "ser1",
                                        "model": "MacBook Air",
                                        "extensionAttributes": [
                                            {"name": "Computer Uptime", "values": [" 2 dagen, 5 uur "]}
                                        ]
                                    },
                                    "general": {
                                        "assetTag": "GENERAL-123",
                                        "lastEnrolledDate": "2026-01-05T13:40:00Z",
                                        "lastContact": "2026-01-06T09:00:00Z",
                                        "lastCheckIn": "2026-01-06T09:15:00Z",
                                        "lastLoggedInUsernameMdm": "demo-user",
                                        "lastLoggedInUsernameMdmTimestamp": "2026-01-06T08:55:00Z",
                                        "lastLoggedInUsernameBinary": "demo-local-user",
                                        "lastLoggedInUsernameBinaryTimestamp": "2026-01-05T09:15:00Z",
                                        "extensionAttributes": [
                                            {"name": "Local Full Name", "values": ["Sam Voorbeeld"]},
                                            {"name": "NoMAD Email", "values": ["", "sam.voorbeeld@example.com"]},
                                            {"name": "NoMAD Display Name", "values": ["Sam Voorbeeld (IT)"]},
                                            {"name": " NoMAD Short Username ", "values": ["svoorbeeld"]}
                                        ]
                                    },
                                    "userAndLocation": {
                                        "email": "demo-user@example.com",
                                        "username": "assigned-fixture",
                                        "extensionAttributes": [{"name": "Inventory Asset Tag", "values": ["STICKER-456"]}]
                                    },
                                    "extensionAttributes": [
                                        {"name": "Inventory Asset Tag", "values": [""]}
                                    ]
                                }));
                                (
                                    "200 OK",
                                    json!({"totalCount": 26, "results": results}).to_string(),
                                )
                            } else if request == 1 {
                                assert_eq!(query["page"], "1");
                                ("200 OK", json!({"totalCount": 26, "results": [{"hardware": {"serialNumber": "OUTSIDE"}}]}).to_string())
                            } else {
                                ("503 Service Unavailable", "Fixture unavailable".into())
                            }
                        }
                        _ => panic!("Unexpected fixture path"),
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                });
            }
        });
        let directory = tempfile::tempdir()?;
        let qualys = Qualys::new(
            format!("http://{address}").parse()?,
            "fixture".into(),
            Zeroizing::new("fixture-password".into()),
            "Fleet tag".into(),
        )?
        .with_inventory_origin(Some(format!("http://{address}").parse()?));
        let fleet = Fleet::open(
            directory.path(),
            "fixture",
            qualys,
            Some(Jamf::new(
                format!("http://{address}").parse()?,
                "fixture-client".into(),
                Zeroizing::new("fixture&secret".into()),
            )?),
            RemediationHours::default(),
        )?;
        assert_eq!(fleet.start(true).await?["started"], true);
        tokio::time::timeout(Duration::from_secs(5), async {
            while fleet.importing() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        let published = fleet
            .store
            .access(|store, db| {
                let status = store.status(db)?;
                let published = status.published.expect("Fleet should be published");
                let imported = hosts(db, published.generation, None)?;
                let activity = imported[0].activity.as_ref().unwrap();
                assert_eq!(activity.username.as_deref(), Some("qualys-fixture"));
                assert_eq!(
                    activity.last_inventory.as_deref(),
                    Some("2026-01-01T00:00:00+00:00")
                );
                assert_eq!(
                    activity.jamf,
                    Some(kwetsbaarhedenserver::protocol::JamfInventory {
                        last_online: Some("2026-01-06T09:15:00+00:00".into()),
                        enrolled: Some("2026-01-05T13:40:00+00:00".into()),
                        username: Some("demo-user".into()),
                        email: Some("demo-user@example.com".into()),
                        model: Some("MacBook Air".into()),
                        uptime: Some("2 dagen, 5 uur".into()),
                        full_name: Some("Sam Voorbeeld".into()),
                        nomad_email: Some("sam.voorbeeld@example.com".into()),
                        display_name: Some("Sam Voorbeeld (IT)".into()),
                        user_short_name: Some("svoorbeeld".into()),
                        asset_tag: Some("STICKER-456".into()),
                    })
                );
                assert!(imported[1].activity.as_ref().unwrap().jamf.is_none());
                assert!(
                    imported[1]
                        .activity
                        .as_ref()
                        .unwrap()
                        .last_inventory
                        .is_none()
                );
                Ok(published)
            })
            .await?;
        let admin = fleet
            .handle(
                Role::Admin,
                Request {
                    id: "fixture".into(),
                    operation: Operation::Finding { qid: 3001 },
                },
            )
            .await;
        assert_eq!(admin["result"]["finding"]["affected"], 2);
        assert_eq!(
            admin["result"]["finding"]["description"],
            "Werk het voorbeeldpakket bij."
        );
        assert_eq!(admin["result"]["finding"]["knowledgeStale"], false);
        let device = fleet
            .handle(
                Role::Device,
                Request {
                    id: "fixture".into(),
                    operation: Operation::DeviceGet {
                        serial: "SER1".into(),
                    },
                },
            )
            .await;
        assert_eq!(
            device["result"]["findings"][0]["description"],
            "Werk het voorbeeldpakket bij."
        );
        assert!(device["result"]["host"].get("activity").is_none());
        assert_eq!(
            device["result"]["findings"][0]["detectionResults"],
            json!([
                "Application Name\tVersion\tLocation\nVoorbeeldruntime\t1.2.3\t/Applications/Voorbeeld-1.app"
            ])
        );
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        assert_eq!(fleet.start(true).await?["started"], false);
        assert!(published.published_at > 0);
        assert_eq!(fleet.start(false).await?["started"], true);
        tokio::time::timeout(Duration::from_secs(5), async {
            while fleet.importing() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        assert_eq!(counter.load(Ordering::Relaxed), 4);
        assert_eq!(jamf_requests.load(Ordering::Relaxed), 3);
        let fallback = fleet
            .store
            .access(move |store, db| {
                let status = store.status(db)?;
                assert_eq!(status.state, "published");
                let fallback = status.published.unwrap();
                assert_ne!(fallback.generation, published.generation);
                let imported = hosts(db, fallback.generation, None)?;
                let activity = imported[0].activity.as_ref().unwrap();
                assert_eq!(activity.username.as_deref(), Some("qualys-fixture"));
                assert!(activity.jamf.is_none());
                Ok(fallback)
            })
            .await?;
        assert_eq!(fleet.start(false).await?["started"], true);
        tokio::time::timeout(Duration::from_secs(5), async {
            while fleet.importing() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        fleet
            .store
            .access(move |store, db| {
                let status = store.status(db)?;
                assert_eq!(status.state, "failed");
                assert_eq!(status.published.unwrap().generation, fallback.generation);
                Ok(())
            })
            .await?;
        mock.abort();
        Ok(())
    }

    struct Pin(russh::keys::PublicKey);
    impl client::Handler for Pin {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(matches!(key, PublicKeyOrCertificate::PublicKey {key,..} if key == &self.0))
        }
    }

    async fn request(
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        operation: Operation,
    ) -> Result<Value> {
        let bytes = serde_json::to_vec(&Request {
            id: "test".into(),
            operation,
        })?;
        stream.write_u32(bytes.len() as u32).await?;
        stream.write_all(&bytes).await?;
        let len = stream.read_u32().await?;
        let mut bytes = vec![0; len as usize];
        stream.read_exact(&mut bytes).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    #[tokio::test]
    async fn ssh_keeps_roles_separate_and_serves_fleet_reads_without_qualys() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(45), async {
            let dir = tempfile::tempdir()?;
            let fake = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let fake_address = fake.local_addr()?;
            let count = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&count);
            let network_guard = tokio::spawn(async move {
                while let Ok((_stream, _)) = fake.accept().await {
                    observed.fetch_add(1, Ordering::Relaxed);
                }
            });
            let quant = Qualys::new(
                format!("http://{fake_address}").parse()?,
                "fixture".into(),
                Zeroizing::new("fixture-password".into()),
                "fixture".into(),
            )?;
            let fleet = Fleet::open(
                dir.path(),
                "fixture",
                quant,
                None,
                RemediationHours::default(),
            )?;
            fleet
                .store
                .access(|store, db| store.ingest(db, fixture(1000, true)))
                .await?;

            let path = dir.path().join("secrets");
            let key = crate::settings::init(&path)?;
            let pin = key.public_key().clone();
            let device = "fixture-device-secret-only";
            let admin = "fixture-admin-secret-only";
            crate::settings::set_secret(
                &path,
                crate::settings::SHARED_SECRET,
                Zeroizing::new(device.into()),
            )?;
            assert!(
                crate::settings::set_secret(
                    &path,
                    crate::settings::ADMIN_SECRET,
                    Zeroizing::new(device.into())
                )
                .is_err()
            );
            crate::settings::set_secret(
                &path,
                crate::settings::ADMIN_SECRET,
                Zeroizing::new(admin.into()),
            )?;
            let service = crate::ssh::Service {
                api: Arc::clone(&fleet),
                device: crate::password_hash(&path, crate::settings::SHARED_SECRET)?,
                admin: crate::password_hash(&path, crate::settings::ADMIN_SECRET)?,
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let (stop, receiver) = tokio::sync::watch::channel(false);
            let server = tokio::spawn(crate::ssh::serve_service(listener, key, service, receiver));

            let fingerprint = pin.fingerprint(russh::keys::HashAlg::Sha256).to_string();
            let wrong_key =
                russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)?;
            let mut config = kwetsbaarhedenserver::transport::ClientConfig {
                host: address.ip().to_string(),
                port: address.port(),
                fingerprint: wrong_key
                    .public_key()
                    .fingerprint(russh::keys::HashAlg::Sha256)
                    .to_string(),
                password: Zeroizing::new(device.into()),
            };
            assert!(
                kwetsbaarhedenserver::transport::Connection::connect(&config, false)
                    .await
                    .is_err()
            );
            config.fingerprint = fingerprint.clone();
            assert!(
                kwetsbaarhedenserver::transport::Connection::connect(&config, true)
                    .await
                    .is_err()
            );

            for (name, secret) in [(DEVICE_USER, device), (ADMIN_USER, admin)] {
                let mut client = client::connect(
                    Arc::new(client::Config::default()),
                    address,
                    Pin(pin.clone()),
                )
                .await?;
                assert!(client.authenticate_password(name, secret).await?.success());
                let mut channel = client.channel_open_session().await?;
                channel.request_shell(true).await?;
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
                channel.request_subsystem(true, "sftp").await?;
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
                channel.request_subsystem(true, SUBSYSTEM).await?;
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
                let mut stream = channel.into_stream();
                if name == DEVICE_USER {
                    assert_eq!(
                        request(
                            &mut stream,
                            Operation::SetHidden {
                                qid: 3001,
                                hidden: true
                            }
                        )
                        .await?["error"]["code"],
                        "forbidden"
                    );
                    assert_eq!(
                        request(&mut stream, Operation::StartImport).await?["error"]["code"],
                        "forbidden"
                    );
                    assert_eq!(
                        request(&mut stream, Operation::Hosts).await?["error"]["code"],
                        "forbidden"
                    );
                    let result = request(
                        &mut stream,
                        Operation::DeviceGet {
                            serial: "TEST1".into(),
                        },
                    )
                    .await?;
                    assert_eq!(result["result"]["host"]["id"], 1);
                    assert_eq!(result["result"]["host"]["count"], 10);
                } else {
                    let result = request(&mut stream, Operation::Findings).await?;
                    assert_eq!(result["result"][0]["affected"], 1000);
                }
            }
            config.password = Zeroizing::new(admin.into());
            let mut admin_client =
                kwetsbaarhedenserver::transport::Connection::connect(&config, true).await?;
            let markdown = "Voorbeeldinstructie voor het oplossen.\n".repeat(10_000);
            let saved: Solution = admin_client
                .call(Operation::SaveSolution {
                    id: None,
                    revision: None,
                    title: "Uitgebreide voorbeeldoplossing".into(),
                    markdown: markdown.clone(),
                })
                .await?;
            assert!(saved.markdown == markdown);
            let solutions: Vec<Solution> = admin_client.call(Operation::Solutions).await?;
            assert!(
                solutions
                    .iter()
                    .any(|entry| entry.id == saved.id && entry.markdown == markdown)
            );
            drop(admin_client);

            let mut clients = tokio::task::JoinSet::new();
            for id in 1..=16 {
                let config = kwetsbaarhedenserver::transport::ClientConfig {
                    host: address.ip().to_string(),
                    port: address.port(),
                    fingerprint: fingerprint.clone(),
                    password: Zeroizing::new(device.into()),
                };
                clients.spawn(async move {
                    let mut client =
                        kwetsbaarhedenserver::transport::Connection::connect(&config, false)
                            .await?;
                    let list: DeviceList = client
                        .call(Operation::DeviceGet {
                            serial: format!("TEST{id}"),
                        })
                        .await?;
                    assert_eq!(list.host.id, id);
                    Ok::<_, anyhow::Error>(())
                });
            }
            while let Some(result) = clients.join_next().await {
                result??;
            }
            let mut reads = tokio::task::JoinSet::new();
            for id in 1..=1000 {
                let fleet = Arc::clone(&fleet);
                reads.spawn(async move {
                    let reply = fleet
                        .handle(
                            Role::Device,
                            Request {
                                id: "test".into(),
                                operation: Operation::DeviceVersion {
                                    serial: format!("TEST{id}"),
                                },
                            },
                        )
                        .await;
                    assert!(reply["result"]["generation"].is_number(), "{reply}");
                });
                if reads.len() == 32 {
                    reads.join_next().await.unwrap()?;
                }
            }
            while let Some(result) = reads.join_next().await {
                result?;
            }
            assert_eq!(count.load(Ordering::Relaxed), 0);
            stop.send(true)?;
            server.await??;
            network_guard.abort();
            Ok(())
        })
        .await?
    }
}
