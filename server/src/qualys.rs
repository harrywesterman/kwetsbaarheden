use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use kwetsbaarhedenserver::protocol::HostActivity;
use regex::Regex;
use reqwest::{Client, Response, Url};
use roxmltree::{Document, Error as XmlError, Node};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub const HOSTS: &str = "/api/5.0/fo/asset/host/";
pub const DETECTIONS: &str = "/api/5.0/fo/asset/host/vm/detection/";
pub const KNOWLEDGE: &str = "/api/2.0/fo/knowledge_base/vuln/";
const MAX_XML_BYTES: usize = 16 * 1024 * 1024;
static EXTERNAL_DOCTYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\A<!DOCTYPE[ \t\r\n]+[A-Z_][A-Z_0-9]*[ \t\r\n]+SYSTEM[ \t\r\n]+(?:"[^"<>]*"|'[^'<>]*')[ \t\r\n]*>"#).unwrap()
});

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Host {
    pub host_id: u64,
    pub name: String,
    pub fqdn: String,
    pub netbios: String,
    pub ip: String,
    pub serial: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub agent_status: Option<String>,
    pub last_scan: Option<String>,
    pub last_vuln_scan: Option<String>,
    #[serde(default)]
    pub activity: HostActivity,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Detection {
    pub id: String,
    pub qid: u64,
    pub severity: Option<u8>,
    pub detection_score: Option<u8>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub status: Option<String>,
    pub port: Option<String>,
    pub first_detected: Option<String>,
    pub last_detected: Option<String>,
    pub results: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Details {
    pub title: Option<String>,
    pub cves: Vec<String>,
    pub cvss_scores: Vec<String>,
    pub diagnosis: Option<String>,
    pub consequence: Option<String>,
    pub solution: Option<String>,
    pub software: Vec<String>,
    pub references: Vec<String>,
}

pub struct Qualys {
    client: Client,
    origin: Url,
    inventory_origin: Option<Url>,
    username: String,
    password: Zeroizing<String>,
    tag: String,
    requests: Semaphore,
    background_requests: Semaphore,
    retry_after: Mutex<Option<Instant>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InventoryPage {
    response_code: String,
    count: usize,
    has_more: u8,
    last_seen_asset_id: Option<u64>,
    asset_list_data: Option<InventoryList>,
}

#[derive(Deserialize)]
struct InventoryList {
    asset: Vec<InventoryAsset>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InventoryAsset {
    host_id: Option<u64>,
    agent: Option<InventoryAgent>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InventoryAgent {
    last_inventory: Option<i64>,
}

async fn read_body(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    let status = response.status();
    ensure!(status.is_success(), "Qualys HTTP {}", status.as_u16());
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            body.len() + chunk.len() <= limit,
            "Qualys response exceeds the size limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl Qualys {
    pub fn new(
        origin: Url,
        username: String,
        password: Zeroizing<String>,
        tag: String,
    ) -> Result<Self> {
        let client = Client::builder()
            .tls_backend_native()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            client,
            origin,
            inventory_origin: None,
            username,
            password,
            tag,
            requests: Semaphore::new(2),
            background_requests: Semaphore::new(1),
            retry_after: Mutex::new(None),
        })
    }

    pub fn with_inventory_origin(mut self, origin: Option<Url>) -> Self {
        self.inventory_origin = origin;
        self
    }

    pub async fn enrich_inventory(&self, hosts: &mut [Host]) -> Result<()> {
        let Some(origin) = self.inventory_origin.as_ref().filter(|_| !hosts.is_empty()) else {
            return Ok(());
        };
        let login = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("username", &self.username)
            .append_pair("password", &self.password)
            .append_pair("token", "true")
            .finish();
        let response = self
            .client
            .post(origin.join("/auth")?)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(login)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let token = Zeroizing::new(
            String::from_utf8(read_body(response, 16 * 1024).await?)
                .map_err(|_| anyhow!("Invalid Qualys inventory token"))?,
        );
        ensure!(!token.trim().is_empty(), "Missing Qualys inventory token");

        let filter = serde_json::json!({"filters": [
            {"field": "tags.name", "operator": "EQUALS", "value": self.tag}
        ]})
        .to_string();
        let endpoint = origin.join("/rest/2.0/search/am/asset")?;
        let host_ids: HashSet<_> = hosts.iter().map(|host| host.host_id).collect();
        let mut inventory = BTreeMap::new();
        let mut cursor = 0;
        for _ in 0..1000 {
            let mut url = endpoint.clone();
            url.query_pairs_mut()
                .append_pair("includeFields", "hostId,agent");
            if cursor != 0 {
                url.query_pairs_mut()
                    .append_pair("lastSeenAssetId", &cursor.to_string());
            }
            let response = self
                .client
                .post(url)
                .bearer_auth(token.trim())
                .header(reqwest::header::ACCEPT, "application/json")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(filter.clone())
                .send()
                .await
                .map_err(reqwest::Error::without_url)?;
            let page: InventoryPage =
                serde_json::from_slice(&read_body(response, MAX_XML_BYTES).await?)
                    .map_err(|_| anyhow!("Invalid Qualys inventory page"))?;
            ensure!(
                page.response_code == "SUCCESS",
                "Qualys inventory request failed"
            );
            let assets = page
                .asset_list_data
                .map(|list| list.asset)
                .unwrap_or_default();
            ensure!(
                assets.len() == page.count,
                "Incomplete Qualys inventory page"
            );
            for asset in assets {
                if let Some(host) = asset.host_id.filter(|id| host_ids.contains(id))
                    && let Some(ms) = asset
                        .agent
                        .and_then(|agent| agent.last_inventory)
                        .filter(|ms| *ms > 0)
                    && let Some(stamp) = chrono::DateTime::from_timestamp_millis(ms)
                {
                    let latest = inventory.entry(host).or_insert(stamp);
                    *latest = (*latest).max(stamp);
                }
            }
            match page.has_more {
                0 => {
                    for host in hosts {
                        host.activity.last_inventory =
                            inventory.get(&host.host_id).map(|date| date.to_rfc3339());
                    }
                    return Ok(());
                }
                1 => {
                    cursor = page
                        .last_seen_asset_id
                        .filter(|id| *id > cursor)
                        .context("Qualys inventory cursor did not advance")?;
                }
                _ => bail!("Invalid Qualys inventory pagination"),
            }
        }
        bail!("Qualys inventory exceeds the page limit")
    }

    async fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<String> {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.query_pairs_mut()
            .append_pair("action", "list")
            .extend_pairs(query);
        if matches!(path, HOSTS | DETECTIONS) {
            url.query_pairs_mut()
                .append_pair("use_tags", "1")
                .append_pair("tag_set_by", "name")
                .append_pair("tag_set_include", &self.tag);
        }
        let _background = if path != DETECTIONS {
            Some(self.background_requests.acquire().await?)
        } else {
            None
        };
        let _permit = self.requests.acquire().await?;
        ensure!(
            !self
                .retry_after
                .lock()
                .unwrap()
                .is_some_and(|until| until > Instant::now()),
            "Qualys retry cooldown"
        );
        let response = self
            .client
            .get(url)
            .header("X-Requested-With", "Kwetsbaarhedenserver")
            .header("Accept", "application/xml, text/xml")
            .basic_auth(&self.username, Some(self.password.as_str()))
            .send()
            .await
            .map_err(|error| error.without_url())?;
        let status = response.status();
        if matches!(status.as_u16(), 429 | 503) {
            let delay = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|header| header.to_str().ok())
                .and_then(|value| {
                    value
                        .parse::<u64>()
                        .ok()
                        .map(Duration::from_secs)
                        .or_else(|| {
                            httpdate::parse_http_date(value).ok().and_then(|time| {
                                time.duration_since(std::time::SystemTime::now()).ok()
                            })
                        })
                })
                .unwrap_or(Duration::from_secs(30));
            let mut cooldown = self.retry_after.lock().unwrap();
            let until =
                Instant::now() + delay.clamp(Duration::from_secs(1), Duration::from_secs(86_400));
            *cooldown = Some(cooldown.map_or(until, |previous| previous.max(until)));
        }
        String::from_utf8(read_body(response, MAX_XML_BYTES).await?)
            .context("Qualys XML is not UTF-8")
    }

    pub async fn hosts(&self) -> Result<(Vec<Host>, Vec<String>)> {
        let mut all = Vec::new();
        let mut sources = Vec::new();
        let mut seen = HashSet::new();
        let mut cursor = 0;
        for _ in 0..100 {
            let cursor_value = cursor.to_string();
            let mut query = vec![
                ("truncation_limit", "1000"),
                ("details", "All"),
                ("host_metadata", "all"),
            ];
            if cursor != 0 {
                query.push(("id_min", cursor_value.as_str()));
            }
            let xml = self.get(HOSTS, &query).await?;
            let (hosts, next) = parse_hosts(&xml)?;
            all.extend(hosts.into_iter().filter(|host| seen.insert(host.host_id)));
            sources.push(xml);
            ensure!(
                sources.iter().map(String::len).sum::<usize>() <= 128 * 1024 * 1024,
                "Qualys host index exceeds the size limit"
            );
            match next {
                None => return Ok((all, sources)),
                Some(next) if next > cursor => cursor = next,
                Some(_) => bail!("Qualys host cursor did not advance"),
            }
        }
        bail!("Qualys host index exceeds the page limit")
    }

    pub async fn detection_batch(
        &self,
        host_ids: &BTreeSet<u64>,
    ) -> Result<BTreeMap<u64, Vec<Detection>>> {
        let ids = host_ids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut cursor = 0;
        let mut output = BTreeMap::new();
        for _ in 0..100 {
            let cursor_value = cursor.to_string();
            let mut query = vec![
                ("ids", ids.as_str()),
                ("show_qds", "1"),
                ("show_results", "1"),
                ("status", "New,Active,Re-Opened"),
                ("truncation_limit", "25"),
            ];
            if cursor != 0 {
                query.push(("id_min", cursor_value.as_str()));
            }
            let xml = self.get(DETECTIONS, &query).await?;
            let (entries, next) = parse_detection_hosts(&xml, host_ids)?;
            for (id, rows) in entries {
                ensure!(
                    output.insert(id, rows).is_none(),
                    "Qualys repeated a detection host across pages"
                );
            }
            match next {
                None => return Ok(output),
                Some(next) if next > cursor => cursor = next,
                _ => bail!("Qualys detection cursor did not advance"),
            }
        }
        bail!("Qualys detection batch exceeds the page limit")
    }

    pub async fn knowledge(
        &self,
        qids: &BTreeSet<u64>,
    ) -> Result<(BTreeMap<u64, Details>, String)> {
        let ids = qids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let xml = self
            .get(KNOWLEDGE, &[("ids", &ids), ("details", "All")])
            .await?;
        let details = parse_knowledge(&xml)?;
        ensure!(
            details.keys().all(|qid| qids.contains(qid)),
            "Qualys returned an unrequested QID"
        );
        Ok((details, xml))
    }
}

fn element(node: Node<'_, '_>, name: &str) -> bool {
    node.is_element() && node.tag_name().name() == name
}

fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children().find(|node| element(*node, name))
}

fn text(node: Node<'_, '_>) -> String {
    node.children()
        .filter(Node::is_text)
        .filter_map(|child| child.text())
        .collect::<String>()
        .trim()
        .to_owned()
}

fn value(node: Node<'_, '_>, name: &str) -> Option<String> {
    child(node, name)
        .map(text)
        .filter(|value| !value.is_empty())
}

fn id(node: Node<'_, '_>, name: &str) -> Result<u64> {
    value(node, name)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|id| *id > 0)
        .map(|id| id as u64)
        .with_context(|| format!("Qualys XML contains a missing or invalid {name}"))
}

fn parse_xml(xml: &str) -> Result<Document<'_>> {
    let input = xml.trim_start_matches('\u{feff}').trim_start();
    let mut tail = input;
    // XML allows comments and processing instructions before the external declaration.
    while let Some(end) = if tail.starts_with("<!--") {
        tail.find("-->").map(|index| index + 3)
    } else if tail.starts_with("<?") {
        tail.find("?>").map(|index| index + 2)
    } else {
        None
    } {
        tail = tail[end..].trim_start();
    }

    if ["<!doctype html", "<html"].iter().any(|marker| {
        tail.get(..marker.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(marker))
    }) {
        bail!("Qualys returned an HTML page instead of API XML");
    }

    let payload = if let Some(declaration) = EXTERNAL_DOCTYPE.find(tail) {
        // Validate the skipped prologue and keep DTD processing disabled for the payload.
        let prologue = &input[..input.len() - tail.len()];
        let check = format!("{prologue}<prologue/>");
        Document::parse_with_options(&check, xml_options()).map_err(xml_parse_error)?;
        &tail[declaration.end()..]
    } else {
        input
    };
    Document::parse_with_options(payload, xml_options()).map_err(xml_parse_error)
}

fn xml_parse_error(error: XmlError) -> anyhow::Error {
    // Parser errors can contain fragments of the response, such as tag or entity names.
    let reason = match error {
        XmlError::DtdDetected | XmlError::InvalidExternalID(_) => "unsupported DTD declaration",
        XmlError::UnclosedRootNode | XmlError::UnexpectedEndOfStream => "unexpected end",
        XmlError::UnknownEntityReference(_, _) | XmlError::MalformedEntityReference(_) => {
            "invalid entity reference"
        }
        XmlError::NonXmlChar(_, _) => "forbidden XML character",
        XmlError::NodesLimitReached => "node limit exceeded",
        _ => "invalid document structure",
    };
    anyhow!("Invalid Qualys XML ({reason}, position {})", error.pos())
}

fn xml_options<'input>() -> roxmltree::ParsingOptions<'input> {
    roxmltree::ParsingOptions {
        nodes_limit: 1_000_000,
        ..Default::default()
    }
}

fn response<'a, 'input>(doc: &'a Document<'input>, expected: &str) -> Result<Node<'a, 'input>> {
    let root = doc.root_element();
    let response_node = child(root, "RESPONSE");
    if let Some(code) = response_node.and_then(|node| value(node, "CODE")) {
        let parsed = code
            .parse::<u32>()
            .context("Qualys error code was malformed")?;
        ensure!(parsed == 0, "Qualys XML error code {parsed}");
    }
    if expected == "HOST_LIST_OUTPUT" && element(root, "ASSET_HOST_LIST") {
        return Ok(root);
    }
    ensure!(element(root, expected), "Unexpected Qualys XML root");
    response_node.context("Qualys XML has no RESPONSE")
}

fn next_cursor(doc: &Document<'_>) -> Result<Option<u64>> {
    let warnings: Vec<_> = doc
        .descendants()
        .filter(|node| element(*node, "WARNING"))
        .collect();
    if warnings.is_empty() {
        return Ok(None);
    }
    ensure!(
        warnings.len() == 1,
        "Qualys gave multiple pagination warnings"
    );
    let raw = value(warnings[0], "URL").context("Qualys warning has no next page")?;
    let base = Url::parse("https://unused.invalid/").unwrap();
    let url = base
        .join(&raw.replace("&amp;", "&"))
        .map_err(|_| anyhow!("Invalid Qualys cursor URL"))?;
    let mut cursors = url
        .query_pairs()
        .filter(|(key, _)| key == "id_min")
        .map(|(_, value)| value.into_owned());
    let cursor = cursors
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|cursor| *cursor > 0)
        .context("Invalid Qualys cursor")?;
    ensure!(cursors.next().is_none(), "Ambiguous Qualys cursor");
    Ok(Some(cursor))
}

pub fn parse_hosts(xml: &str) -> Result<(Vec<Host>, Option<u64>)> {
    let doc = parse_xml(xml)?;
    let response = response(&doc, "HOST_LIST_OUTPUT")?;
    let mut hosts = Vec::new();
    for node in response
        .descendants()
        .filter(|node| element(*node, "HOST") || element(*node, "ASSET_HOST"))
    {
        let mut values = BTreeMap::new();
        let mut profiles = BTreeMap::new();
        for field in node.descendants().skip(1).filter(Node::is_element) {
            let name = field.tag_name().name().to_ascii_uppercase();
            if field
                .ancestors()
                .skip(1)
                .any(|n| element(n, "HOST_PROFILES"))
            {
                if matches!(name.as_str(), "NAME" | "HOSTNAME")
                    && let Some(profile_value) =
                        field.parent().and_then(|parent| value(parent, "VALUE"))
                {
                    profiles
                        .entry(text(field).to_lowercase())
                        .or_insert(profile_value);
                }
            } else if !field.ancestors().skip(1).any(|n| element(n, "TAG")) {
                let field_text = text(field);
                if !field_text.is_empty() {
                    values.entry(name).or_insert(field_text);
                }
            }
        }
        let field = |names: &[&str]| names.iter().find_map(|key| values.get(*key).cloned());
        let profile = |names: &[&str]| names.iter().find_map(|key| profiles.get(*key).cloned());
        let fqdn = field(&["DNS"]).unwrap_or_default();
        hosts.push(Host {
            host_id: id(node, "ID")?,
            name: field(&["NAME", "HOSTNAME", "OS_HOSTNAME"])
                .or_else(|| profile(&["hostname"]))
                .unwrap_or_else(|| fqdn.clone()),
            fqdn,
            netbios: field(&["NETBIOS"]).unwrap_or_default(),
            ip: field(&["IP"]).unwrap_or_default(),
            serial: field(&["BIOS_SERIAL_NUMBER", "SERIAL_NUMBER", "SERIAL"]).or_else(|| {
                profile(&[
                    "serial_number",
                    "serial number",
                    "serialnumber",
                    "biosserialnumber",
                    "bios_serial_number",
                    "serial",
                ])
            }),
            os_name: field(&["OS", "OS_NAME"]).or_else(|| {
                profile(&["os_name", "os name", "operating_system", "operating system"])
            }),
            os_version: field(&["OS_VERSION"]).or_else(|| profile(&["os_version", "os version"])),
            agent_status: field(&["AGENT_STATUS"]),
            last_scan: field(&["LAST_ACTIVITY", "LAST_SCAN"]),
            last_vuln_scan: field(&["LAST_VULN_SCAN_DATETIME", "LAST_VM_SCANNED_DATE"]),
            activity: HostActivity {
                last_online: field(&["LAST_CHECKED_IN", "LAST_CHECKIN", "LAST_ACTIVITY"]),
                last_inventory: None,
                last_upload: field(&[
                    "LAST_STATUS_UPLOAD",
                    "LAST_STATUS_UPLOAD_DATETIME",
                    "LAST_STATUS_UPLOAD_DATE",
                ])
                .or_else(|| profile(&["last status upload", "last_status_upload"])),
                enrolled: field(&["LAST_ENROLLED", "ENROLLED_AT", "ENROLLMENT_DATE"])
                    .or_else(|| profile(&["last enrolled", "enrollment date", "enrollment_date"])),
                username: field(&[
                    "LOCAL_USERNAME",
                    "LAST_LOGGED_ON_USER",
                    "LAST_LOGGED_IN_USER",
                ])
                .or_else(|| profile(&["local username", "local_username", "last logged on user"])),
                email: field(&["USER_EMAIL", "LAST_LOGGED_ON_USER_EMAIL"])
                    .or_else(|| profile(&["user email", "user_email", "email"])),
                upn: field(&["USER_PRINCIPAL_NAME", "USER_UPN", "UPN"])
                    .or_else(|| profile(&["user principal name", "user_principal_name", "upn"])),
                jamf: None,
            },
        });
    }
    Ok((hosts, next_cursor(&doc)?))
}

type DetectionPage = (BTreeMap<u64, Vec<Detection>>, Option<u64>);

pub(crate) fn parse_detection_hosts(xml: &str, requested: &BTreeSet<u64>) -> Result<DetectionPage> {
    let doc = parse_xml(xml)?;
    let response = response(&doc, "HOST_LIST_VM_DETECTION_OUTPUT")?;
    let cursor = next_cursor(&doc)?;
    let mut hosts = BTreeMap::new();
    for host in response.descendants().filter(|node| element(*node, "HOST")) {
        let host_id = id(host, "ID")?;
        ensure!(
            requested.contains(&host_id),
            "Qualys returned detections for a different host"
        );
        let mut detections = Vec::new();
        let mut seen = HashSet::new();
        for node in host
            .children()
            .filter(|node| element(*node, "DETECTION_LIST"))
            .flat_map(|list| list.children().filter(|node| element(*node, "DETECTION")))
        {
            let qid = id(node, "QID")?;
            let identity = format!(
                "{qid}-{}",
                value(node, "UNIQUE_VULN_ID")
                    .unwrap_or_else(|| format!("rij-{}", detections.len()))
            );
            if seen.insert(identity.clone()) {
                detections.push(Detection {
                    id: identity,
                    qid,
                    severity: value(node, "SEVERITY").and_then(|value| value.parse().ok()),
                    detection_score: value(node, "QDS").and_then(|value| value.parse().ok()),
                    kind: value(node, "TYPE"),
                    status: value(node, "STATUS"),
                    port: value(node, "PORT"),
                    first_detected: value(node, "FIRST_FOUND_DATETIME"),
                    last_detected: value(node, "LAST_FOUND_DATETIME"),
                    results: value(node, "RESULTS"),
                });
            }
        }
        ensure!(
            hosts.insert(host_id, detections).is_none(),
            "Qualys repeated a detection host"
        );
    }
    Ok((hosts, cursor))
}

fn items<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Vec<Node<'a, 'input>> {
    child(node, name)
        .into_iter()
        .flat_map(|list| list.children().filter(Node::is_element))
        .collect()
}

static BREAKS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<\s*(?:br\s*/?|/?p|/?li)\s*>").unwrap());
static MARKUP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<\s*/?[A-Za-z][^>]*>").unwrap());

fn plain_text(value: String) -> String {
    MARKUP
        .replace_all(&BREAKS.replace_all(&value, "\n"), "")
        .trim()
        .to_owned()
}

pub fn parse_knowledge(xml: &str) -> Result<BTreeMap<u64, Details>> {
    let doc = parse_xml(xml)?;
    let response = response(&doc, "KNOWLEDGE_BASE_VULN_LIST_OUTPUT")?;
    ensure!(
        !doc.descendants().any(|node| element(node, "WARNING")),
        "Incomplete Qualys KnowledgeBase"
    );
    let mut details = BTreeMap::new();
    for node in response.descendants().filter(|node| element(*node, "VULN")) {
        let scores = ["CVSS", "CVSS_V3", "CVSS_V4"]
            .iter()
            .enumerate()
            .filter_map(|(index, key)| {
                let section = child(node, key)?;
                let base = value(section, "BASE")?;
                let suffix = value(section, "VECTOR_STRING")
                    .map(|vector| format!(" · {vector}"))
                    .unwrap_or_default();
                Some(format!("v{}: {base}{suffix}", index + 2))
            })
            .collect();
        details.insert(
            id(node, "QID")?,
            Details {
                title: value(node, "TITLE"),
                cves: items(node, "CVE_LIST")
                    .iter()
                    .filter_map(|item| value(*item, "ID"))
                    .collect(),
                cvss_scores: scores,
                diagnosis: value(node, "DIAGNOSIS").map(plain_text),
                consequence: value(node, "CONSEQUENCE").map(plain_text),
                solution: value(node, "SOLUTION").map(plain_text),
                software: items(node, "SOFTWARE_LIST")
                    .iter()
                    .map(|item| {
                        [value(*item, "VENDOR"), value(*item, "PRODUCT")]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .filter(|entry| !entry.is_empty())
                    .collect(),
                references: items(node, "VENDOR_REFERENCE_LIST")
                    .iter()
                    .filter_map(|item| value(*item, "URL"))
                    .collect(),
            },
        );
    }
    Ok(details)
}
