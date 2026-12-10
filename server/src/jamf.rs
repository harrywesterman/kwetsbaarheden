use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use kwetsbaarhedenserver::protocol::JamfInventory;
use reqwest::{Client, Response, StatusCode, Url};
use serde::{Deserialize, de::DeserializeOwned};
use zeroize::Zeroizing;

const INVENTORY_V4: &str = "/api/v4/computers-inventory";
const INVENTORY_V3: &str = "/api/v3/computers-inventory";
const PAGE_SIZE: usize = 25;
const MAX_PAGES: usize = 100;
const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;

pub struct Jamf {
    client: Client,
    origin: Url,
    client_id: String,
    secret: Zeroizing<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

struct Token {
    value: Zeroizing<String>,
    refresh_at: Instant,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InventoryPage {
    total_count: usize,
    results: Vec<Computer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Computer {
    general: Option<General>,
    hardware: Option<Hardware>,
    user_and_location: Option<UserAndLocation>,
    extension_attributes: Option<Vec<ExtensionAttribute>>,
}

#[derive(Deserialize)]
struct ExtensionAttribute {
    name: Option<String>,
    values: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct General {
    asset_tag: Option<String>,
    extension_attributes: Option<Vec<ExtensionAttribute>>,
    last_contact: Option<String>,
    last_contact_time: Option<String>,
    last_check_in: Option<String>,
    last_enrolled_date: Option<String>,
    last_logged_in_username_binary: Option<String>,
    last_logged_in_username_binary_timestamp: Option<String>,
    last_logged_in_username_mdm: Option<String>,
    last_logged_in_username_mdm_timestamp: Option<String>,
    last_logged_in_username_self_service: Option<String>,
    last_logged_in_username_self_service_timestamp: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hardware {
    serial_number: Option<String>,
    model: Option<String>,
    model_identifier: Option<String>,
    extension_attributes: Option<Vec<ExtensionAttribute>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserAndLocation {
    email: Option<String>,
    extension_attributes: Option<Vec<ExtensionAttribute>>,
}

impl Jamf {
    pub fn new(origin: Url, client_id: String, secret: Zeroizing<String>) -> Result<Self> {
        let client = Client::builder()
            .tls_backend_native()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(20))
            .build()
            .context("Cannot build Jamf Pro HTTP client")?;
        Ok(Self {
            client,
            origin,
            client_id,
            secret,
        })
    }

    async fn token(&self) -> Result<Token> {
        let started = Instant::now();
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "client_credentials")
            .append_pair("client_id", &self.client_id)
            .append_pair("client_secret", &self.secret)
            .finish();
        let response = self
            .client
            .post(self.origin.join("/api/v1/oauth/token")?)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("Jamf Pro OAuth request failed")?;
        let token: TokenResponse = read_json(response).await.context("Jamf Pro OAuth")?;
        ensure!(
            !token.access_token.is_empty() && token.expires_in > 0,
            "Invalid Jamf Pro OAuth token"
        );
        let refresh_at = started
            .checked_add(Duration::from_secs(token.expires_in.saturating_sub(5)))
            .context("Invalid Jamf Pro OAuth expiry")?;
        Ok(Token {
            value: Zeroizing::new(token.access_token),
            refresh_at,
        })
    }

    pub async fn inventory(
        &self,
        serials: BTreeSet<String>,
    ) -> Result<BTreeMap<String, JamfInventory>> {
        if serials.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut token = self.token().await?;
        let mut endpoint = INVENTORY_V4;
        let serials: Vec<_> = serials.iter().map(String::as_str).collect();
        let mut records: BTreeMap<String, Option<JamfInventory>> = BTreeMap::new();
        for batch in serials.chunks(PAGE_SIZE) {
            let filter = format!("hardware.serialNumber=in=({})", batch.join(","));
            let mut total = None;
            for page in 0..MAX_PAGES {
                if Instant::now() >= token.refresh_at {
                    token = self.token().await?;
                }
                let mut response = self.inventory_page(endpoint, &token, &filter, page).await?;
                if endpoint == INVENTORY_V4
                    && total.is_none()
                    && response.status() == StatusCode::NOT_FOUND
                {
                    endpoint = INVENTORY_V3;
                    response = self.inventory_page(endpoint, &token, &filter, page).await?;
                }
                let data: InventoryPage = read_json(response)
                    .await
                    .context("Jamf Pro computer inventory")?;
                let expected = *total.get_or_insert(data.total_count);
                let offset = page * PAGE_SIZE;
                ensure!(
                    expected <= MAX_PAGES * PAGE_SIZE
                        && expected == data.total_count
                        && data.results.len() == expected.saturating_sub(offset).min(PAGE_SIZE),
                    "Invalid Jamf Pro inventory pagination"
                );
                for computer in data.results {
                    let Some((serial, inventory)) = computer.inventory() else {
                        continue;
                    };
                    if batch.binary_search(&serial.as_str()).is_ok() {
                        match records.entry(serial) {
                            Entry::Vacant(record) => {
                                record.insert(Some(inventory));
                            }
                            Entry::Occupied(mut record) => {
                                record.insert(None);
                            }
                        }
                    }
                }
                if offset + PAGE_SIZE >= expected {
                    break;
                }
            }
        }
        Ok(records
            .into_iter()
            .filter_map(|(serial, record)| record.map(|record| (serial, record)))
            .collect())
    }

    async fn inventory_page(
        &self,
        endpoint: &str,
        token: &Token,
        filter: &str,
        page: usize,
    ) -> Result<Response> {
        let mut url = self.origin.join(endpoint)?;
        url.query_pairs_mut()
            .append_pair("section", "GENERAL")
            .append_pair("section", "HARDWARE")
            .append_pair("section", "USER_AND_LOCATION")
            .append_pair("section", "EXTENSION_ATTRIBUTES")
            .append_pair("page", &page.to_string())
            .append_pair("page-size", &PAGE_SIZE.to_string())
            .append_pair("sort", "id:asc")
            .append_pair("filter", filter);
        self.client
            .get(url)
            .bearer_auth(token.value.as_str())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("Jamf Pro inventory request failed")
    }
}

async fn read_json<T: DeserializeOwned>(mut response: Response) -> Result<T> {
    let status = response.status();
    ensure!(status.is_success(), "HTTP {}", status.as_u16());
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            body.len() + chunk.len() <= MAX_JSON_BYTES,
            "Jamf Pro response too large"
        );
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("Invalid Jamf Pro JSON"))
}

pub fn serial_key(value: &str) -> Option<String> {
    let serial = value.trim();
    (!serial.is_empty()
        && serial.len() <= 32
        && serial.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    .then(|| serial.to_ascii_uppercase())
}

fn field(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control))
        .then(|| value.to_owned())
}

fn date(value: Option<&str>) -> Option<DateTime<Utc>> {
    let stamp = DateTime::parse_from_rfc3339(value?).ok()?;
    (stamp.timestamp() > 0).then(|| stamp.with_timezone(&Utc))
}

impl Computer {
    fn inventory(self) -> Option<(String, JamfInventory)> {
        let hardware = self.hardware?;
        let serial = serial_key(hardware.serial_number.as_deref()?)?;
        let general = self.general.unwrap_or_default();
        let user = self.user_and_location.as_ref();
        let attributes = [
            self.extension_attributes.as_deref(),
            general.extension_attributes.as_deref(),
            hardware.extension_attributes.as_deref(),
            user.and_then(|user| user.extension_attributes.as_deref()),
        ];
        let extension = |name| {
            attributes
                .iter()
                .flatten()
                .flat_map(|section| section.iter())
                .filter(|attribute| {
                    attribute
                        .name
                        .as_deref()
                        .is_some_and(|label| label.trim().eq_ignore_ascii_case(name))
                })
                .filter_map(|attribute| attribute.values.as_ref())
                .flatten()
                .find_map(|value| field(value))
        };
        let username = [
            (
                general.last_logged_in_username_self_service,
                general.last_logged_in_username_self_service_timestamp,
            ),
            (
                general.last_logged_in_username_binary,
                general.last_logged_in_username_binary_timestamp,
            ),
            (
                general.last_logged_in_username_mdm,
                general.last_logged_in_username_mdm_timestamp,
            ),
        ]
        .into_iter()
        .filter_map(|(username, seen)| Some((field(username.as_deref()?)?, date(seen.as_deref()))))
        .max_by_key(|(_, seen)| *seen)
        .map(|(username, _)| username);
        let last_online = [
            general.last_contact,
            general.last_contact_time,
            general.last_check_in,
        ]
        .iter()
        .filter_map(|value| date(value.as_deref()))
        .max()
        .map(|stamp| stamp.to_rfc3339());
        Some((
            serial,
            JamfInventory {
                last_online,
                enrolled: date(general.last_enrolled_date.as_deref())
                    .map(|stamp| stamp.to_rfc3339()),
                username,
                email: user.and_then(|user| user.email.as_deref()).and_then(field),
                model: hardware
                    .model
                    .as_deref()
                    .and_then(field)
                    .or_else(|| hardware.model_identifier.as_deref().and_then(field)),
                uptime: extension("Computer Uptime"),
                full_name: extension("Local Full Name"),
                nomad_email: extension("NoMAD Email"),
                display_name: extension("NoMAD Display Name"),
                user_short_name: extension("NoMAD Short Username"),
                asset_tag: extension("Inventory Asset Tag")
                    .or_else(|| general.asset_tag.as_deref().and_then(field)),
            },
        ))
    }
}
