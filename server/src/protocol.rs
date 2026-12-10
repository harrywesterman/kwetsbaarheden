use serde::{Deserialize, Serialize};

pub const SUBSYSTEM: &str = "kwetsbaarheden-v1";
pub const DEVICE_USER: &str = "kwetsbaarheden";
pub const ADMIN_USER: &str = "kwetsbaarhedenbeheer";
pub const SOLUTION_LIMIT: usize = 1024 * 1024;
pub const REQUEST_LIMIT: usize = 64 * 1024;
pub const SOLUTION_REQUEST_LIMIT: usize = 2 * 1024 * 1024;
pub const FLEET_TREND_DAYS: u64 = 30;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Responsibility {
    User,
    #[default]
    #[serde(alias = "unreviewed")]
    Management,
}

impl Responsibility {
    pub fn label(self) -> &'static str {
        match self {
            Self::User => "Gebruiker",
            Self::Management => "MacBook-beheer",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostSummary {
    pub id: u64,
    pub name: String,
    pub serial: Option<String>,
    pub last_scan: Option<String>,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_last_online: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<HostActivity>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostActivity {
    pub last_online: Option<String>,
    pub last_upload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_inventory: Option<String>,
    pub enrolled: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub upn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jamf: Option<JamfInventory>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JamfInventory {
    pub last_online: Option<String>,
    pub enrolled: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nomad_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_short_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_tag: Option<String>,
}

impl HostActivity {
    pub fn last_online(&self) -> Option<&str> {
        self.jamf
            .as_ref()
            .and_then(|jamf| jamf.last_online.as_deref())
            .or(self.last_online.as_deref())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub qid: u64,
    pub title: String,
    pub severity: Option<u8>,
    pub affected: u64,
    pub responsibility: Responsibility,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    pub description: Option<String>,
    pub knowledge_stale: bool,
    pub solution_id: Option<i64>,
    pub solution: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detection_results: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_detected_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<i64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Version {
    pub generation: i64,
    pub editorial: i64,
    pub published_at: i64,
    pub day: String,
    pub today: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceList {
    pub version: Version,
    pub host: HostSummary,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_average: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Solution {
    pub id: i64,
    pub title: String,
    pub markdown: String,
    pub revision: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportStatus {
    pub state: String,
    pub attempted_at: Option<i64>,
    pub candidate_count: Option<u64>,
    pub candidate_generation: Option<i64>,
    pub published: Option<Version>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Overview {
    pub status: ImportStatus,
    pub hosts: Vec<HostSummary>,
    pub findings: Vec<Finding>,
    pub solutions: Vec<Solution>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daily_counts: Vec<DailyCounts>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DailyCounts {
    pub day: String,
    pub total: u64,
    pub critical: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrences: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical_occurrences: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FindingDetails {
    pub finding: Finding,
    pub hosts: Vec<HostSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    #[serde(flatten)]
    pub operation: Operation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all_fields = "camelCase")]
pub enum Operation {
    #[serde(rename = "device.version")]
    DeviceVersion { serial: String },
    #[serde(rename = "device.get")]
    DeviceGet { serial: String },
    #[serde(rename = "fleet.overview")]
    Overview,
    #[serde(rename = "fleet.hosts")]
    Hosts,
    #[serde(rename = "fleet.findings")]
    Findings,
    #[serde(rename = "fleet.host")]
    Host { id: u64 },
    #[serde(rename = "fleet.finding")]
    Finding { qid: u64 },
    #[serde(rename = "solutions.list")]
    Solutions,
    #[serde(rename = "solutions.save")]
    SaveSolution {
        id: Option<i64>,
        revision: Option<i64>,
        title: String,
        markdown: String,
    },
    #[serde(rename = "findings.assign")]
    Assign {
        qid: u64,
        responsibility: Responsibility,
        solution_id: Option<i64>,
    },
    #[serde(rename = "findings.set_hidden")]
    SetHidden { qid: u64, hidden: bool },
    #[serde(rename = "import.status")]
    ImportStatus,
    #[serde(rename = "import.start")]
    StartImport,
    #[serde(rename = "import.confirm")]
    ConfirmImport { generation: i64 },
}

impl Operation {
    pub fn is_device(&self) -> bool {
        matches!(self, Self::DeviceVersion { .. } | Self::DeviceGet { .. })
    }
}
