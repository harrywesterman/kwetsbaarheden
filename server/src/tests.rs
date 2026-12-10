use std::collections::BTreeSet;

#[test]
fn jamf_is_opt_in_and_requires_https_configuration() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("config.toml");
    let config = r#"listen = "127.0.0.1:2222"
[qualys]
origin = "https://qualys.example.com"
username = "fixture"
tag = "Fixture Macs"
"#;
    std::fs::write(&path, config)?;
    assert!(
        crate::settings::Settings::load(dir.path())?
            .jamf_pro()
            .is_none()
    );

    let enabled = format!("Jamf = true\n{config}");
    std::fs::write(&path, &enabled)?;
    assert!(crate::settings::Settings::load(dir.path()).is_err());

    let section =
        "[jamf_pro]\norigin = \"https://jamf.example.com\"\nclient_id = \"fixture-client\"\n";
    std::fs::write(&path, format!("{enabled}{section}"))?;
    let settings = crate::settings::Settings::load(dir.path())?;
    assert_eq!(settings.jamf_pro().unwrap().client_id, "fixture-client");
    std::fs::write(
        &path,
        format!("{enabled}{}", section.replace("https://", "http://")),
    )?;
    assert!(crate::settings::Settings::load(dir.path()).is_err());
    Ok(())
}

#[test]
fn remediation_policy_defaults_and_partial_override() {
    use crate::settings::RemediationHours;

    let standard = RemediationHours::default();
    assert_eq!(
        [5, 4, 3, 2, 1, 0].map(|level| standard.for_severity(Some(level))),
        [Some(72), Some(96), Some(168), Some(336), Some(336), None]
    );
    let overridden: RemediationHours = toml::from_str("high = 120").unwrap();
    assert_eq!(overridden.for_severity(Some(5)), Some(72));
    assert_eq!(overridden.for_severity(Some(4)), Some(120));
    assert_eq!(overridden.for_severity(Some(3)), Some(168));
}

const DETECTIONS: &str = r#"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>6</ID><DETECTION_LIST>
  <DETECTION><UNIQUE_VULN_ID>17</UNIQUE_VULN_ID><QID>3001</QID><SEVERITY>5</SEVERITY>
  <QDS>91</QDS><STATUS>Active</STATUS><TYPE>Confirmed</TYPE><RESULTS><![CDATA[Testpakket]]></RESULTS></DETECTION>
</DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"#;
const EMPTY: &str = "<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE/></HOST_LIST_VM_DETECTION_OUTPUT>";
const PARTIAL: &str = "<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><WARNING><CODE>1980</CODE></WARNING></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>";
pub(crate) const KNOWLEDGE_WITH_PROLOGUE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- Fixture: metadata in the XML prologue -->
<?fixture test?>
<!DOCTYPE KNOWLEDGE_BASE_VULN_LIST_OUTPUT SYSTEM "https://fixture.invalid/knowledge_base_vuln_list_output.dtd">
<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST><VULN>
  <QID>3001</QID><TITLE>Voorbeeldpakket</TITLE>
  <DIAGNOSIS><![CDATA[<p>Werk het voorbeeldpakket bij.</p>]]></DIAGNOSIS>
</VULN></VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>"#;

#[test]
fn knowledge_parse_errors_do_not_expose_response_content() {
    let error = crate::qualys::parse_knowledge("<!doctype html><html>Proxy</html>")
        .unwrap_err()
        .to_string();
    assert_eq!(error, "Qualys returned an HTML page instead of API XML");
    let malformed = KNOWLEDGE_WITH_PROLOGUE.replace("Voorbeeldpakket", "&private-fixture;");
    let error = crate::qualys::parse_knowledge(&malformed)
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid entity reference"), "{error}");
    assert!(!error.contains("private-fixture"), "{error}");
}

#[test]
fn rejects_malformed_unscoped_and_incomplete_xml() {
    use crate::qualys::{parse_detection_hosts, parse_hosts, parse_knowledge};
    assert!(parse_detection_hosts(DETECTIONS, &BTreeSet::from([8])).is_err());
    assert!(parse_detection_hosts(PARTIAL, &BTreeSet::from([6])).is_err());
    assert!(
        parse_detection_hosts(EMPTY, &BTreeSet::from([6]))
            .unwrap()
            .0
            .is_empty()
    );
    assert!(parse_hosts("<HTML/>").is_err());
    assert!(parse_hosts("<HOST_LIST_OUTPUT/>").is_err());
    assert!(
        parse_hosts("<SIMPLE_RETURN><RESPONSE><CODE>2000</CODE></RESPONSE></SIMPLE_RETURN>")
            .is_err()
    );
    assert!(
        parse_hosts(
            r#"<!DOCTYPE HOST_LIST_OUTPUT [<!ENTITY external SYSTEM "file:///fixture">]>
        <HOST_LIST_OUTPUT><RESPONSE>&external;</RESPONSE></HOST_LIST_OUTPUT>"#
        )
        .is_err()
    );
    assert!(parse_knowledge("<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><WARNING/></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>").is_err());
}

#[test]
fn host_activity_does_not_infer_enrollment_or_upload_from_scan_history() {
    let xml = r#"<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>6</ID>
        <LAST_ACTIVITY>2026-01-03T02:00:00Z</LAST_ACTIVITY>
        <FIRST_FOUND_DATE>2026-01-01T04:00:00Z</FIRST_FOUND_DATE>
        <LAST_VM_SCANNED_DATE>2026-01-02T03:00:00Z</LAST_VM_SCANNED_DATE>
        <HOST_PROFILES><PROFILE><NAME>local username</NAME><VALUE>voorbeeld</VALUE></PROFILE>
        <PROFILE><NAME>user email</NAME><VALUE>voorbeeld@example.com</VALUE></PROFILE></HOST_PROFILES>
        </HOST></HOST_LIST></RESPONSE></HOST_LIST_OUTPUT>"#;
    let (hosts, _) = crate::qualys::parse_hosts(xml).unwrap();
    let host = &hosts[0];
    assert_eq!(
        host.activity.last_online.as_deref(),
        Some("2026-01-03T02:00:00Z")
    );
    assert_eq!(host.last_vuln_scan.as_deref(), Some("2026-01-02T03:00:00Z"));
    assert_eq!(host.activity.username.as_deref(), Some("voorbeeld"));
    assert_eq!(
        host.activity.email.as_deref(),
        Some("voorbeeld@example.com")
    );
    assert_eq!(
        (
            host.activity.last_upload.as_ref(),
            host.activity.enrolled.as_ref()
        ),
        (None, None)
    );
}
