use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use russh::{
    ChannelMsg, client,
    keys::{HashAlg, PublicKeyOrCertificate},
};
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::protocol::{
    ADMIN_USER, DEVICE_USER, Operation, REQUEST_LIMIT, Request, SOLUTION_REQUEST_LIMIT, SUBSYSTEM,
};

pub struct ClientConfig {
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub password: Zeroizing<String>,
}

struct Pin(String);

impl client::Handler for Pin {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(matches!(key, PublicKeyOrCertificate::PublicKey { key, .. }
            if key.fingerprint(HashAlg::Sha256).to_string() == self.0))
    }
}

type Stream = russh::ChannelStream<client::Msg>;

pub struct Connection {
    stream: Stream,
    _client: client::Handle<Pin>,
    sequence: u32,
}

impl Connection {
    pub async fn connect(config: &ClientConfig, admin: bool) -> Result<Self> {
        tokio::time::timeout(Duration::from_secs(15), async {
            let limits = Arc::new(client::Config::default());
            let mut client = client::connect(
                limits,
                (&*config.host, config.port),
                Pin(config.fingerprint.clone()),
            )
            .await
            .context("Verbinding of SSH-vingerafdruk ongeldig")?;
            let username = if admin { ADMIN_USER } else { DEVICE_USER };
            ensure!(
                client
                    .authenticate_password(username, config.password.as_str())
                    .await?
                    .success(),
                "Het beheerde SSH-geheim is geweigerd"
            );
            let mut channel = client.channel_open_session().await?;
            channel.request_subsystem(true, SUBSYSTEM).await?;
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => break,
                    Some(ChannelMsg::WindowAdjusted { .. }) => {}
                    _ => bail!("Het kwetsbaarhedensubsystem is niet beschikbaar"),
                }
            }
            Ok(Self {
                stream: channel.into_stream(),
                _client: client,
                sequence: 0,
            })
        })
        .await
        .context("De server antwoordde niet op tijd")?
    }

    pub async fn call<T: DeserializeOwned>(&mut self, operation: Operation) -> Result<T> {
        self.sequence += 1;
        let id = self.sequence.to_string();
        let limit = if matches!(operation, Operation::SaveSolution { .. }) {
            SOLUTION_REQUEST_LIMIT
        } else {
            REQUEST_LIMIT
        };
        let bytes = serde_json::to_vec(&Request {
            id: id.clone(),
            operation,
        })?;
        ensure!(bytes.len() <= limit, "De aanvraag is te groot");
        tokio::time::timeout(Duration::from_secs(20), async {
            self.stream.write_u32(bytes.len() as u32).await?;
            self.stream.write_all(&bytes).await?;
            self.stream.flush().await?;
            let len = self.stream.read_u32().await? as usize;
            ensure!(
                (1..=32 * 1024 * 1024).contains(&len),
                "Ongeldig serverantwoord"
            );
            let mut bytes = vec![0; len];
            self.stream.read_exact(&mut bytes).await?;
            let mut reply: serde_json::Value = serde_json::from_slice(&bytes)?;
            ensure!(reply["id"] == id, "Ongeldig aanvraag-ID");
            if let Some(code) = reply["error"]["code"].as_str() {
                bail!(
                    "{}",
                    match code {
                        "no_snapshot" => "Er is nog geen stand gepubliceerd",
                        "not_found" =>
                            "Deze Mac of kwetsbaarheid staat niet in de gepubliceerde stand",
                        "ambiguous_device" => "Het serienummer komt meerdere keren voor in Qualys",
                        "conflict" =>
                            "Deze gegevens zijn ondertussen gewijzigd. Ververs en probeer opnieuw",
                        "busy" => "Er draait al een import",
                        "forbidden" => "Deze handeling is niet toegestaan",
                        _ => "De server kon de aanvraag niet verwerken",
                    }
                );
            }
            serde_json::from_value(reply["result"].take()).context("Ongeldig serverresultaat")
        })
        .await
        .context("De server antwoordde niet op tijd")?
    }
}
