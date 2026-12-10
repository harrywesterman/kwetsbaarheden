use std::{sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use russh::{
    Channel, ChannelId, Disconnect, MethodKind,
    keys::PrivateKey,
    server::{self, Auth, ChannelOpenHandle, Msg, Session},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::fleet::{Fleet, Role};
use kwetsbaarhedenserver::protocol::{self, ADMIN_USER, DEVICE_USER};

const TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_LIMIT: usize = 32 * 1024 * 1024;
#[derive(Clone)]
pub struct Service {
    pub api: Arc<Fleet>,
    pub device: Arc<str>,
    pub admin: Arc<str>,
}

impl Service {
    fn credentials(&self, user: &str) -> Option<(Role, Arc<str>)> {
        match user {
            DEVICE_USER => Some((Role::Device, Arc::clone(&self.device))),
            ADMIN_USER => Some((Role::Admin, Arc::clone(&self.admin))),
            _ => None,
        }
    }

    async fn handle(&self, role: Role, bytes: &[u8]) -> Value {
        if let Ok(request) = serde_json::from_slice::<protocol::Request>(bytes) {
            return self.api.handle(role, request).await;
        }
        let id = serde_json::from_slice::<Value>(bytes)
            .ok()
            .and_then(|value| {
                value
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty() && id.len() <= 128)
                    .map(str::to_owned)
            });
        json!({"id":id,"error":{"code":"invalid_request"}})
    }
}

pub async fn serve_service(
    listener: TcpListener,
    key: PrivateKey,
    service: Service,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let config = Arc::new(server::Config {
        keys: vec![key],
        methods: (&[MethodKind::Password][..]).into(),
        max_auth_attempts: 3,
        inactivity_timeout: Some(Duration::from_secs(120)),
        nodelay: true,
        ..Default::default()
    });
    let mut sessions = JoinSet::new();
    let auth_slots = Arc::new(Semaphore::new(4));
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            Some(result) = sessions.join_next() => {
                if result.is_err() {
                    tracing::warn!("An SSH session task stopped unexpectedly");
                }
            }
            accepted = listener.accept(), if sessions.len() < 64 => {
                let (socket, _) = accepted?;
                socket.set_nodelay(true)?;
                let handler = Handler {
                    service: service.clone(),
                    role: None,
                    auth_slots: Arc::clone(&auth_slots),
                    channel: None,
                    started: false,
                };
                let config = Arc::clone(&config);
                let mut stop = stop.clone();
                sessions.spawn(async move {
                    if let Ok(Ok(mut session)) = timeout(TIMEOUT, server::run_stream(config, socket, handler)).await {
                        let handle = session.handle();
                        tokio::select! {
                            _ = &mut session => {}
                            _ = stop.changed() => {
                                let _ = timeout(Duration::from_secs(2), handle.disconnect(
                                    Disconnect::ByApplication, "Kwetsbaarhedenserver stopping".into(), "".into()
                                )).await;
                            }
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    let _ = timeout(Duration::from_secs(3), async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

struct Handler {
    service: Service,
    role: Option<Role>,
    auth_slots: Arc<Semaphore>,
    channel: Option<Channel<Msg>>,
    started: bool,
}

impl server::Handler for Handler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth> {
        if password.len() > 256 {
            return Ok(Auth::reject());
        }
        let Some((role, hash)) = self.service.credentials(user) else {
            return Ok(Auth::reject());
        };
        let password = Zeroizing::new(password.to_owned());
        let permit = Arc::clone(&self.auth_slots).acquire_owned().await?;
        let matches = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            PasswordHash::new(&hash).is_ok_and(|hash| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &hash)
                    .is_ok()
            })
        })
        .await?;
        Ok(if matches {
            self.role = Some(role);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<()> {
        if self.role.is_some() && self.channel.is_none() && !self.started {
            self.channel = Some(channel);
            reply.accept().await;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<()> {
        if name != protocol::SUBSYSTEM
            || !self
                .channel
                .as_ref()
                .is_some_and(|channel| channel.id() == id)
        {
            session.channel_failure(id)?;
            return Ok(());
        }
        let Some(channel) = self.channel.take() else {
            return Ok(());
        };
        self.started = true;
        session.channel_success(id)?;
        let service = self.service.clone();
        let Some(role) = self.role else {
            return Ok(());
        };
        let handle = session.handle();
        tokio::spawn(async move {
            let _ = frames(channel.into_stream(), service, role).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }

    async fn shell_request(&mut self, id: ChannelId, session: &mut Session) -> Result<()> {
        session.channel_failure(id)?;
        Ok(())
    }

    async fn exec_request(&mut self, id: ChannelId, _: &[u8], session: &mut Session) -> Result<()> {
        session.channel_failure(id)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<()> {
        session.channel_failure(id)?;
        Ok(())
    }
}

async fn frames(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    service: Service,
    role: Role,
) -> Result<()> {
    let request_limit = if role == Role::Admin {
        protocol::SOLUTION_REQUEST_LIMIT
    } else {
        protocol::REQUEST_LIMIT
    };
    loop {
        let size = timeout(TIMEOUT, stream.read_u32()).await?? as usize;
        ensure!((1..=request_limit).contains(&size), "Invalid frame length");
        let mut bytes = vec![0; size];
        timeout(TIMEOUT, stream.read_exact(&mut bytes)).await??;
        let response = timeout(TIMEOUT, service.handle(role, &bytes)).await?;
        let mut encoded = serde_json::to_vec(&response)?;
        if encoded.len() > RESPONSE_LIMIT {
            encoded = serde_json::to_vec(
                &json!({"id":response.get("id"),"error":{"code":"result_too_large"}}),
            )?;
        }
        timeout(TIMEOUT, async {
            stream.write_u32(encoded.len() as u32).await?;
            stream.write_all(&encoded).await?;
            stream.flush().await
        })
        .await??;
    }
}
