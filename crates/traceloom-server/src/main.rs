#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::ExitCode;

use clap::Parser;
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};
use traceloom_server::{AppState, ServerConfig, guarded_listener, router};

async fn run(config: ServerConfig) -> Result<(), Box<dyn std::error::Error>> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let state = AppState::open(&config).await?;
    let store = state.store().clone();
    let result = async {
        let listener = TcpListener::bind(config.listen).await?;
        eprintln!("TraceLoom listening on {}", listener.local_addr()?);
        let worker = state.start_webhook_worker();
        let served = axum::serve(guarded_listener(listener), router(state))
            .with_graceful_shutdown(async move {
                tokio::select! {
                    _ = interrupt.recv() => {}
                    _ = terminate.recv() => {}
                }
            })
            .await;
        worker.shutdown().await.map_err(std::io::Error::other)?;
        served
    }
    .await;
    store.shutdown().await?;
    result?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(ServerConfig::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("traceloom-server: {error}");
            ExitCode::FAILURE
        }
    }
}
