use std::{net::SocketAddr, process::ExitCode};

use autharie_mcp::{ApiClient, AutharieTools, TokenSource, router};
use clap::Parser;
use rmcp::{ServiceExt, transport::stdio};

#[derive(Parser)]
#[command(
    about = "Autharie MCP server: behind the MCP gateway over HTTP, or on stdio for a local agent"
)]
struct Args {
    #[arg(long, env = "AUTHARIE_MCP_LISTEN", default_value = "0.0.0.0:8081")]
    listen: SocketAddr,
    #[arg(
        long,
        env = "AUTHARIE_MCP_API_URL",
        default_value = "http://localhost:3333"
    )]
    api_url: String,
    #[arg(long, help = "Serve on stdin and stdout instead of HTTP")]
    stdio: bool,
    #[arg(
        long,
        help = "Get a user token from the local realm instead of forwarding the caller's; needs --stdio and loopback URLs. Reads AUTHARIE_MCP_TOKEN_URL, AUTHARIE_MCP_CLIENT_ID, AUTHARIE_MCP_USERNAME and AUTHARIE_MCP_PASSWORD"
    )]
    local_login: bool,
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn serve_stdio(
    api: ApiClient,
    tokens: TokenSource,
) -> Result<(), Box<dyn std::error::Error>> {
    tracing::info!("autharie-mcp started on stdio");
    AutharieTools::with_tokens(api, tokens)
        .serve(stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}

async fn serve_http(args: &Args, api: ApiClient) -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(listen = %args.listen, api = %args.api_url, "autharie-mcp started");
    axum::serve(listener, router(api))
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let tokens = if args.local_login {
        TokenSource::local_login_from_env(args.stdio, &args.api_url)?
    } else {
        TokenSource::Forwarded
    };
    let api = ApiClient::new(args.api_url.clone());
    if args.stdio {
        serve_stdio(api, tokens).await
    } else {
        serve_http(&args, api).await
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("autharie-mcp: {error}");
            ExitCode::FAILURE
        }
    }
}
