#![recursion_limit = "512"]

mod api;
mod archive;
mod auth;
mod cloudflare;
mod config;
mod db;
mod email;
mod error;
mod ui;

use worker::*;

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    api::route(req, config::App::new(env)).await
}

#[event(email)]
async fn email(message: ForwardableEmailMessage, env: Env, ctx: Context) -> Result<()> {
    email::handle_inbound(message, env, ctx).await
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let app = config::App::new(env);
    if let Err(err) = archive::cleanup(&app).await {
        console_error!("scheduled cleanup failed: {}", err);
    }
}
