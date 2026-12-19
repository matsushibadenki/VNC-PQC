mod renderer;

use anyhow::{Context, Result, ensure};
use renderer::Renderer;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tauri::{
    AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent, window::WindowBuilder,
};
use tokio::{
    io::{self, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time,
};
use vnc_core::{
    frame::Document,
    protocol::{self, Input, Mode, read_packet, write_packet},
    session::{self, Viewer},
};

const MAIN: &str = "main";
const CONTROLS: &str = "controls";
const DISPLAY: &str = "display";

struct Application {
    viewer: Arc<Viewer>,
    state: Mutex<Session>,
    renderer: Mutex<Option<Renderer>>,
}

#[derive(Default)]
struct Session {
    number: u64,
    status: &'static str,
    cancel: Option<oneshot::Sender<()>>,
    input: Option<mpsc::Sender<Input>>,
    document: Document,
}

impl Session {
    fn reset(&mut self, status: &'static str) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        self.input = None;
        self.document = Document::default();
        self.status = status;
    }

    fn active(&self) -> bool {
        matches!(self.status, "view" | "control")
    }
}

#[derive(Serialize)]
struct Snapshot {
    status: &'static str,
    floating: bool,
}

#[derive(Deserialize)]
struct Request {
    address: SocketAddr,
    mode: Mode,
}

#[tauri::command]
fn snapshot(app: AppHandle, shared: State<Application>) -> Snapshot {
    Snapshot {
        status: shared.state.lock().unwrap().status,
        floating: app.get_webview_window(CONTROLS).is_some(),
    }
}

#[tauri::command]
fn connect(app: AppHandle, shared: State<Application>, request: Request) -> Result<(), String> {
    let (cancel, mut cancelled) = oneshot::channel();
    let (send, receive) = mpsc::channel(64);
    let mut state = shared.state.lock().unwrap();
    if state.cancel.is_some() {
        return Err("a session is already open".into());
    }
    state.number += 1;
    state.cancel = Some(cancel);
    state.input = Some(send);
    state.status = "connecting";
    let number = state.number;
    drop(state);
    let viewer = shared.viewer.clone();
    tauri::async_runtime::spawn(async move {
        let result = session_loop(&app, viewer, request, number, receive, &mut cancelled).await;
        let status = match result {
            Ok(status) => status,
            Err(error) => {
                eprintln!("Desktop viewer session ended: {error:#}");
                "failed"
            }
        };
        let shared = app.state::<Application>();
        let mut state = shared.state.lock().unwrap();
        if state.number == number {
            state.reset(status);
            drop(state);
            dispatch_display(&app, close_display);
        }
    });
    Ok(())
}

#[tauri::command]
fn disconnect(app: AppHandle, shared: State<Application>) {
    let mut state = shared.state.lock().unwrap();
    state.number += 1;
    state.reset("idle");
    drop(state);
    dispatch_display(&app, close_display);
}

#[tauri::command]
fn input(app: AppHandle, shared: State<Application>, input: Input) -> Result<(), String> {
    input.validate().map_err(|error| error.to_string())?;
    let state = shared.state.lock().unwrap();
    if state.status != "control" {
        return Err("host approval for control is required".into());
    }
    let Some(channel) = &state.input else {
        return Err("session is closed".into());
    };
    if channel.try_send(input).is_err() {
        drop(state);
        disconnect(app.clone(), app.state());
        return Err("input channel closed or exceeded capacity".into());
    }
    Ok(())
}

#[tauri::command]
fn panel(app: AppHandle, floating: bool) -> Result<bool, String> {
    if floating {
        if let Some(window) = app.get_webview_window(CONTROLS) {
            window.set_focus().map_err(|error| error.to_string())?;
        } else {
            WebviewWindowBuilder::new(
                &app,
                CONTROLS,
                WebviewUrl::App("index.html#controls".into()),
            )
            .title("VNC PQC")
            .inner_size(300.0, 210.0)
            .min_inner_size(250.0, 185.0)
            .always_on_top(true)
            .build()
            .map_err(|error| error.to_string())?;
        }
    } else if let Some(window) = app.get_webview_window(CONTROLS) {
        window.close().map_err(|error| error.to_string())?;
    }
    Ok(floating)
}

#[tauri::command]
fn show_screen(app: AppHandle) {
    dispatch_display(&app, open_display);
}

async fn session_loop(
    app: &AppHandle,
    viewer: Arc<Viewer>,
    request: Request,
    number: u64,
    mut input: mpsc::Receiver<Input>,
    cancelled: &mut oneshot::Receiver<()>,
) -> Result<&'static str> {
    let Some(stream) = (tokio::select! {
        result = async {
            let mut stream = viewer.connect(request.address, request.mode).await?;
            update_status(app, number, "waiting")?;
            let approved = session::await_approval(&mut stream, request.mode).await?;
            Ok::<_, anyhow::Error>(approved.then_some(stream))
        } => result?,
        _ = &mut *cancelled => return Ok("idle"),
    }) else {
        return Ok("denied");
    };
    update_status(
        app,
        number,
        if request.mode == Mode::Control {
            "control"
        } else {
            "view"
        },
    )?;
    dispatch_display(app, open_display);

    let (mut reader, mut writer) = io::split(stream);
    let mut heartbeat = time::interval(Duration::from_secs(5));
    tokio::select! {
        result = async {
            loop {
                let bytes = read_packet(&mut reader, protocol::FRAME_LIMIT).await?;
                let handle = app.clone();
                tokio::task::spawn_blocking(move || {
                    let shared = handle.state::<Application>();
                    let mut state = shared.state.lock().unwrap();
                    ensure!(state.number == number, "session ended");
                    state.document.apply(&bytes)
                }).await??;
                dispatch_display(app, refresh_display);
            }
        } => result,
        result = async {
            loop {
                let bytes = tokio::select! {
                    _ = heartbeat.tick() => vec![protocol::PING],
                    Some(input) = input.recv(), if request.mode == Mode::Control => input.encode()?,
                    _ = &mut *cancelled => {
                        let _ = time::timeout(Duration::from_secs(2), async {
                            write_packet(&mut writer, &[protocol::CLOSED]).await?;
                            writer.shutdown().await.context("close host connection")
                        }).await;
                        return Ok("idle");
                    }
                };
                time::timeout(Duration::from_secs(8), write_packet(&mut writer, &bytes)).await??;
            }
        } => result,
    }
}

fn update_status(app: &AppHandle, number: u64, status: &'static str) -> Result<()> {
    let shared = app.state::<Application>();
    let mut state = shared.state.lock().unwrap();
    ensure!(state.number == number, "session ended");
    state.status = status;
    Ok(())
}

fn dispatch_display(app: &AppHandle, action: fn(&AppHandle) -> Result<()>) {
    let handle = app.clone();
    if let Err(error) = app.run_on_main_thread(move || {
        if let Err(error) = action(&handle) {
            eprintln!("Native display: {error:#}");
        }
    }) {
        eprintln!("Native display event: {error}");
    }
}

fn open_display(app: &AppHandle) -> Result<()> {
    if !app.state::<Application>().state.lock().unwrap().active() {
        return Ok(());
    }
    if let Some(window) = app.get_window(DISPLAY) {
        window.show()?;
        window.set_focus()?;
        return refresh_display(app);
    }
    let window = WindowBuilder::new(app, DISPLAY)
        .title("VNC PQC")
        .inner_size(960.0, 540.0)
        .min_inner_size(320.0, 220.0)
        .visible(false)
        .build()?;
    let handle = app.clone();
    window.on_window_event(move |event| {
        let shared = handle.state::<Application>();
        let mut renderer = shared.renderer.lock().unwrap();
        match event {
            WindowEvent::Resized(size) => {
                if let Some(renderer) = renderer.as_mut() {
                    renderer.resize(size.width, size.height);
                    if let Err(error) = renderer.draw() {
                        eprintln!("Native display: {error:#}");
                    }
                }
            }
            WindowEvent::Destroyed => *renderer = None,
            _ => {}
        }
    });
    match Renderer::new(&window) {
        Ok(renderer) => *app.state::<Application>().renderer.lock().unwrap() = Some(renderer),
        Err(error) => {
            window.destroy()?;
            return Err(error);
        }
    }
    window.show()?;
    refresh_display(app)
}

fn refresh_display(app: &AppHandle) -> Result<()> {
    let shared = app.state::<Application>();
    let state = shared.state.lock().unwrap();
    if let Some(pixels) = state.document.pixels()
        && let Some(renderer) = shared.renderer.lock().unwrap().as_mut()
    {
        renderer.update(pixels);
        renderer.draw()?;
    }
    Ok(())
}

fn close_display(app: &AppHandle) -> Result<()> {
    let shared = app.state::<Application>();
    if shared.state.lock().unwrap().active() {
        return Ok(());
    }
    if let Some(renderer) = shared.renderer.lock().unwrap().as_mut() {
        renderer.clear();
    }
    if let Some(window) = app.get_window(DISPLAY) {
        window.hide()?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [directory, certificate, host_key] = args.as_slice() else {
        anyhow::bail!("Usage: vnc-desktop IDENTITY_DIR HOST_CERTIFICATE HOST_PUBLIC_KEY");
    };
    let viewer = Viewer::load(
        Path::new(directory),
        Path::new(certificate),
        Path::new(host_key),
    )?;
    tauri::Builder::default()
        .manage(Application {
            viewer: Arc::new(viewer),
            state: Mutex::new(Session {
                status: "idle",
                ..Default::default()
            }),
            renderer: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            snapshot,
            connect,
            disconnect,
            input,
            panel,
            show_screen
        ])
        .on_window_event(|window, event| {
            if window.label() == MAIN && matches!(event, WindowEvent::CloseRequested { .. }) {
                window.app_handle().exit(0);
            }
        })
        .run(tauri::generate_context!())
        .context("run desktop viewer")
}
