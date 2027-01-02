#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod state;

use std::{path::PathBuf, sync::Arc};

use tauri::{
    Emitter, Manager, WindowEvent,
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use xlink_core::{
    XlinkRuntime,
    config::{XlinkConfig, default_config_file, default_ipc_addr_file},
    ipc::{DaemonController, start_ipc_server},
};

use crate::state::{
    GuiAppState, gui_apply_config, gui_attach_daemon, gui_bootstrap, gui_elevate_native_daemon,
    gui_export_network_invite, gui_export_snapshot, gui_generate_token, gui_generate_ula_subnet,
    gui_group_kick_member, gui_group_revoke_grant, gui_group_set_role, gui_group_upgrade_ledger,
    gui_inspect_network_invite, gui_inspect_peer_input, gui_join_network_invite,
    gui_open_external_url, gui_poll_status, gui_quit_app, gui_render_service, gui_run_bench,
    gui_run_doctor, gui_run_ping, gui_start_embedded, gui_stop_engine, gui_update_apply,
    gui_update_check, gui_update_gh_login, gui_update_gh_login_cancel, gui_update_status,
    gui_validate_mapping, gui_window_control,
};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(
                    "info,n0_mainline=off,mainline=off,iroh::net_report=error",
                )
            }),
        )
        .with_target(false)
        .init();

    //无窗口后台守护模式(供Windows最高权限计划任务XlinkDaemon直接调用，彻底消除SUBSYSTEM:CONSOLE黑框闪烁)
    if let Some(cfg_path) = parse_headless_daemon_arg() {
        if let Err(err) = run_headless_daemon(cfg_path) {
            tracing::error!("Headless daemon exited with error: {err:#}");
            std::process::exit(1);
        }
        return;
    }

    let shared_state = Arc::new(GuiAppState::new());
    let close_state = shared_state.clone();

    tauri::Builder::default()
        .manage(shared_state.clone())
        .setup(move |app| {
            #[cfg(not(target_os = "macos"))]
            if let Some(main_win) = app.get_webview_window("main") {
                //Windows与Linux移除冗余系统原生标题栏，统一复用WebView一体化顶栏拖拽与窗口控制
                let _ = main_win.set_decorations(false);
            }
            setup_system_tray(app.handle(), shared_state.clone())?;
            Ok(())
        })
        .on_window_event(move |window, event| {
            //点击窗口关闭按钮时隐藏至托盘继续保活隧道，仅显式退出菜单或按钮才真正退出进程
            if window.label() == "main"
                && let WindowEvent::CloseRequested { api, .. } = event
                && !close_state.should_allow_exit()
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            gui_bootstrap,
            gui_poll_status,
            gui_start_embedded,
            gui_stop_engine,
            gui_attach_daemon,
            gui_apply_config,
            gui_inspect_peer_input,
            gui_validate_mapping,
            gui_generate_token,
            gui_generate_ula_subnet,
            gui_inspect_network_invite,
            gui_export_network_invite,
            gui_join_network_invite,
            gui_group_set_role,
            gui_group_kick_member,
            gui_group_revoke_grant,
            gui_group_upgrade_ledger,
            gui_run_ping,
            gui_run_bench,
            gui_run_doctor,
            gui_export_snapshot,
            gui_render_service,
            gui_update_status,
            gui_update_check,
            gui_update_apply,
            gui_update_gh_login,
            gui_update_gh_login_cancel,
            gui_open_external_url,
            gui_elevate_native_daemon,
            gui_window_control,
            gui_quit_app,
        ])
        .run(tauri::generate_context!())
        .expect("Failed to run Xlink desktop application");
}

fn setup_system_tray(app: &tauri::AppHandle, state: Arc<GuiAppState>) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show_main", "打开主面板", true, None::<&str>)?;
    let copy_ticket_item =
        MenuItem::with_id(app, "copy_ticket", "复制本机连接凭证", true, None::<&str>)?;
    let check_upd_item =
        MenuItem::with_id(app, "check_update", "检查版本更新", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let start_item = MenuItem::with_id(app, "start_engine", "启动内嵌引擎", true, None::<&str>)?;
    let attach_item =
        MenuItem::with_id(app, "attach_daemon", "检测并接管后台服务", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit_app", "退出 Xlink", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &copy_ticket_item,
            &check_upd_item,
            &sep1,
            &start_item,
            &attach_item,
            &sep2,
            &quit_item,
        ],
    )?;

    let icon = app
        .default_window_icon()
        .map(|img| Image::new_owned(img.rgba().to_vec(), img.width(), img.height()))
        .unwrap_or_else(build_fallback_tray_icon);

    let state_for_menu = state.clone();
    TrayIconBuilder::with_id("xlink-tray")
        .icon(icon)
        .tooltip("Xlink P2P")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(move |app_handle, event| match event.id().as_ref() {
            "show_main" => reveal_main_window(app_handle),
            "copy_ticket" => {
                reveal_main_window(app_handle);
                let _ = app_handle.emit("tray://copy-ticket", ());
            }
            "check_update" => {
                reveal_main_window(app_handle);
                let _ = app_handle.emit("tray://open-update", ());
            }
            "start_engine" => {
                let st = state_for_menu.clone();
                let ah = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = st.start_embedded().await;
                    let _ = ah.emit("tray://refresh", ());
                });
            }
            "attach_daemon" => {
                let st = state_for_menu.clone();
                let ah = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = st.probe_and_attach_daemon().await;
                    let _ = ah.emit("tray://refresh", ());
                });
                reveal_main_window(app_handle);
            }
            "quit_app" => {
                let st = state_for_menu.clone();
                let ah = app_handle.clone();
                st.mark_allow_exit();
                tauri::async_runtime::spawn(async move {
                    st.cleanup_on_exit().await;
                    ah.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if !cfg!(target_os = "macos")
                && let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
            {
                reveal_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

fn reveal_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn build_fallback_tray_icon() -> Image<'static> {
    let mut rgba = vec![0u8; 32 * 32 * 4];
    for y in 4..28usize {
        for x in 4..28usize {
            let idx = (y * 32 + x) * 4;
            let on_x = x.abs_diff(y) <= 2 || x.abs_diff(31 - y) <= 2;
            if on_x {
                rgba[idx] = 255;
                rgba[idx + 1] = 255;
                rgba[idx + 2] = 255;
                rgba[idx + 3] = 255;
            } else {
                rgba[idx] = 24;
                rgba[idx + 1] = 30;
                rgba[idx + 2] = 42;
                rgba[idx + 3] = 235;
            }
        }
    }
    Image::new_owned(rgba, 32, 32)
}

fn parse_headless_daemon_arg() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.iter().any(|a| a == "--daemon") {
        return None;
    }
    let mut i = 0usize;
    while i < args.len() {
        if (args[i] == "--config" || args[i] == "-c") && i + 1 < args.len() {
            return Some(PathBuf::from(&args[i + 1]));
        }
        i += 1;
    }
    Some(default_config_file())
}

fn run_headless_daemon(config_path: PathBuf) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let cfg = XlinkConfig::load_or_default(&config_path)?;
        let ipc_path = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|dir| dir.join("ipc.addr"))
            .unwrap_or_else(default_ipc_addr_file);
        let runtime = Arc::new(XlinkRuntime::start(cfg.clone()).await?);
        let (controller, mut shutdown_rx) =
            DaemonController::new(runtime, Some(config_path.clone()));
        let (_ipc_addr, ipc_task) =
            start_ipc_server(controller.clone(), cfg.node.ipc_listen, ipc_path.clone()).await?;

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_rx.changed() => {}
        }

        ipc_task.abort();
        let _ = std::fs::remove_file(&ipc_path);
        controller.shutdown_all().await;
        Ok(())
    })
}
