fn main() -> eframe::Result<()> {
    use frame_app::{
        backend::FrameBackend,
        ui::{apply_theme_and_fonts, ManagerApp},
    };
    use std::sync::Arc;

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Frame 指尖调校 · 管理中心")
            .with_inner_size([840.0, 620.0]),
        ..Default::default()
    };
    let backend = Arc::new(FrameBackend::from_env());
    eframe::run_native(
        "Frame 指尖调校 · 管理中心",
        options,
        Box::new(move |cc| {
            apply_theme_and_fonts(&cc.egui_ctx);
            Ok(Box::new(ManagerApp::new(backend)))
        }),
    )
}
