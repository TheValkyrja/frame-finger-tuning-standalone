fn main() -> eframe::Result<()> {
    use frame_app::{
        backend::FrameBackend,
        ui::{apply_theme_and_fonts, ManagerApp},
    };
    use std::sync::Arc;

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Frame 指尖调校")
            .with_inner_size([620.0, 480.0])
            .with_min_inner_size([520.0, 380.0]),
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
