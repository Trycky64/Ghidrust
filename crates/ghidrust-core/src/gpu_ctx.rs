//! Process-wide shared wgpu device/queue.
//!
//! Creating a wgpu Instance + Adapter + Device costs several hundred MiB of
//! committed driver memory per call. Bulk scan and the GPU analyzers used to
//! build a fresh one per invocation, so parallel tests (and repeated GUI
//! scans) multiplied that cost. One lazily created context is shared instead.

use std::sync::OnceLock;

pub(crate) struct GpuCtx {
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    /// `"<adapter name> (<backend>)"`.
    pub device_name: String,
}

static CTX: OnceLock<Result<GpuCtx, String>> = OnceLock::new();

/// Shared device; the first caller pays the setup cost, failures are cached.
pub(crate) fn shared() -> Result<&'static GpuCtx, String> {
    CTX.get_or_init(create).as_ref().map_err(|e| e.clone())
}

fn create() -> Result<GpuCtx, String> {
    use pollster::block_on;
    let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
    let adapter = block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::HighPerformance,
        compatible_surface: None,
        force_fallback_adapter: false,
    }))
    .ok_or_else(|| "no wgpu adapter".to_string())?;
    let info = adapter.get_info();
    let device_name = format!("{} ({:?})", info.name, info.backend);
    // Adapter limits include max_compute_workgroups_per_dimension; analyzers
    // need up to 8 storage buffers per stage (bulk scan needs 4).
    let mut limits = adapter.limits();
    limits.max_storage_buffers_per_shader_stage =
        limits.max_storage_buffers_per_shader_stage.max(8);
    let (device, queue) = block_on(adapter.request_device(
        &wgpu::DeviceDescriptor {
            label: Some("ghidrust-shared-gpu"),
            required_features: wgpu::Features::empty(),
            required_limits: limits,
            memory_hints: Default::default(),
        },
        None,
    ))
    .map_err(|e| format!("request_device: {e}"))?;
    // Soften uncaptured validation errors into logged fallbacks (wgpu default panics).
    device.on_uncaptured_error(Box::new(|err| {
        eprintln!("ghidrust GPU uncaptured: {err}");
    }));
    Ok(GpuCtx { device, queue, device_name })
}
