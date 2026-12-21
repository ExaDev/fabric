//! Placeholder for M18 dynamic `libcuda.so.1` host execution backend.

/// Returns whether dynamic CUDA loading is compiled for this target.
pub const fn host_cuda_supported() -> bool {
    cfg!(target_os = "linux")
}
