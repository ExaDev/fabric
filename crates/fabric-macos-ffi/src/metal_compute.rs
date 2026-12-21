//! Real Apple Silicon Metal compute shader execution via `objc2-metal`.

/// Compile `msl_source` and execute compute kernel `fn_name` over equal-length `f32` slices
/// `input_a` and `input_b` on the system default Metal GPU, returning `(device_name, output)`.
pub fn run_metal_compute_msl(
    msl_source: &str,
    fn_name: &str,
    input_a: &[f32],
    input_b: &[f32],
) -> Result<(String, Vec<f32>), String> {
    if input_a.len() != input_b.len() || input_a.is_empty() {
        return Err("input_a and input_b must be non-empty and equal length".into());
    }
    #[cfg(target_os = "macos")]
    {
        use std::ptr::NonNull;

        use objc2_foundation::NSString;
        use objc2_metal::{
            MTLBuffer, MTLCommandBuffer, MTLCommandEncoder, MTLCommandQueue,
            MTLComputeCommandEncoder, MTLCreateSystemDefaultDevice, MTLDevice, MTLLibrary,
            MTLResourceOptions, MTLSize,
        };

        let dev = MTLCreateSystemDefaultDevice().ok_or("no Metal device available")?;
        let dev_name = dev.name().to_string();
        let src_ns = NSString::from_str(msl_source);
        let library = dev
            .newLibraryWithSource_options_error(&src_ns, None)
            .map_err(|e| format!("Metal compile error: {e}"))?;
        let fn_ns = NSString::from_str(fn_name);
        let func = library
            .newFunctionWithName(&fn_ns)
            .ok_or_else(|| format!("Metal function '{fn_name}' not found"))?;
        let pipeline = dev
            .newComputePipelineStateWithFunction_error(&func)
            .map_err(|e| format!("Metal pipeline error: {e}"))?;
        let queue = dev
            .newCommandQueue()
            .ok_or("failed to create Metal command queue")?;

        let count = input_a.len();
        let byte_len = std::mem::size_of_val(input_a);
        let opts = MTLResourceOptions::StorageModeShared;

        // SAFETY: Buffers use StorageModeShared CPU/GPU memory with exact byte length matching slices.
        let buf_a = unsafe {
            let ptr = NonNull::new(input_a.as_ptr() as *mut std::ffi::c_void)
                .ok_or("null input_a ptr")?;
            dev.newBufferWithBytes_length_options(ptr, byte_len, opts)
        }
        .ok_or("failed to allocate Metal buffer A")?;
        // SAFETY: As above.
        let buf_b = unsafe {
            let ptr = NonNull::new(input_b.as_ptr() as *mut std::ffi::c_void)
                .ok_or("null input_b ptr")?;
            dev.newBufferWithBytes_length_options(ptr, byte_len, opts)
        }
        .ok_or("failed to allocate Metal buffer B")?;
        let buf_out = dev
            .newBufferWithLength_options(byte_len, opts)
            .ok_or("failed to allocate Metal output buffer")?;

        let cmd_buf = queue
            .commandBuffer()
            .ok_or("failed to create Metal command buffer")?;
        let encoder = cmd_buf
            .computeCommandEncoder()
            .ok_or("failed to create Metal compute encoder")?;
        encoder.setComputePipelineState(&pipeline);
        // SAFETY: Buffer indices 0, 1, 2 match MSL compute kernel signature with offset 0.
        unsafe {
            encoder.setBuffer_offset_atIndex(Some(&buf_a), 0, 0);
            encoder.setBuffer_offset_atIndex(Some(&buf_b), 0, 1);
            encoder.setBuffer_offset_atIndex(Some(&buf_out), 0, 2);
        }
        let tg = count.clamp(1, 256);
        encoder.dispatchThreads_threadsPerThreadgroup(
            MTLSize {
                width: count,
                height: 1,
                depth: 1,
            },
            MTLSize {
                width: tg,
                height: 1,
                depth: 1,
            },
        );
        encoder.endEncoding();
        cmd_buf.commit();
        cmd_buf.waitUntilCompleted();

        let mut out = vec![0.0f32; count];
        // SAFETY: `buf_out` uses StorageModeShared and completed GPU execution; exact `byte_len`.
        unsafe {
            let src = buf_out.contents().as_ptr() as *const f32;
            std::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), count);
        }
        Ok((dev_name, out))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (msl_source, fn_name, input_a, input_b);
        Err("Apple Metal compute requires macOS".into())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn metal_vector_add_executes_on_apple_gpu() {
        let msl = r#"
#include <metal_stdlib>
using namespace metal;
kernel void vec_add(
    device const float* a [[buffer(0)]],
    device const float* b [[buffer(1)]],
    device float* out [[buffer(2)]],
    uint gid [[thread_position_in_grid]]) {
    out[gid] = a[gid] + b[gid];
}
"#;
        let a = [1.5f32, 2.25, 3.0, 4.75];
        let b = [10.0f32, 20.0, 30.0, 40.0];
        let (dev, out) = run_metal_compute_msl(msl, "vec_add", &a, &b).unwrap();
        assert!(!dev.is_empty());
        assert_eq!(out, vec![11.5, 22.25, 33.0, 44.75]);
    }
}
