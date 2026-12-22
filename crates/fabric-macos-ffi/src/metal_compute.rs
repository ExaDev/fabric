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

/// Compile `msl_source` and execute compute kernel `fn_name` with arbitrary input buffers
/// bound at `[[buffer(0..N)]]` and zero-initialized output buffers at `[[buffer(N..N+M)]]`,
/// dispatched across `grid_dim` with clamped `threadgroup_dim`.
pub fn run_metal_compute_multi(
    msl_source: &str,
    fn_name: &str,
    inputs: &[Vec<u8>],
    output_lens: &[usize],
    grid_dim: [usize; 3],
    threadgroup_dim: [usize; 3],
) -> Result<(String, Vec<Vec<u8>>), String> {
    if output_lens.is_empty() || grid_dim.contains(&0) {
        return Err("output_lens must be non-empty and grid_dim components must be > 0".into());
    }
    #[cfg(target_os = "macos")]
    {
        use std::ptr::NonNull;

        use objc2_foundation::NSString;
        use objc2_metal::{
            MTLBuffer, MTLCommandBuffer, MTLCommandEncoder, MTLCommandQueue,
            MTLComputeCommandEncoder, MTLComputePipelineState, MTLCreateSystemDefaultDevice,
            MTLDevice, MTLLibrary, MTLResourceOptions, MTLSize,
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

        let opts = MTLResourceOptions::StorageModeShared;
        let mut in_bufs = Vec::with_capacity(inputs.len());
        for data in inputs {
            let alloc_len = data.len().max(4);
            let buf = if data.is_empty() {
                dev.newBufferWithLength_options(alloc_len, opts)
                    .ok_or("failed to allocate empty Metal input buffer")?
            } else {
                // SAFETY: `StorageModeShared` buffer matches readable slice length.
                unsafe {
                    let ptr = NonNull::new(data.as_ptr() as *mut std::ffi::c_void)
                        .ok_or("null Metal input ptr")?;
                    dev.newBufferWithBytes_length_options(ptr, data.len(), opts)
                }
                .ok_or("failed to allocate Metal input buffer")?
            };
            in_bufs.push(buf);
        }

        let mut out_bufs = Vec::with_capacity(output_lens.len());
        for &olen in output_lens {
            let alloc_len = olen.max(4);
            let buf = dev
                .newBufferWithLength_options(alloc_len, opts)
                .ok_or("failed to allocate Metal output buffer")?;
            out_bufs.push(buf);
        }

        let cmd_buf = queue
            .commandBuffer()
            .ok_or("failed to create Metal command buffer")?;
        let encoder = cmd_buf
            .computeCommandEncoder()
            .ok_or("failed to create Metal compute encoder")?;
        encoder.setComputePipelineState(&pipeline);
        for (idx, buf) in in_bufs.iter().enumerate() {
            // SAFETY: Input buffer index `idx` maps to `[[buffer(idx)]]`.
            unsafe {
                encoder.setBuffer_offset_atIndex(Some(buf), 0, idx);
            }
        }
        let base_out = in_bufs.len();
        for (idx, buf) in out_bufs.iter().enumerate() {
            // SAFETY: Output buffer index `base_out + idx` maps to `[[buffer(N + idx)]]`.
            unsafe {
                encoder.setBuffer_offset_atIndex(Some(buf), 0, base_out + idx);
            }
        }

        let max_tg = pipeline.maxTotalThreadsPerThreadgroup().max(1);
        let mut tgx = threadgroup_dim[0].max(1).min(grid_dim[0]).min(max_tg);
        let mut tgy = threadgroup_dim[1].max(1).min(grid_dim[1]).min(max_tg / tgx.max(1)).max(1);
        let mut tgz = threadgroup_dim[2]
            .max(1)
            .min(grid_dim[2])
            .min(max_tg / tgx.saturating_mul(tgy).max(1))
            .max(1);
        if tgx == 0 {
            tgx = 1;
        }
        if tgy == 0 {
            tgy = 1;
        }
        if tgz == 0 {
            tgz = 1;
        }
        encoder.dispatchThreads_threadsPerThreadgroup(
            MTLSize {
                width: grid_dim[0],
                height: grid_dim[1],
                depth: grid_dim[2],
            },
            MTLSize {
                width: tgx,
                height: tgy,
                depth: tgz,
            },
        );
        encoder.endEncoding();
        cmd_buf.commit();
        cmd_buf.waitUntilCompleted();

        let mut outputs = Vec::with_capacity(output_lens.len());
        for (buf, &olen) in out_bufs.iter().zip(output_lens.iter()) {
            let mut out = vec![0u8; olen];
            if olen > 0 {
                // SAFETY: Completed `StorageModeShared` buffer holds at least `olen` bytes.
                unsafe {
                    let src = buf.contents().as_ptr() as *const u8;
                    std::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), olen);
                }
            }
            outputs.push(out);
        }
        Ok((dev_name, outputs))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (msl_source, fn_name, inputs, output_lens, grid_dim, threadgroup_dim);
        Err("Apple Metal compute requires macOS".into())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn is_vm_without_metal(err: &str) -> bool {
        err.contains("no Metal device available")
            && std::process::Command::new("sysctl")
                .args(["-n", "kern.hv_vmm_present"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .is_some_and(|s| s.trim() == "1")
    }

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
        let (dev, out) = match run_metal_compute_msl(msl, "vec_add", &a, &b) {
            Ok(res) => res,
            Err(err) if is_vm_without_metal(&err) => return,
            Err(err) => panic!("Metal compute failed: {err}"),
        };
        assert!(!dev.is_empty());
        assert_eq!(out, vec![11.5, 22.25, 33.0, 44.75]);
    }

    #[test]
    fn metal_multi_buffer_2d_matmul_executes_on_apple_gpu() {
        let msl = r#"
#include <metal_stdlib>
using namespace metal;
kernel void matmul_2x2(
    device const float* a [[buffer(0)]],
    device const float* b [[buffer(1)]],
    device float* c [[buffer(2)]],
    device float* diag [[buffer(3)]],
    uint2 gid [[thread_position_in_grid]]) {
    uint row = gid.y;
    uint col = gid.x;
    float sum = 0.0f;
    for (uint k = 0; k < 2; ++k) {
        sum += a[row * 2 + k] * b[k * 2 + col];
    }
    c[row * 2 + col] = sum;
    if (row == col) {
        diag[row] = sum;
    }
}
"#;
        let to_bytes = |xs: &[f32]| xs.iter().flat_map(|f| f.to_le_bytes()).collect::<Vec<u8>>();
        let from_bytes = |bs: &[u8]| -> Vec<f32> {
            bs.as_chunks::<4>()
                .0
                .iter()
                .map(|&c| f32::from_le_bytes(c))
                .collect()
        };
        let a = to_bytes(&[1.0, 2.0, 3.0, 4.0]);
        let b = to_bytes(&[5.0, 6.0, 7.0, 8.0]);
        let (dev, outs) = match run_metal_compute_multi(
            msl,
            "matmul_2x2",
            &[a, b],
            &[16, 8],
            [2, 2, 1],
            [2, 2, 1],
        ) {
            Ok(res) => res,
            Err(err) if is_vm_without_metal(&err) => return,
            Err(err) => panic!("Metal compute failed: {err}"),
        };
        assert!(!dev.is_empty());
        assert_eq!(from_bytes(&outs[0]), vec![19.0, 22.0, 43.0, 50.0]);
        assert_eq!(from_bytes(&outs[1]), vec![19.0, 50.0]);
    }
}
