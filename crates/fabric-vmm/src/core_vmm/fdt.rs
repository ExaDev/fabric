//! ARM64 Flattened Devicetree (`FDT`) builder using `vm-fdt` for unified `core.vmm` (`M21-1`, `M21-2`).

use fabric_schema::arm64_state::{
    CORE_VMM_CANONICAL_TIMER_HZ, CORE_VMM_GICD_BASE, CORE_VMM_GICR_BASE, CORE_VMM_PL011_BASE,
    CORE_VMM_PL011_SPI, CORE_VMM_PL031_BASE, CORE_VMM_PL031_SPI, CORE_VMM_RAM_BASE_GPA,
    CORE_VMM_TIMER_CTL_BASE, CORE_VMM_TIMER_FRAME_BASE, CORE_VMM_TIMER_FRAME_STRIDE,
    CORE_VMM_TIMER_MAX_FRAMES, CORE_VMM_TIMER_SPI_BASE, CORE_VMM_VIRTIO_MMIO_BASE,
    CORE_VMM_VIRTIO_MMIO_SIZE, CORE_VMM_VIRTIO_SPI_BASE, CORE_VMM_VMGENID_BASE,
    CORE_VMM_VMGENID_SPI,
};
use vm_fdt::FdtWriter;

const PHANDLE_GIC: u32 = 1;
const PHANDLE_APB_PCLK: u32 = 2;
const GIC_SPI: u32 = 0;
const GIC_PPI: u32 = 1;
const IRQ_TYPE_EDGE_RISING: u32 = 1;
const IRQ_TYPE_LEVEL_HIGH: u32 = 4;
const IRQ_TYPE_LEVEL_LOW: u32 = 8;

/// Declarative configuration for generating the canonical ARM64 FDT.
#[derive(Debug, Clone)]
pub struct Arm64FdtSpec {
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub cmdline: String,
    pub initrd_range: Option<(u64, u64)>,
    pub virtio_mmio_slots: usize,
    /// When true, expose canonical `24 MHz` `arm,armv7-timer-mem` MMIO timer frames and omit
    /// `arm,armv8-timer` so Linux guests share one identical 24 MHz clock across macOS & Linux.
    pub use_mmio_timer_24mhz: bool,
}

/// Build the canonical ARM64 Flattened Devicetree blob.
pub fn build_arm64_fdt(spec: &Arm64FdtSpec) -> Result<Vec<u8>, String> {
    let mut fdt = FdtWriter::new().map_err(|e| format!("FdtWriter::new: {e}"))?;
    let root = fdt.begin_node("").map_err(|e| e.to_string())?;
    fdt.property_string("compatible", "linux,dummy-virt")
        .map_err(|e| e.to_string())?;
    fdt.property_u32("#address-cells", 2)
        .map_err(|e| e.to_string())?;
    fdt.property_u32("#size-cells", 2)
        .map_err(|e| e.to_string())?;
    fdt.property_u32("interrupt-parent", PHANDLE_GIC)
        .map_err(|e| e.to_string())?;

    // /chosen — prepend kernel guards before spec.cmdline so Level 0 `--` init args stay untouched.
    let chosen = fdt.begin_node("chosen").map_err(|e| e.to_string())?;
    let trimmed_cmd = spec.cmdline.trim();
    let mut prefix: Vec<&str> = Vec::new();
    for guard in ["arm64.nopauth", "arm64.nobti", "arm64.nomte"] {
        if !trimmed_cmd.contains(guard) {
            prefix.push(guard);
        }
    }
    if spec.use_mmio_timer_24mhz && !trimmed_cmd.contains("clocksource=") {
        prefix.push("clocksource=arch_mmio_counter");
    }
    let bootargs = if prefix.is_empty() {
        trimmed_cmd.to_string()
    } else if trimmed_cmd.is_empty() {
        prefix.join(" ")
    } else {
        format!("{} {}", prefix.join(" "), trimmed_cmd)
    };
    fdt.property_string("bootargs", &bootargs)
        .map_err(|e| e.to_string())?;
    fdt.property_string("stdout-path", "/pl011@9000000")
        .map_err(|e| e.to_string())?;
    if let Some((start, end)) = spec.initrd_range {
        fdt.property_u64("linux,initrd-start", start)
            .map_err(|e| e.to_string())?;
        fdt.property_u64("linux,initrd-end", end)
            .map_err(|e| e.to_string())?;
    }
    fdt.end_node(chosen).map_err(|e| e.to_string())?;

    // /memory@40000000
    let mem = fdt
        .begin_node(&format!("memory@{CORE_VMM_RAM_BASE_GPA:x}"))
        .map_err(|e| e.to_string())?;
    fdt.property_string("device_type", "memory")
        .map_err(|e| e.to_string())?;
    fdt.property_array_u64("reg", &[CORE_VMM_RAM_BASE_GPA, spec.memory_bytes])
        .map_err(|e| e.to_string())?;
    fdt.end_node(mem).map_err(|e| e.to_string())?;

    // /cpus
    let cpus = fdt.begin_node("cpus").map_err(|e| e.to_string())?;
    fdt.property_u32("#address-cells", 1)
        .map_err(|e| e.to_string())?;
    fdt.property_u32("#size-cells", 0)
        .map_err(|e| e.to_string())?;
    for i in 0..spec.vcpus.max(1) {
        let mpidr = fabric_schema::arm64_state::arm64_vcpu_mpidr_aff(i) as u32;
        let cpu = fdt
            .begin_node(&format!("cpu@{mpidr:x}"))
            .map_err(|e| e.to_string())?;
        fdt.property_string("device_type", "cpu")
            .map_err(|e| e.to_string())?;
        fdt.property_string("compatible", "arm,arm-v8")
            .map_err(|e| e.to_string())?;
        fdt.property_string("enable-method", "psci")
            .map_err(|e| e.to_string())?;
        fdt.property_u32("reg", mpidr).map_err(|e| e.to_string())?;
        fdt.end_node(cpu).map_err(|e| e.to_string())?;
    }
    fdt.end_node(cpus).map_err(|e| e.to_string())?;

    // /psci
    let psci = fdt.begin_node("psci").map_err(|e| e.to_string())?;
    fdt.property_string_list("compatible", vec!["arm,psci-1.0".into(), "arm,psci-0.2".into()])
        .map_err(|e| e.to_string())?;
    fdt.property_string("method", "hvc")
        .map_err(|e| e.to_string())?;
    fdt.end_node(psci).map_err(|e| e.to_string())?;

    // /intc@8000000 (GICv3)
    let intc = fdt
        .begin_node(&format!("intc@{CORE_VMM_GICD_BASE:x}"))
        .map_err(|e| e.to_string())?;
    fdt.property_string("compatible", "arm,gic-v3")
        .map_err(|e| e.to_string())?;
    fdt.property_u32("#interrupt-cells", 3)
        .map_err(|e| e.to_string())?;
    fdt.property_null("interrupt-controller")
        .map_err(|e| e.to_string())?;
    fdt.property_u32("phandle", PHANDLE_GIC)
        .map_err(|e| e.to_string())?;
    fdt.property_array_u64(
        "reg",
        &[
            CORE_VMM_GICD_BASE,
            0x0001_0000,
            CORE_VMM_GICR_BASE,
            u64::from(spec.vcpus.max(1)) * 0x0002_0000,
        ],
    )
    .map_err(|e| e.to_string())?;
    fdt.end_node(intc).map_err(|e| e.to_string())?;

    // /apb-pclk (24 MHz fixed clock)
    let clk = fdt.begin_node("apb-pclk").map_err(|e| e.to_string())?;
    fdt.property_string("compatible", "fixed-clock")
        .map_err(|e| e.to_string())?;
    fdt.property_u32("#clock-cells", 0)
        .map_err(|e| e.to_string())?;
    fdt.property_u32("clock-frequency", CORE_VMM_CANONICAL_TIMER_HZ as u32)
        .map_err(|e| e.to_string())?;
    fdt.property_u32("phandle", PHANDLE_APB_PCLK)
        .map_err(|e| e.to_string())?;
    fdt.end_node(clk).map_err(|e| e.to_string())?;

    // Always emit arm,armv8-timer so Linux 7.0 early time_init() succeeds; when
    // use_mmio_timer_24mhz is set, also emit canonical 24 MHz arm,armv7-timer-mem
    // (probed by Linux 7.0's arch-timer-mmio platform driver) + clocksource=arch_mmio_counter.
    let timer = fdt.begin_node("timer").map_err(|e| e.to_string())?;
    fdt.property_string("compatible", "arm,armv8-timer")
        .map_err(|e| e.to_string())?;
    fdt.property_null("always-on").map_err(|e| e.to_string())?;
    fdt.property_array_u32(
        "interrupts",
        &[
            GIC_PPI, 13, IRQ_TYPE_LEVEL_LOW,
            GIC_PPI, 14, IRQ_TYPE_LEVEL_LOW,
            GIC_PPI, 11, IRQ_TYPE_LEVEL_LOW,
            GIC_PPI, 10, IRQ_TYPE_LEVEL_LOW,
        ],
    )
    .map_err(|e| e.to_string())?;
    fdt.end_node(timer).map_err(|e| e.to_string())?;

    if spec.use_mmio_timer_24mhz {
        let timer = fdt
            .begin_node(&format!("timer@{CORE_VMM_TIMER_CTL_BASE:x}"))
            .map_err(|e| e.to_string())?;
        fdt.property_string("compatible", "arm,armv7-timer-mem")
            .map_err(|e| e.to_string())?;
        fdt.property_u32("#address-cells", 2)
            .map_err(|e| e.to_string())?;
        fdt.property_u32("#size-cells", 2)
            .map_err(|e| e.to_string())?;
        fdt.property_null("ranges").map_err(|e| e.to_string())?;
        fdt.property_array_u64("reg", &[CORE_VMM_TIMER_CTL_BASE, 0x1000])
            .map_err(|e| e.to_string())?;
        fdt.property_u32("clock-frequency", CORE_VMM_CANONICAL_TIMER_HZ as u32)
            .map_err(|e| e.to_string())?;
        let n_frames = (spec.vcpus.max(1) as usize).min(CORE_VMM_TIMER_MAX_FRAMES);
        for i in 0..n_frames {
            let base = CORE_VMM_TIMER_FRAME_BASE + (i as u64) * CORE_VMM_TIMER_FRAME_STRIDE;
            let frame = fdt
                .begin_node(&format!("frame@{base:x}"))
                .map_err(|e| e.to_string())?;
            fdt.property_u32("frame-number", i as u32)
                .map_err(|e| e.to_string())?;
            fdt.property_array_u64("reg", &[base, 0x1000])
                .map_err(|e| e.to_string())?;
            fdt.property_array_u32(
                "interrupts",
                &[GIC_SPI, CORE_VMM_TIMER_SPI_BASE + (i as u32), IRQ_TYPE_LEVEL_HIGH],
            )
            .map_err(|e| e.to_string())?;
            fdt.end_node(frame).map_err(|e| e.to_string())?;
        }
        fdt.end_node(timer).map_err(|e| e.to_string())?;
    }

    // /pl011@9000000
    let uart = fdt
        .begin_node(&format!("pl011@{CORE_VMM_PL011_BASE:x}"))
        .map_err(|e| e.to_string())?;
    fdt.property_string_list("compatible", vec!["arm,pl011".into(), "arm,primecell".into()])
        .map_err(|e| e.to_string())?;
    fdt.property_array_u64("reg", &[CORE_VMM_PL011_BASE, 0x1000])
        .map_err(|e| e.to_string())?;
    fdt.property_array_u32(
        "interrupts",
        &[GIC_SPI, CORE_VMM_PL011_SPI, IRQ_TYPE_LEVEL_HIGH],
    )
    .map_err(|e| e.to_string())?;
    fdt.property_array_u32("clocks", &[PHANDLE_APB_PCLK, PHANDLE_APB_PCLK])
        .map_err(|e| e.to_string())?;
    fdt.property_string_list("clock-names", vec!["uartclk".into(), "apb_pclk".into()])
        .map_err(|e| e.to_string())?;
    fdt.end_node(uart).map_err(|e| e.to_string())?;

    // /pl031@9010000
    let rtc = fdt
        .begin_node(&format!("pl031@{CORE_VMM_PL031_BASE:x}"))
        .map_err(|e| e.to_string())?;
    fdt.property_string_list("compatible", vec!["arm,pl031".into(), "arm,primecell".into()])
        .map_err(|e| e.to_string())?;
    fdt.property_array_u64("reg", &[CORE_VMM_PL031_BASE, 0x1000])
        .map_err(|e| e.to_string())?;
    fdt.property_array_u32(
        "interrupts",
        &[GIC_SPI, CORE_VMM_PL031_SPI, IRQ_TYPE_LEVEL_HIGH],
    )
    .map_err(|e| e.to_string())?;
    fdt.property_u32("clocks", PHANDLE_APB_PCLK)
        .map_err(|e| e.to_string())?;
    fdt.property_string("clock-names", "apb_pclk")
        .map_err(|e| e.to_string())?;
    fdt.end_node(rtc).map_err(|e| e.to_string())?;

    // /vmgenid@9020000 (Linux >= 6.10)
    let vmgen = fdt
        .begin_node(&format!("vmgenid@{CORE_VMM_VMGENID_BASE:x}"))
        .map_err(|e| e.to_string())?;
    fdt.property_string("compatible", "microsoft,vmgenid")
        .map_err(|e| e.to_string())?;
    fdt.property_array_u64("reg", &[CORE_VMM_VMGENID_BASE, 0x1000])
        .map_err(|e| e.to_string())?;
    fdt.property_array_u32(
        "interrupts",
        &[GIC_SPI, CORE_VMM_VMGENID_SPI, IRQ_TYPE_EDGE_RISING],
    )
    .map_err(|e| e.to_string())?;
    fdt.end_node(vmgen).map_err(|e| e.to_string())?;

    // /virtio_mmio@a000000..
    for i in 0..spec.virtio_mmio_slots {
        let base = CORE_VMM_VIRTIO_MMIO_BASE + (i as u64) * CORE_VMM_VIRTIO_MMIO_SIZE;
        let node = fdt
            .begin_node(&format!("virtio_mmio@{base:x}"))
            .map_err(|e| e.to_string())?;
        fdt.property_string("compatible", "virtio,mmio")
            .map_err(|e| e.to_string())?;
        fdt.property_array_u64("reg", &[base, CORE_VMM_VIRTIO_MMIO_SIZE])
            .map_err(|e| e.to_string())?;
        fdt.property_array_u32(
            "interrupts",
            &[GIC_SPI, CORE_VMM_VIRTIO_SPI_BASE + (i as u32), IRQ_TYPE_LEVEL_HIGH],
        )
        .map_err(|e| e.to_string())?;
        fdt.property_null("dma-coherent")
            .map_err(|e| e.to_string())?;
        fdt.end_node(node).map_err(|e| e.to_string())?;
    }

    fdt.end_node(root).map_err(|e| e.to_string())?;
    fdt.finish().map_err(|e| format!("FdtWriter::finish: {e}"))
}
