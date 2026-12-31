# Re:Kernel — eBPF

如果与你的设备不兼容 请替换include/vmlinux.h

提取设备中的sys/kernel/btf/vmlinux文件 然后通过

bpftool btf dump file vmlinux.btf format c > "include/vmlinux.h"

获取vmlinux.h 然后替换include/vmlinux.h即可

## Android 18 / 7.3 原生 Rust Binder 验证版

使用 `make stock` 单独构建，无需修改内核。生成文件在 `out/stock/`。

## GitHub Actions

两个工作流可在 Actions 页面分别手动运行。请配套使用同一产物中的 `rekernel.bpf.o` 和 `rekerneld_aarch64`。

| Binder 实现 | 工作流 | 下载产物 |
| --- | --- | --- |
| 默认 C Binder | [Build eBPF](../.github/workflows/ebpf-build.yml) | `rekernel-ebpf-aarch64` |
| Android 18 原生 Rust Binder | [Build eBPF (Rust Binder)](../.github/workflows/ebpf-rust-build.yml) | `rekernel-ebpf-rust-aarch64` |
