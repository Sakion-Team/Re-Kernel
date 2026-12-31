# Re:Kernel LKM

The target kernel configuration selects the Binder implementation. The C driver
uses the existing Android hooks and async cleanup. With
`CONFIG_ANDROID_BINDER_IPC_RUST=y`, the module uses the Android 18 / Linux 7.3
Rust Binder transaction trace and the driver's `binder/report` multicast group.
It leaves the driver's transaction queues untouched.

## Build for Android 18 arm64

Use a prepared build tree for the exact target GKI, including generated headers,
host tools and its matching `Module.symvers`. Run from `LKM-Source`.

```sh
make -C "$KDIR" M="$PWD" ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- modules
```

The Rust path requires perf events, event tracing, the 7.3
`rust_binder/binder_transaction` record layout and the Binder netlink UAPI.
The target must export the trace and perf helpers used by the module.
Missing subscriptions cause module initialization to fail. Kernel signing and
module loading policies still apply. The C path retains its existing in-tree
Binder header requirements.

## Connect

Load the matching `rekernel.ko` before starting Cirno. Select
**Re-Kernel Kernel (C / Rust Binder)** and restart as prompted.
The default transport uses Generic Netlink family `rekernel`, group `events`.
Command 4 returns `11.7-rust` for Rust Binder and `11.7` for C Binder.
No eBPF daemon or BinderFS statistics file is needed for the LKM.

| Driver event | Re:Kernel Binder message |
| --- | --- |
| Synchronous call to a cgroup-frozen app or `BR_FROZEN_REPLY` | `transaction,oneway=0` |
| Reply to a cgroup-frozen system caller | `reply,oneway=0` |
| One-way call to a cgroup-frozen app or `BR_TRANSACTION_PENDING_FROZEN` | `transaction,oneway=1` with the transaction code and empty RPC name |
| `BR_ONEWAY_SPAM_SUSPECT` for a cgroup-frozen app | `oneway_spam_suspect,oneway=1` |

The trace has no interface name. The spam warning is a driver heuristic.
The module cannot infer remaining async space or cgroup freeze state from that
warning alone. A Binder-only freeze still reports the pending transaction.
Reports contain PIDs, so the module skips reports if either process has exited.
