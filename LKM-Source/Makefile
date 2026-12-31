obj-m := rekernel.o
rekernel-y := rekernel_main.o rekernel_netlink.o rekernel_signal.o rekernel_netfilter.o
ifeq ($(CONFIG_ANDROID_BINDER_IPC_RUST),y)
rekernel-y += rekernel_rust_binder.o
else
rekernel-y += rekernel_binder.o
endif
ifdef REKERNEL_VERSION
ccflags-y += -DREKERNEL_VERSION=\"$(REKERNEL_VERSION)\"
endif
