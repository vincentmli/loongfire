/*
 * ai_compat.h - minimal freestanding definitions shared by the BPF program
 * and the userspace replay harness.
 *
 * No system or kernel headers are required, which keeps the XDP skeleton
 * independent of kernel BTF/headers on the build host.
 */
#ifndef AI_COMPAT_H
#define AI_COMPAT_H

#define AI_MAX_NAME    128   /* max bytes kept for a qname / SNI */
#define AI_MAX_PATTERN 64    /* max bytes per pattern literal */

#ifdef __always_inline
#undef __always_inline
#endif
#define __always_inline inline __attribute__((always_inline))

#ifdef __AI_BPF__

#define SEC(name) __attribute__((section(name), used))
#define AI_RODATA __attribute__((section(".rodata"), used))

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

/* Enough of struct xdp_md for the verifier's ctx rewrites. */
struct xdp_md {
    __u32 data;
    __u32 data_end;
    __u32 data_meta;
    __u32 ingress_ifindex;
    __u32 rx_queue_index;
    __u32 egress_ifindex;
};

#define XDP_ABORTED 0
#define XDP_DROP    1
#define XDP_PASS    2

/*
 * Enough of struct __sk_buff for tc/clsact direct packet access
 * (used by the --loader tc variant). Field offsets must match
 * include/uapi/linux/bpf.h: data is at byte 76, data_end at byte 80.
 */
struct __sk_buff {
    __u32 len;
    __u32 pkt_type;
    __u32 mark;
    __u32 queue_mapping;
    __u32 protocol;
    __u32 vlan_present;
    __u32 vlan_tci;
    __u32 vlan_proto;
    __u32 priority;
    __u32 ingress_ifindex;
    __u32 ifindex;
    __u32 tc_index;
    __u32 cb[5];
    __u32 hash;
    __u32 tc_classid;
    __u32 data;
    __u32 data_end;
};

#define TC_ACT_OK   0
#define TC_ACT_SHOT 2

#else /* userspace harness */

#include <stdint.h>
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;

#define AI_RODATA

#endif

#endif /* AI_COMPAT_H */
