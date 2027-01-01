/*
 * ai_parse.h - bounded, verifier-friendly protocol parsers shared by the
 * XDP program and the userspace replay harness.
 *
 * Both parsers:
 *   - expect a full Ethernet frame at pkt..end (end is one past the last byte)
 *   - return 0 on success and fill out[0..*out_len) with a lower-cased,
 *     dot-separated name (no trailing dot)
 *   - return -1 when the packet is not the target protocol or is malformed
 *     (callers treat -1 as "not our traffic" -> PASS)
 *
 * The byte-scanning loops use constant trip counts with #pragma unroll so the
 * BPF verifier sees straight-line code with provable packet bounds.
 *
 * Limits (intentional, documented): DNS over UDP only, no TCP DNS, no DNS
 * names longer than 127 bytes; TLS records without ClientHello fragmentation,
 * no IPv6 extension headers, ports 53 (DNS) / 443 (SNI) only.
 */
#ifndef AI_PARSE_H
#define AI_PARSE_H

#include "ai_compat.h"

static __always_inline void ai_zero_name(char *out)
{
    volatile char *z = out;
#pragma unroll
    for (int i = 0; i < AI_MAX_NAME; i++)
        z[i] = 0;
}

/* Returns non-zero if the Ethernet frame has a VLAN tag in front of the L3 header. */
static __always_inline int ai_l3_offset(const __u8 *pkt, const __u8 *end,
                                        __u32 *l3_off_out, __u16 *eth_type_out)
{
    __u32 l3_off = 14;
    __u16 eth_type;

    if (pkt + 14 > end)
        return -1;
    eth_type = (__u16)((pkt[12] << 8) | pkt[13]);

#pragma unroll
    for (int v = 0; v < 2; v++) {
        if (eth_type == 0x8100 || eth_type == 0x88a8) {
            if (pkt + l3_off + 4 > end)
                return -1;
            eth_type = (__u16)((pkt[l3_off + 2] << 8) | pkt[l3_off + 3]);
            l3_off += 4;
        }
    }
    *l3_off_out = l3_off;
    *eth_type_out = eth_type;
    return 0;
}

/*
 * Parse a DNS query (UDP destination port 53) and extract the QNAME.
 * IPv4 + IPv6 (no extension headers), one or two VLAN tags.
 */
static __always_inline int ai_parse_dns(const __u8 *pkt, const __u8 *end,
                                        char *out, __u32 *out_len)
{
    __u32 l3_off, l4_off, qoff, outn, label_rem, seen_label, qend, done;
    __u16 eth_type, dport;

    ai_zero_name(out);
    *out_len = 0;

    if (ai_l3_offset(pkt, end, &l3_off, &eth_type) < 0)
        return -1;

    if (eth_type == 0x0800) { /* IPv4 */
        __u8 vihl;
        __u32 ihl;

        if (pkt + l3_off + 20 > end)
            return -1;
        vihl = pkt[l3_off];
        if ((vihl >> 4) != 4)
            return -1;
        ihl = (__u32)(vihl & 0x0f) * 4;
        if (ihl < 20)
            return -1;
        if (pkt + l3_off + ihl + 8 > end)
            return -1;
        if (pkt[l3_off + 9] != 17) /* UDP */
            return -1;
        l4_off = l3_off + ihl;
    } else if (eth_type == 0x86dd) { /* IPv6, no extension headers */
        if (pkt + l3_off + 40 + 8 > end)
            return -1;
        if ((pkt[l3_off] >> 4) != 6)
            return -1;
        if (pkt[l3_off + 6] != 17) /* next header: UDP */
            return -1;
        l4_off = l3_off + 40;
    } else {
        return -1;
    }

    if (pkt + l4_off + 8 > end)
        return -1;
    dport = (__u16)((pkt[l4_off + 2] << 8) | pkt[l4_off + 3]);
    if (dport != 53)
        return -1;

    qoff = l4_off + 8 + 12; /* UDP header + DNS header */
    if (pkt + qoff + 1 > end)
        return -1;

    label_rem = 0;
    seen_label = 0;
    outn = 0;
    qend = 0;
    done = 0;

#pragma unroll
    for (int i = 0; i < AI_MAX_NAME - 1; i++) {
        if (!done) {
            __u8 b;

            if (pkt + qoff + (__u32)i + 1 > end)
                return -1;
            b = pkt[qoff + (__u32)i];
            if (label_rem == 0) {
                if (b == 0) {
                    qend = qoff + (__u32)i + 1;
                    done = 1;
                } else if ((b & 0xc0) != 0 || b > 63) {
                    return -1;
                } else {
                    if (seen_label) {
                        if (outn >= AI_MAX_NAME - 1)
                            return -1;
                        out[outn & (AI_MAX_NAME - 1)] = '.';
                        outn++;
                    }
                    seen_label = 1;
                    label_rem = b;
                }
            } else {
                __u8 c = b;

                if (c >= 'A' && c <= 'Z')
                    c = (__u8)(c + 32);
                if (outn >= AI_MAX_NAME - 1)
                    return -1;
                out[outn & (AI_MAX_NAME - 1)] = (char)c;
                outn++;
                label_rem--;
            }
        }
    }
    if (!done || outn == 0)
        return -1;
    /* Question must carry QTYPE + QCLASS after the name. */
    if (pkt + qend + 4 > end)
        return -1;

    *out_len = outn;
    return 0;
}

/*
 * Parse a TLS ClientHello (TCP destination port 443) and extract the SNI
 * hostname. Single record, single ClientHello, no fragmentation (documented
 * limitation: fragmented ClientHello is skipped and therefore PASSed).
 */
static __always_inline int ai_parse_sni(const __u8 *pkt, const __u8 *end,
                                        char *out, __u32 *out_len)
{
    __u32 l3_off, l4_off, tls, p, off, ext_total, ext_end;
    __u32 found, name_off, name_len;
    __u16 eth_type, dport;

    ai_zero_name(out);
    *out_len = 0;

    if (ai_l3_offset(pkt, end, &l3_off, &eth_type) < 0)
        return -1;

    if (eth_type == 0x0800) { /* IPv4 */
        __u8 vihl;
        __u32 ihl;

        if (pkt + l3_off + 20 > end)
            return -1;
        vihl = pkt[l3_off];
        if ((vihl >> 4) != 4)
            return -1;
        ihl = (__u32)(vihl & 0x0f) * 4;
        if (ihl < 20)
            return -1;
        if (pkt + l3_off + ihl + 20 > end)
            return -1;
        if (pkt[l3_off + 9] != 6) /* TCP */
            return -1;
        l4_off = l3_off + ihl;
    } else if (eth_type == 0x86dd) { /* IPv6, no extension headers */
        if (pkt + l3_off + 40 + 20 > end)
            return -1;
        if ((pkt[l3_off] >> 4) != 6)
            return -1;
        if (pkt[l3_off + 6] != 6) /* next header: TCP */
            return -1;
        l4_off = l3_off + 40;
    } else {
        return -1;
    }

    if (pkt + l4_off + 20 > end)
        return -1;
    dport = (__u16)((pkt[l4_off + 2] << 8) | pkt[l4_off + 3]);
    if (dport != 443)
        return -1;

    {
        __u32 doff = (__u32)(pkt[l4_off + 12] >> 4) * 4;

        if (doff < 20)
            return -1;
        tls = l4_off + doff;
    }
    if (pkt + tls + 9 > end)
        return -1;
    if (pkt[tls] != 0x16) /* TLS handshake record */
        return -1;
    if (pkt[tls + 1] != 0x03) /* SSL/TLS 3.x */
        return -1;
    if (pkt[tls + 5] != 0x01) /* ClientHello */
        return -1;

    /* p = first byte after: handshake header(5) + record/type hdr? fixed prefix:
     * tls+5 handshake type, tls+6..8 handshake len, tls+9..10 version,
     * tls+11..42 random, tls+43 session_id_len. */
    p = tls + 43;
    if (pkt + p + 1 > end)
        return -1;
    {
        __u32 sid_len = pkt[p];

        if (sid_len > 32)
            return -1;
        p += 1 + sid_len;
    }
    if (pkt + p + 2 > end)
        return -1;
    {
        __u32 cs_len = ((__u32)pkt[p] << 8) | pkt[p + 1];

        if (cs_len > 1024 || pkt + p + 2 + cs_len + 1 > end)
            return -1;
        p += 2 + cs_len;
    }
    if (pkt + p + 1 > end)
        return -1;
    {
        __u32 cm_len = pkt[p];

        if (pkt + p + 1 + cm_len + 2 > end)
            return -1;
        p += 1 + cm_len;
    }
    if (pkt + p + 2 > end)
        return -1;
    ext_total = ((__u32)pkt[p] << 8) | pkt[p + 1];
    p += 2;
    if (pkt + p + ext_total > end)
        return -1;

    off = p;
    ext_end = p + ext_total;
    found = 0;
    name_off = 0;
    name_len = 0;

#pragma unroll
    for (int k = 0; k < 16; k++) {
        if (!found && off + 4 <= ext_end) {
            if (pkt + off + 4 > end) {
                off = ext_end;
            } else {
                __u32 etype = ((__u32)pkt[off] << 8) | pkt[off + 1];
                __u32 elen = ((__u32)pkt[off + 2] << 8) | pkt[off + 3];

                if (off + 4 + elen > ext_end) {
                    off = ext_end;
                } else if (etype == 0 && elen >= 5) {
                    __u32 q = off + 4;

                    if (pkt + q + 5 > end) {
                        off = ext_end;
                    } else {
                        __u32 list_len = ((__u32)pkt[q] << 8) | pkt[q + 1];
                        __u32 ntype = pkt[q + 2];
                        __u32 nlen = ((__u32)pkt[q + 3] << 8) | pkt[q + 4];

                        if (list_len >= 3 && 2 + list_len <= elen &&
                            ntype == 0 && nlen > 0 &&
                            nlen <= AI_MAX_NAME - 1 && 5 + nlen <= 2 + list_len) {
                            name_off = q + 5;
                            name_len = nlen;
                            found = 1;
                        }
                        off = ext_end;
                    }
                } else {
                    off += 4 + elen;
                }
            }
        }
    }
    if (!found)
        return -1;
    if (pkt + name_off + name_len > end)
        return -1;

#pragma unroll
    for (int i = 0; i < AI_MAX_NAME - 1; i++) {
        if ((__u32)i < name_len) {
            __u8 c;

            if (pkt + name_off + (__u32)i + 1 > end)
                return -1;
            c = pkt[name_off + (__u32)i];
            if (c >= 'A' && c <= 'Z')
                c = (__u8)(c + 32);
            out[i] = (char)c;
        }
    }
    *out_len = name_len;
    return 0;
}

#endif /* AI_PARSE_H */
