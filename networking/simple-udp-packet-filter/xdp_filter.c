// xdp_filter.c
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_filter(struct xdp_md *ctx) {

    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void*)(eth + 1) > data_end) return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void*)(eth + 1);
    if ((void*)(ip + 1) > data_end) return XDP_PASS;

    if (ip->protocol != IPPROTO_UDP)
        return XDP_PASS;

    struct udphdr *udp = (void*)(ip + 1);
    if ((void*)(udp + 1) > data_end) return XDP_PASS;

    // Filter only port 3500
    if (udp->dest != __constant_htons(3500))
        return XDP_PASS;

    bpf_printk("XDP: UDP packet on port 3500, len=%d\n",
               data_end - data);

    // Example: simple header check
    unsigned char *payload = (unsigned char*)(udp + 1);
    if (payload + 1 > (unsigned char*)data_end) {
        bpf_printk("XDP: port 3500 payload too short, DROP\n");
        return XDP_DROP;
    }

    // Require first byte == 0x42
    if (payload[0] != 0x42) {
        bpf_printk("XDP: port 3500 bad header byte 0x%x, DROP\n",
                   payload[0]);
        return XDP_DROP;
    }

    bpf_printk("XDP: port 3500 valid header 0x42, PASS\n");
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual MIT/GPL";
