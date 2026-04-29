# Simple UDP Packet Filter using XDP

This example demonstrates how to create a simple XDP program that filters incoming UDP packets based on their destination port. The program will drop any UDP packets that are not destined for port 3500.

## Prerequisites

Install the following dependencies:

```bash
sudo apt-get update
sudo apt install -y \
  clang llvm libelf-dev \
  build-essential libbpf-dev net-tools
```

## Server

```bash
cd networking/simple-udp-packet-filter

# Build and load the XDP program
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I /usr/include \
  -I /usr/include/x86_64-linux-gnu \
  -I /usr/include/bpf \
  -c xdp_filter.c -o xdp_filter.o

# Verify that the object file was created
file xdp_filter.o

# List network interfaces to find the correct one to attach the XDP program
ifconfig

# Attach the XDP program to the network interface (replace eth0 with your interface name)
sudo ip link set dev eth0 xdp obj xdp_filter.o sec xdp
# Alternatively, you can use xdpgeneric if supported by your kernel
sudo ip link set dev eth0 xdpgeneric obj xdp_filter.o sec xdp

# Verify that the XDP program is attached
ip -d link show dev eth0

# Monitor the kernel logs for XDP messages
sudo cat /sys/kernel/debug/tracing/trace_pipe

# Listen for UDP packets on port 3500
nc -u -l -p 3500

# To remove the XDP program from the interface
sudo ip link set dev eth0 xdp off
# Or if you used xdpgeneric
sudo ip link set dev eth0 xdpgeneric off
```

## Client

```bash
# OK
echo -n -e "\x42hello" | nc -u 127.0.0.1 3500

# Not OK
echo -n -e "\x00junk" | nc -u 127.0.0.1 3500
```

## Example output

```bash
user@linux:~/ebpf$ sudo cat /sys/kernel/debug/tracing/trace_pipe
    <idle>-0       [000] ..s.1  2980.843092: bpf_trace_printk: XDP: UDP packet on port 3500, len=60

    <idle>-0       [000] .Ns.1  2980.843122: bpf_trace_printk: XDP: port 3500 bad header byte 0x6a, DROP

    <idle>-0       [000] ..s.1  2989.572913: bpf_trace_printk: XDP: UDP packet on port 3500, len=60

    <idle>-0       [000] .Ns.1  2989.572945: bpf_trace_printk: XDP: port 3500 bad header byte 0x6a, DROP

    <idle>-0       [000] ..s.1  2993.972694: bpf_trace_printk: XDP: UDP packet on port 3500, len=60

    <idle>-0       [000] .Ns.1  2993.972725: bpf_trace_printk: XDP: port 3500 valid header 0x42, PASS
```