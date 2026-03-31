# SniffMetrics

A lightweight CLI network traffic analyzer written in C++.
The application captures packets using raw sockets and exposes metrics for monitoring via Prometheus.

---

## Features

* Packet sniffing using raw sockets (AF_PACKET)
* Real-time packet rate (packets/sec)
* Traffic volume (bytes/sec)
* Protocol statistics (TCP, UDP, ICMP)
* Top talkers (top 10 IP addresses)
* Top ports usage
* Incoming / outgoing traffic detection
* DNS and HTTP traffic detection
* Prometheus-compatible `/metrics` endpoint

---

## Requirements

* Linux OS
* Root privileges (required for raw sockets)
* Docker (optional)

---

## Build

Using Makefile:

```bash
make
```

Or manually:

```bash
g++ -std=c++17 -O2 -pthread sniffer.cpp -o sniffer
```

---

## Run

```bash
sudo ./sniffer
```

---

## Metrics Endpoint

The application exposes metrics on:

```text
http://localhost:54652
```

Example:

```bash
curl localhost:54652
```

---

## Docker

Build and run:

```bash
docker compose up --build -d
```

---

## Prometheus Integration

Example `prometheus.yml`:

```yaml
global:
  scrape_interval: 1s

scrape_configs:
  - job_name: 'sniffer'
    static_configs:
      - targets: ['localhost:54652']
```

---

## Example Metrics

```text
sniffer_packets_total 1234
sniffer_packets_rate 45
sniffer_bytes_total 1048576
sniffer_bytes_rate 2048

sniffer_protocol{type="TCP"} 900
sniffer_protocol{type="UDP"} 200
sniffer_protocol{type="ICMP"} 134

sniffer_direction{dir="in"} 600
sniffer_direction{dir="out"} 634

sniffer_top_talker{ip="8.8.8.8"} 120
sniffer_top_port{port="443"} 300

sniffer_app{type="DNS"} 50
sniffer_app{type="HTTP"} 400
```

---

## Notes

* Requires root privileges due to raw socket usage
* Works best with host networking in Docker
* Designed as a simplified alternative to Wireshark for learning purposes

---

## Author

C++ network monitoring project for academic purposes

