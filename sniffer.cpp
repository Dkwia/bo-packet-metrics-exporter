#include <iostream>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ether.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <atomic>
#include <map>
#include <mutex>
#include <thread>
#include <vector>
#include <algorithm>

#define BUFFER_SIZE 65536

std::atomic<long long> total_packets{0}, packets_per_sec{0};
std::atomic<long long> total_bytes{0}, bytes_per_sec{0};

std::atomic<int> tcp_count{0}, udp_count{0}, icmp_count{0};
std::atomic<int> in_packets{0}, out_packets{0};
std::atomic<int> dns_count{0}, http_count{0};

std::map<std::string, int> traffic_stats;
std::map<int, int> port_stats;
std::mutex stats_mutex;

std::string my_ip = "192.168.0.138";

volatile bool running = true;

std::mutex log_mutex;

void log_packet(const std::string& proto,
                const std::string& dir,
                const std::string& src_ip,
                const std::string& dst_ip,
                int src_port = -1,
                int dst_port = -1) {

    std::lock_guard<std::mutex> lock(log_mutex);

    if (src_port != -1 && dst_port != -1) {
        printf("[%s][%s] %-15s:%-5d -> %-15s:%-5d\n",
               proto.c_str(),
               dir.c_str(),
               src_ip.c_str(), src_port,
               dst_ip.c_str(), dst_port);
    } else {
        printf("[%s][%s] %-15s -> %-15s\n",
               proto.c_str(),
               dir.c_str(),
               src_ip.c_str(),
               dst_ip.c_str());
    }

    fflush(stdout);
}

void rate_thread() {
    long long last_packets = 0;
    long long last_bytes = 0;

    while (running) {
        sleep(1);

        long long cur_packets = total_packets.load();
        long long cur_bytes = total_bytes.load();

        packets_per_sec = cur_packets - last_packets;
        bytes_per_sec = cur_bytes - last_bytes;

        last_packets = cur_packets;
        last_bytes = cur_bytes;
    }
}

void process_packet(char* buffer, int size) {
    struct ethhdr *eth = (struct ethhdr*)buffer;
    if (ntohs(eth->h_proto) != ETH_P_IP) return;

    struct iphdr *ip = (struct iphdr*)(buffer + sizeof(struct ethhdr));

    std::string src_ip = inet_ntoa(*(struct in_addr*)&ip->saddr);
    std::string dst_ip = inet_ntoa(*(struct in_addr*)&ip->daddr);

    std::string dir = (src_ip == my_ip) ? "OUT" : "IN ";

    total_packets++;
    total_bytes += size;

    if (src_ip == my_ip)
        out_packets++;
    else
        in_packets++;

    {
        std::lock_guard<std::mutex> lock(stats_mutex);
        traffic_stats[src_ip]++;
    }

    if (ip->protocol == IPPROTO_TCP) {
        tcp_count++;

        struct tcphdr *tcp = (struct tcphdr*)(buffer + sizeof(struct ethhdr) + ip->ihl * 4);

        int src_port = ntohs(tcp->source);
        int dst_port = ntohs(tcp->dest);

        {
            std::lock_guard<std::mutex> lock(stats_mutex);
            port_stats[dst_port]++;
        }

        if (dst_port == 80 || dst_port == 443)
            http_count++;

        log_packet("TCP", dir, src_ip, dst_ip, src_port, dst_port);

    } else if (ip->protocol == IPPROTO_UDP) {
        udp_count++;

        struct udphdr *udp = (struct udphdr*)(buffer + sizeof(struct ethhdr) + ip->ihl * 4);

        int src_port = ntohs(udp->source);
        int dst_port = ntohs(udp->dest);

        {
            std::lock_guard<std::mutex> lock(stats_mutex);
            port_stats[dst_port]++;
        }

        if (dst_port == 53)
            dns_count++;

        log_packet("UDP", dir, src_ip, dst_ip, src_port, dst_port);

    } else if (ip->protocol == IPPROTO_ICMP) {
        icmp_count++;

        log_packet("ICMP", dir, src_ip, dst_ip);
    }
}
std::vector<std::pair<std::string,int>> top_talkers(int n) {
    std::vector<std::pair<std::string,int>> vec;

    {
        std::lock_guard<std::mutex> lock(stats_mutex);
        for (auto &p : traffic_stats)
            vec.push_back(p);
    }

    std::sort(vec.begin(), vec.end(), [](auto &a, auto &b) {
        return a.second > b.second;
    });

    if (vec.size() > n) vec.resize(n);
    return vec;
}

std::vector<std::pair<int,int>> top_ports(int n) {
    std::vector<std::pair<int,int>> vec;

    {
        std::lock_guard<std::mutex> lock(stats_mutex);
        for (auto &p : port_stats)
            vec.push_back(p);
    }

    std::sort(vec.begin(), vec.end(), [](auto &a, auto &b) {
        return a.second > b.second;
    });

    if (vec.size() > n) vec.resize(n);
    return vec;
}

void serve_metrics() {
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(54652);
    addr.sin_addr.s_addr = INADDR_ANY;

    bind(server_fd, (sockaddr*)&addr, sizeof(addr));
    listen(server_fd, 10);

    while (running) {
        int client = accept(server_fd, NULL, NULL);
        if (client < 0) continue;

        char req[1024];
        recv(client, req, sizeof(req), 0);

        std::string body;

        body += "sniffer_packets_total " + std::to_string(total_packets.load()) + "\n";
        body += "sniffer_packets_rate " + std::to_string(packets_per_sec.load()) + "\n";

        body += "sniffer_bytes_total " + std::to_string(total_bytes.load()) + "\n";
        body += "sniffer_bytes_rate " + std::to_string(bytes_per_sec.load()) + "\n";

        body += "sniffer_protocol{type=\"TCP\"} " + std::to_string(tcp_count.load()) + "\n";
        body += "sniffer_protocol{type=\"UDP\"} " + std::to_string(udp_count.load()) + "\n";
        body += "sniffer_protocol{type=\"ICMP\"} " + std::to_string(icmp_count.load()) + "\n";

        body += "sniffer_direction{dir=\"in\"} " + std::to_string(in_packets.load()) + "\n";
        body += "sniffer_direction{dir=\"out\"} " + std::to_string(out_packets.load()) + "\n";

        body += "sniffer_unique_ips " + std::to_string(traffic_stats.size()) + "\n";

        body += "sniffer_app{type=\"DNS\"} " + std::to_string(dns_count.load()) + "\n";
        body += "sniffer_app{type=\"HTTP\"} " + std::to_string(http_count.load()) + "\n";

        for (auto &p : top_talkers(10)) {
            body += "sniffer_top_talker{ip=\"" + p.first + "\"} " + std::to_string(p.second) + "\n";
        }

        for (auto &p : top_ports(10)) {
            body += "sniffer_top_port{port=\"" + std::to_string(p.first) + "\"} " + std::to_string(p.second) + "\n";
        }

        std::string response =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n"
            "Connection: close\r\n\r\n" + body;

        send(client, response.c_str(), response.size(), 0);
        close(client);
    }
}

int main() {
    std::thread t1(rate_thread);
    std::thread t2(serve_metrics);

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

    char buffer[BUFFER_SIZE];

    while (true) {
        int size = recv(sock, buffer, BUFFER_SIZE, 0);
        if (size > 0)
            process_packet(buffer, size);
    }

    t1.join();
    t2.join();
}
