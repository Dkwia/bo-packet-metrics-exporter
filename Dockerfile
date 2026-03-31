FROM alpine:latest AS builder

RUN apk add --no-cache g++ make linux-headers

WORKDIR /app
COPY sniffer.cpp .

RUN g++ -std=c++17 -O2 -pthread sniffer.cpp -o sniffer

FROM alpine:latest

RUN apk add --no-cache libstdc++

WORKDIR /app
COPY --from=builder /app/sniffer .

CMD ["./sniffer"]
