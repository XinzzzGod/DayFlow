FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        g++ \
        libsqlite3-dev \
        libssl-dev \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app/backend

COPY backend/ /app/backend/
COPY frontend/ /app/frontend/
COPY database/schema.sql /app/database/schema.sql
COPY database/schema.sql /app/schema.sql

RUN mkdir -p /app/database/uploads/avatars \
    && g++ -std=c++17 -O2 -Iinclude main.cpp -o /app/backend/server \
        -lsqlite3 -lssl -lcrypto -lpthread

EXPOSE 8080

CMD ["./server"]
