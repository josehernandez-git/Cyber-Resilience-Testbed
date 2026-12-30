FROM ubuntu:24.04
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends python3 nftables iproute2 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY src/ /app/
COPY config/ /config/
COPY firewall/ /firewall/
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["sh", "/app/entrypoint.sh"]
