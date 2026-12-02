FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates openjdk-21-jre-headless radare2 binutils file unzip && rm -rf /var/lib/apt/lists/*
# 512MB Free-Tier Safe JVM cap; federate 30GB Kaggle notebook via federate_cloud_node for huge binaries
ENV _JAVA_OPTIONS="-Xmx320m -XX:+UseSerialGC"
COPY . /app
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; fi
ENV PORT=8787
EXPOSE 8787
CMD ["sh", "-c", "python3 cloud_mcp_server.py --host 0.0.0.0 --port ${PORT:-8787}"]
