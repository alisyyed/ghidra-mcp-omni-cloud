FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates openjdk-21-jre-headless binutils file unzip && rm -rf /var/lib/apt/lists/*
ENV _JAVA_OPTIONS="-Xmx320m -XX:+UseSerialGC"
COPY . /app
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; fi
ENV PORT=8787
EXPOSE 8787
CMD ["sh", "-c", "python3 ghidra_mcp_cloud_launcher.py --port ${PORT:-8787}"]
