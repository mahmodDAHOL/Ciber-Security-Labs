FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*
COPY app.py /app/app.py
EXPOSE 80
CMD ["python3", "/app/app.py"]
