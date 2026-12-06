FROM python:3.12-slim-bookworm
RUN pip install --no-cache-dir playwright==1.48.0 \
    && playwright install --with-deps chromium
COPY bot.py /app/bot.py
WORKDIR /app
CMD ["python3", "/app/bot.py"]
