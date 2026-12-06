FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.3
COPY collector.py /app/collector.py
WORKDIR /app
EXPOSE 80
CMD ["python3", "/app/collector.py"]
