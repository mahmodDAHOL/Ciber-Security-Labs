FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.3
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 80
CMD ["python3", "/app/app.py"]
