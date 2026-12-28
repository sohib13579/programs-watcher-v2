FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY watcher.py config.yml ./
RUN mkdir -p /app/data
ENV STATE_PATH=/app/data/state.json CHECK_INTERVAL_SECONDS=300
CMD ["python", "watcher.py"]
