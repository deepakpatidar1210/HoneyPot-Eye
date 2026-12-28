FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SENSORS_HOST=0.0.0.0
WORKDIR /app
COPY services/sensors/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/sensors/ .
RUN useradd -m sensoruser && chown -R sensoruser:sensoruser /app
USER sensoruser
EXPOSE 2222 8080 2121 4450 3307 6380
CMD ["python", "run_sensors.py"]
