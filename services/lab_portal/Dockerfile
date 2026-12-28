FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=5002
WORKDIR /app
COPY services/lab_portal/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/lab_portal/ .
RUN useradd -m labuser && chown -R labuser:labuser /app
USER labuser
EXPOSE 5002
CMD ["sh", "-c", "gunicorn wsgi:app --bind 0.0.0.0:${PORT} --workers 2 --threads 4 --timeout 60"]
