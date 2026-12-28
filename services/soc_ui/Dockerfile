FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=5001
WORKDIR /app
COPY services/soc_ui/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/soc_ui/ .
RUN useradd -m uiuser && chown -R uiuser:uiuser /app
USER uiuser
EXPOSE 5001
CMD ["sh", "-c", "gunicorn wsgi:app --bind 0.0.0.0:${PORT} --workers 2 --threads 4 --timeout 60"]
