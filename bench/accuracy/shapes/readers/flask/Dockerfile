FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN pip install --no-cache-dir flask==3.1.3 werkzeug==3.1.9 lxml==6.2.1 gunicorn==27.0.1
WORKDIR /app
COPY app.py .
CMD ["gunicorn", "--workers", "8", "--bind", "0.0.0.0:8000", "app:app"]
