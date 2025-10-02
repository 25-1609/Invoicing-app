FROM python:3.11-slim
RUN apt-get update && apt-get install -y wkhtmltopdf && rm -rf /var/lib/apt/lists/*
RUN adduser --disabled-password --gecos '' appuser
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir -r requirements.txt
USER appuser
CMD ["gunicorn", "-w", "4", "-b", "0.0.0.0:5000", "app:app"]
