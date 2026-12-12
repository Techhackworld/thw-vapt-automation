FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install --with-deps chromium

COPY . .
EXPOSE 8081
ENV PORT=8081
CMD ["gunicorn", "-w", "2", "-b", "0.0.0.0:8081", "app:app"]
