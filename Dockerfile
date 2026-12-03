# Один образ для обоих сервисов стенда (портал и UEBA); команду запуска задаёт docker-compose.yml.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UEBA_DATA_DIR=/data \
    UEBA_ENV_FILE=/data/.env \
    BIND_HOST=0.0.0.0

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# Сервисы работают от непривилегированного пользователя; ему принадлежит только каталог данных.
RUN useradd --create-home --uid 10001 ueba && mkdir /data && chown ueba:ueba /data
COPY --chown=root:root . .
USER ueba
VOLUME /data

EXPOSE 8000 8100
CMD ["python", "-m", "uvicorn", "ueba.api:app", "--host", "0.0.0.0", "--port", "8100"]
