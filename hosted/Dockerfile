FROM python:3.12-slim
WORKDIR /srv
COPY hosted/requirements.txt /srv/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home opshub && mkdir /data && chown opshub /data
COPY hosted /srv/hosted
USER opshub
ENV OPSHUB_ACCOUNT_DB=/data/accounts.sqlite3
EXPOSE 8080
CMD ["uvicorn", "hosted.app:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-access-log", "--ws-max-size", "41943040"]
