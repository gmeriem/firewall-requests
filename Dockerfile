# Image de départ : Python 3.10, version légère
FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt requirements-api.txt ./
RUN pip install --no-cache-dir -r requirements-api.txt

COPY fwreq/ ./fwreq/

RUN useradd --create-home appuser
USER appuser

EXPOSE 8000

CMD ["uvicorn", "fwreq.api:app", "--host", "0.0.0.0", "--port", "8000"]
